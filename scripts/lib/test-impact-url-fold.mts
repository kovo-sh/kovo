/**
 * Symbolic constant folder for module specifiers (c89 W0-S6; consumer: `scripts/lib/test-impact-url-barrel.mts`).
 *
 * Parser-only (`ts.createSourceFile`, no type checker). Folds a specifier expression to a string over a symbolic
 * repo root, keeping HOLES for values it cannot know. Each hole carries its origin:
 *   - `caller`: an unbound parameter (exported / escaping function), `process.argv`, or `workerData`: the invoker
 *     names the module;
 *   - `entry`: a for-of / for-in loop variable (a collection entry, e.g. a directory listing) or a member of one;
 *   - `data`: env, I/O, unknown calls, mutable bindings, recursion.
 * Supported: literals, templates, `+`, `?:` / `??` / `||` alternatives, `const` / never-reassigned `let`
 * (lexical scope, destructuring, defaults), exported constants of imported repo modules, `import.meta.{url,
 * filename,dirname}`, `__dirname`, `new URL(x, base)`, `.href`, `.pathname`, `node:path` join / resolve /
 * dirname / normalize and `node:url` `fileURLToPath` / `pathToFileURL` under any alias (incl. destructuring of
 * `await import('node:url')`), `process.cwd()`, `String(x)`, and calls of local functions through their returns.
 */
import { readFileSync, statSync } from 'node:fs'
import { posix, resolve as resolvePath } from 'node:path'
import ts from 'typescript-v6'
import { unwrapExpression } from './ts-unwrap-expression.mts'

export type SpecifierResolution =
  | { readonly kind: 'module'; readonly target: string }
  | { readonly kind: 'scope'; readonly dir: string }
  | { readonly kind: 'external'; readonly specifier: string }
  | { readonly kind: 'caller-supplied'; readonly via: string }
  | { readonly kind: 'opaque'; readonly reason: string }

/** Symbolic repo root: `import.meta.url` of `scripts/x.mts` folds to `file:///__kovo_repo__/scripts/x.mts`. */
const REPO = '/__kovo_repo__'
/** Symbolic `os.tmpdir()`: outside REPO, so every path below it classifies `external` (never a repo module). */
const TMP = '/__kovo_tmp__'
const FILE_SCHEME = 'file://'
const RESOLVE_TAILS = [
  '',
  '.ts',
  '.tsx',
  '.mts',
  '.js',
  '.mjs',
  '/index.ts',
  '/index.mts',
  '/index.js',
]

type HoleOrigin = 'caller' | 'entry' | 'data'
type Lit = { readonly lit: string }
type Part = Lit | { readonly hole: HoleOrigin; readonly why: string }
export type Value =
  | { readonly k: 'str'; readonly parts: readonly Part[] }
  | { readonly k: 'none' }
  | { readonly k: 'alts'; readonly options: readonly Value[] }
type Env = ReadonlyMap<ts.ParameterDeclaration, Value>
type FnLike = ts.FunctionDeclaration | ts.FunctionExpression | ts.ArrowFunction
type Binding =
  | {
      readonly kind: 'var' | 'param'
      readonly decl: ts.VariableDeclaration | ts.ParameterDeclaration
      readonly path: readonly string[]
      /** Destructuring-element default (`{ dir = DEFAULT }`). */
      readonly dflt: ts.Expression | undefined
    }
  | {
      readonly kind: 'import'
      readonly from: string
      readonly module: string
      readonly name: string
    }
  | { readonly kind: 'fn'; readonly fn: FnLike }
  | { readonly kind: 'loop'; readonly why: string; readonly values: readonly ts.Expression[] }
  | { readonly kind: 'other'; readonly why: string }

const NONE: Value = { k: 'none' }
const lit = (s: string): Value => ({ k: 'str', parts: [{ lit: s }] })
const hole = (origin: HoleOrigin, why: string): Value => ({
  k: 'str',
  parts: [{ hole: origin, why }],
})
const isLit = (p: Part): p is Lit => 'lit' in p
const exactText = (parts: readonly Part[]): string | undefined =>
  parts.every(isLit) ? parts.map(p => p.lit).join('') : undefined
const stripQuery = (s: string): string => s.replace(/[?#].*$/, '')

function optionsOf(v: Value): Value[] {
  return v.k === 'alts' ? v.options.flatMap(optionsOf) : [v]
}

export function alts(values: readonly Value[]): Value {
  const seen = new Map<string, Value>()
  const options = values.flatMap(optionsOf)
  if (options.length === 1) return options[0]
  for (const o of options) seen.set(JSON.stringify(o), o)
  const uniq = [...seen.values()]
  return uniq.length === 1 ? uniq[0] : { k: 'alts', options: uniq }
}

function str(parts: readonly Part[]): Value {
  const out: Part[] = []
  for (const p of parts) {
    const last = out[out.length - 1]
    if (isLit(p) && last && isLit(last)) out[out.length - 1] = { lit: last.lit + p.lit }
    else if (!isLit(p) || p.lit !== '') out.push(p)
  }
  return { k: 'str', parts: out }
}

type PartsOp = (args: ReadonlyArray<readonly Part[]>) => Value

/**
 * Cartesian lift of a string operation over alternative arguments. An `undefined` operand folds to a data hole
 * (string coercion), or with `throwsOnUndefined` (`node:path` / `node:url` builtins: TypeError) drops the
 * combination: it loads no module. A lift left with no combination is `undefined` itself.
 */
function lift(args: readonly Value[], op: PartsOp, throwsOnUndefined = false): Value {
  let combos: Array<Array<readonly Part[]>> = [[]]
  for (const a of args) {
    const next: Array<Array<readonly Part[]>> = []
    for (const o of optionsOf(a)) {
      if (o.k !== 'str' && throwsOnUndefined) continue
      const parts: readonly Part[] =
        o.k === 'str' ? o.parts : [{ hole: 'data', why: 'undefined operand' }]
      for (const c of combos) next.push([...c, parts])
    }
    combos = next
  }
  return combos.length === 0 ? NONE : alts(combos.map(op))
}

/**
 * String concatenation (`+`, template literals) over alternative pieces. Independent alternatives would multiply
 * (`page() + page()` over a string builder with n conditionals: 2^2n strings), so once the combinations
 * alternate, a later alternating piece widens to one data hole on every combination whose lead is SETTLED: it
 * holds a hole, or its literal can no longer grow into the symbolic repo root. A combination whose literal is
 * still a prefix of that root (`''`, `file://`) takes every option, so no repo anchor is ever dropped; the
 * widened tail only turns an exact path inexact (a broader, never a narrower, effect).
 */
function concat(pieces: readonly Value[]): Value {
  let combos: Value[] = [lit('')]
  for (const piece of pieces) {
    const options = optionsOf(piece).map(o =>
      o.k === 'str' ? o.parts : [{ hole: 'data', why: 'undefined operand' } as const],
    )
    const next: Value[] = []
    for (const c of combos) {
      const parts = c.k === 'str' ? c.parts : []
      const tails =
        combos.length > 1 && options.length > 1 && settled(parts) ? [[WIDENED]] : options
      for (const tail of tails) next.push(str([...parts, ...tail]))
    }
    combos = optionsOf(alts(next))
  }
  return combos.length === 0 ? NONE : alts(combos)
}

const WIDENED: Part = { hole: 'data', why: 'alternatives of alternatives' }
const ROOT_LEADS = [`${REPO}/`, `${FILE_SCHEME}${REPO}/`]
const settled = (parts: readonly Part[]): boolean => {
  const text = exactText(parts)
  return text === undefined || !ROOT_LEADS.some(root => root.startsWith(text))
}

/** posix-normalizes a leading path literal (the only part whose `.` / `..` segments are known). */
function normalizeLead(parts: readonly Part[]): Value {
  const v = str(parts)
  const [first, ...rest] = v.k === 'str' ? v.parts : []
  if (!first || !isLit(first)) return v
  const scheme = first.lit.startsWith(FILE_SCHEME) ? FILE_SCHEME : ''
  const body = first.lit.slice(scheme.length)
  if (!body.startsWith('/') && !body.startsWith('./') && !body.startsWith('../')) return v
  let norm = posix.normalize(body)
  if (!body.startsWith('/') && !norm.startsWith('../')) norm = `./${norm}`
  return str([{ lit: scheme + norm }, ...rest])
}

const pathJoin: PartsOp = args => {
  const texts = args.map(exactText)
  if (texts.every((t): t is string => t !== undefined)) return lit(posix.join(...texts))
  return normalizeLead(args.flatMap((a, i): Part[] => (i > 0 ? [{ lit: '/' }, ...a] : [...a])))
}

/** `path.resolve`: from the right-most absolute (or hole-led, possibly absolute) argument, else the cwd. */
const pathResolve: PartsOp = args => {
  let from = -1
  args.forEach((a, i) => {
    const head = a[0]
    if (head && (!isLit(head) || head.lit.startsWith('/'))) from = i
  })
  const tail = from >= 0 ? args.slice(from) : [[{ lit: REPO }], ...args]
  const texts = tail.map(exactText)
  if (texts.every((t): t is string => t !== undefined)) return lit(posix.resolve(...texts))
  return pathJoin(tail)
}

const pathDirname: PartsOp = ([p]) => {
  const t = exactText(p)
  if (t !== undefined) return lit(posix.dirname(t))
  const last = p[p.length - 1]
  if (!last || !isLit(last) || !last.lit.includes('/')) return str(p)
  const cut = last.lit.lastIndexOf('/')
  return str([...p.slice(0, -1), { lit: last.lit.slice(0, cut === 0 ? 1 : cut) }])
}

const fileUrlToPath: PartsOp = ([p]) => {
  const head = p[0]
  if (!head || !isLit(head) || !head.lit.startsWith(FILE_SCHEME)) return str(p)
  return str([{ lit: decodeURI(head.lit.slice(FILE_SCHEME.length)) }, ...p.slice(1)])
}

const pathToUrl: PartsOp = ([p]) => {
  const head = p[0]
  if (!head || !isLit(head)) return str(p)
  if (head.lit.startsWith('/')) return str([{ lit: FILE_SCHEME + head.lit }, ...p.slice(1)])
  return lift([pathResolve([p])], ([r]) => pathToUrl([r]))
}

/** WHATWG `new URL(spec, base)` over symbolic `file://` URLs (a hole-led spec keeps the base directory). */
const urlResolve: PartsOp = ([spec, base]) => {
  const s = exactText(spec)
  const b = exactText(base)
  if (s !== undefined && /^[a-z][a-z0-9+.-]*:/i.test(s)) return lit(s)
  if (s !== undefined && b !== undefined) return lit(new URL(s, b).href)
  const head = spec[0]
  if (b === undefined || !b.startsWith(FILE_SCHEME) || !head)
    return hole('data', 'URL with an unknown base')
  // A hole-led spec may be absolute or climb out with `../`: it keeps leading (caller-supplied or opaque).
  if (!isLit(head)) return str(spec)
  const baseDir = posix.dirname(b.slice(FILE_SCHEME.length))
  const lead = head.lit.startsWith('/') ? head.lit : `${baseDir}/${head.lit}`
  return normalizeLead([{ lit: FILE_SCHEME + lead }, ...spec.slice(1)])
}

/** A path whose known lead sits below the symbolic temp root (`file://` URL or plain path). */
const underTmp = (lead: string): boolean =>
  (lead.startsWith(FILE_SCHEME) ? lead.slice(FILE_SCHEME.length) : lead).startsWith(`${TMP}/`)

/**
 * `mkdtemp(prefix)` / `realpath(p)` below the temp root stay below it (a fresh runtime directory: its files are
 * written at runtime, and any repo file copied in is named by its own literal path edge). Anywhere else: data hole.
 */
const tmpOnly =
  (suffix: string): PartsOp =>
  ([p = []]) => {
    const head = p[0]
    return head && isLit(head) && underTmp(head.lit)
      ? str([...p, { lit: suffix }])
      : hole('data', 'fs path outside the temp root')
  }

const BUILTIN_OPS: Readonly<Record<string, PartsOp>> = {
  'os.tmpdir': () => lit(TMP),
  'fs.mkdtemp': tmpOnly('XXXXXX'),
  'fs.mkdtempSync': tmpOnly('XXXXXX'),
  'fs.realpathSync': tmpOnly(''),
  'path.join': pathJoin,
  'path.resolve': pathResolve,
  'path.dirname': ([p]) => pathDirname([p]),
  'path.normalize': ([p]) => normalizeLead(p),
  'url.fileURLToPath': ([p]) => fileUrlToPath([p]),
  'url.pathToFileURL': ([p]) => pathToUrl([p]),
}

const NODE_MODULES: Readonly<Record<string, string>> = {
  path: 'path',
  'node:path': 'path',
  'path/posix': 'path',
  'node:path/posix': 'path',
  url: 'url',
  'node:url': 'url',
  os: 'os',
  'node:os': 'os',
  fs: 'fs',
  'node:fs': 'fs',
  'fs/promises': 'fs',
  'node:fs/promises': 'fs',
  worker_threads: 'worker_threads',
  'node:worker_threads': 'worker_threads',
}

/** {@link unwrapExpression} that also peels `await`. */
export function unwrap(e: ts.Expression): ts.Expression {
  let x = unwrapExpression(e)
  while (ts.isAwaitExpression(x)) x = unwrapExpression(x.expression)
  return x
}

const isFnLike = (n: ts.Node): n is FnLike =>
  ts.isFunctionDeclaration(n) || ts.isFunctionExpression(n) || ts.isArrowFunction(n)

const hasModifier = (n: ts.Node, kind: ts.SyntaxKind): boolean =>
  ts.canHaveModifiers(n) && (ts.getModifiers(n) ?? []).some(m => m.kind === kind)

interface NameMatch {
  readonly path: readonly string[]
  readonly dflt: ts.Expression | undefined
}

function matchName(
  name: ts.BindingName,
  want: string,
  path: readonly string[] = [],
): NameMatch | undefined {
  if (ts.isIdentifier(name)) return name.text === want ? { path, dflt: undefined } : undefined
  for (const [i, el] of name.elements.entries()) {
    if (ts.isOmittedExpression(el)) continue
    const key = el.dotDotDotToken
      ? '...'
      : ts.isArrayBindingPattern(name)
        ? String(i)
        : el.propertyName && ts.isIdentifier(el.propertyName)
          ? el.propertyName.text
          : ts.isIdentifier(el.name) && !el.propertyName
            ? el.name.text
            : '?'
    const hit = matchName(el.name, want, [...path, key])
    if (hit)
      return {
        path: hit.path,
        dflt: hit.dflt ?? (ts.isIdentifier(el.name) ? el.initializer : undefined),
      }
  }
  return undefined
}

/** Every name a binding pattern declares, in source order (the first match of `matchName` for each). */
function patternNames(name: ts.BindingName, out: string[] = []): string[] {
  if (ts.isIdentifier(name)) out.push(name.text)
  else for (const el of name.elements) if (!ts.isOmittedExpression(el)) patternNames(el.name, out)
  return out
}

type BindingScope = ts.SourceFile | ts.Block | ts.ModuleBlock | ts.CaseOrDefaultClause
/** Per-scope binding tables (weakly held: they live exactly as long as the parsed source they index). */
const SCOPE_BINDINGS = new WeakMap<BindingScope, ReadonlyMap<string, Binding>>()

/** The names `scope`'s own statements bind (first declaration wins; imports only at the top of a file). */
function bindingsOf(scope: BindingScope): ReadonlyMap<string, Binding> {
  const known = SCOPE_BINDINGS.get(scope)
  if (known) return known
  const out = new Map<string, Binding>()
  const add = (name: string, b: Binding): void => {
    if (!out.has(name)) out.set(name, b)
  }
  for (const s of scope.statements) {
    if (ts.isVariableStatement(s)) {
      for (const decl of s.declarationList.declarations)
        for (const name of patternNames(decl.name)) {
          const m = out.has(name) ? undefined : matchName(decl.name, name)
          if (m) add(name, { kind: 'var', decl, path: m.path, dflt: m.dflt })
        }
    } else if (ts.isFunctionDeclaration(s)) {
      if (s.name) add(s.name.text, { kind: 'fn', fn: s })
    } else if (ts.isClassDeclaration(s) || ts.isEnumDeclaration(s)) {
      if (s.name) add(s.name.text, { kind: 'other', why: `declaration ${s.name.text}` })
    } else if (
      ts.isSourceFile(scope) &&
      ts.isImportDeclaration(s) &&
      ts.isStringLiteral(s.moduleSpecifier)
    ) {
      const at = { kind: 'import', from: scope.fileName, module: s.moduleSpecifier.text } as const
      const clause = s.importClause
      const nb = clause?.namedBindings
      if (clause?.name) add(clause.name.text, { ...at, name: 'default' })
      if (nb && ts.isNamespaceImport(nb)) add(nb.name.text, { ...at, name: '*' })
      if (nb && ts.isNamedImports(nb))
        for (const el of nb.elements)
          add(el.name.text, { ...at, name: (el.propertyName ?? el.name).text })
    }
  }
  SCOPE_BINDINGS.set(scope, out)
  return out
}

/** Lexical (parser-only) binding lookup: parameters, block/module declarations, loop and catch variables. */
function findBinding(want: string, from: ts.Node): Binding | undefined {
  for (let n: ts.Node | undefined = from.parent; n; n = n.parent) {
    if (ts.isFunctionLike(n)) {
      for (const decl of n.parameters) {
        const m = matchName(decl.name, want)
        if (m) return { kind: 'param', decl, path: m.path, dflt: m.dflt }
      }
      if (ts.isFunctionExpression(n) && n.name?.text === want) return { kind: 'fn', fn: n }
    }
    if (ts.isSourceFile(n) || ts.isBlock(n) || ts.isModuleBlock(n) || ts.isCaseOrDefaultClause(n)) {
      const hit = bindingsOf(n).get(want)
      if (hit) return hit
    }
    const loopInit =
      ts.isForOfStatement(n) || ts.isForInStatement(n) || ts.isForStatement(n)
        ? n.initializer
        : undefined
    if (
      loopInit &&
      ts.isVariableDeclarationList(loopInit) &&
      loopInit.declarations.some(d => matchName(d.name, want))
    ) {
      const why = `loop variable ${want}`
      if (ts.isForStatement(n)) return { kind: 'other', why }
      const iterable =
        ts.isForOfStatement(n) && from.pos >= n.statement.pos ? unwrap(n.expression) : undefined
      const decl = loopInit.declarations[0]
      const literal =
        iterable &&
        ts.isArrayLiteralExpression(iterable) &&
        ts.isIdentifier(decl.name) &&
        (loopInit.flags & ts.NodeFlags.Const) !== 0 &&
        iterable.elements.every(e => !ts.isSpreadElement(e) && !ts.isOmittedExpression(e))
      return { kind: 'loop', why, values: literal ? iterable.elements : [] }
    }
    if (ts.isCatchClause(n) && n.variableDeclaration && matchName(n.variableDeclaration.name, want))
      return { kind: 'other', why: `catch variable ${want}` }
  }
  return undefined
}

const isGlobal = (name: string, at: ts.Node): boolean => !findBinding(name, at)

/** The names each file assigns or updates anywhere (weakly held, like `SCOPE_BINDINGS`). */
const REASSIGNED = new WeakMap<ts.SourceFile, ReadonlySet<string>>()

/** `let x = …` folds only when no assignment / update in the file targets the name `x` (name-based: conservative). */
function reassigned(sf: ts.SourceFile, name: string): boolean {
  const known = REASSIGNED.get(sf)
  if (known) return known.has(name)
  const names = new Set<string>()
  const visit = (n: ts.Node): void => {
    const target =
      ts.isBinaryExpression(n) &&
      n.operatorToken.kind >= ts.SyntaxKind.FirstAssignment &&
      n.operatorToken.kind <= ts.SyntaxKind.LastAssignment
        ? n.left
        : ts.isPrefixUnaryExpression(n) || ts.isPostfixUnaryExpression(n)
          ? n.operand
          : undefined
    if (target && ts.isIdentifier(target)) names.add(target.text)
    ts.forEachChild(n, visit)
  }
  visit(sf)
  REASSIGNED.set(sf, names)
  return names.has(name)
}

function returnExprs(fn: FnLike): ts.Expression[] | undefined {
  const body = fn.body
  if (!body) return undefined
  if (!ts.isBlock(body)) return [body]
  const out: ts.Expression[] = []
  const visit = (n: ts.Node): void => {
    if (ts.isFunctionLike(n) || ts.isClassLike(n)) return
    if (ts.isReturnStatement(n)) out.push(n.expression ?? ts.factory.createIdentifier('undefined'))
    ts.forEachChild(n, visit)
  }
  ts.forEachChild(body, visit)
  return out
}

const isConstDecl = (d: ts.VariableDeclaration): boolean =>
  (d.parent.flags & ts.NodeFlags.Const) !== 0

/** No JSDoc nodes: `forEachChild` never visits them, so no fold or walk reads one. */
const PARSE_OPTIONS: ts.CreateSourceFileOptions = {
  languageVersion: ts.ScriptTarget.Latest,
  jsDocParsingMode: ts.JSDocParsingMode.ParseNone,
}

/** Per-root folder: parsed files and stat results are cached for one analyzer. */
export class SpecifierFolder {
  readonly root: string
  private readonly sources = new Map<string, ts.SourceFile | null>()
  private readonly kinds = new Map<string, 'file' | 'dir' | null>()
  private readonly inProgress = new Set<ts.Node>()

  constructor(root: string) {
    this.root = root
  }

  source(rel: string): ts.SourceFile | null {
    const cached = this.sources.get(rel)
    if (cached !== undefined) return cached
    let sf: ts.SourceFile | null = null
    const text = this.readText(rel)
    if (text !== null) {
      const kind = rel.endsWith('.tsx')
        ? ts.ScriptKind.TSX
        : /\.[cm]?ts$/.test(rel)
          ? ts.ScriptKind.TS
          : rel.endsWith('.jsx')
            ? ts.ScriptKind.JSX
            : ts.ScriptKind.JS
      sf = ts.createSourceFile(rel, text, PARSE_OPTIONS, true, kind)
    }
    this.sources.set(rel, sf)
    return sf
  }

  /** The text of a file, null when there is none. With `statKind` all that is read of the tree: a commit's folder has its own. */
  protected readText(rel: string): string | null {
    try {
      return readFileSync(resolvePath(this.root, rel), 'utf8')
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err
      return null
    }
  }

  /** Drop a parsed file no later lookup is expected to need (a lookup parses it again): its tree is then collectable. */
  release(rel: string): void {
    this.sources.delete(rel)
  }

  kindOf(rel: string): 'file' | 'dir' | null {
    const cached = this.kinds.get(rel)
    if (cached !== undefined) return cached
    const k = this.statKind(rel)
    this.kinds.set(rel, k)
    return k
  }

  protected statKind(rel: string): 'file' | 'dir' | null {
    try {
      const st = statSync(resolvePath(this.root, rel))
      return st.isFile() ? 'file' : st.isDirectory() ? 'dir' : null
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code
      if (code !== 'ENOENT' && code !== 'ENOTDIR') throw err
      return null
    }
  }

  /** Repo-relative path named by a specifier evaluated in `file`; `undefined` = outside the repo / bare. */
  private repoRel(file: string, spec: string): string | undefined {
    const s = stripQuery(spec)
    let abs: string
    if (s.startsWith(FILE_SCHEME)) abs = decodeURI(s.slice(FILE_SCHEME.length))
    else if (s.startsWith('/')) abs = s
    else if (s.startsWith('./') || s.startsWith('../') || s === '.' || s === '..')
      abs = posix.join(REPO, posix.dirname(file), s)
    else return undefined
    abs = posix.normalize(abs).replace(/(.)\/$/, '$1')
    if (abs === REPO) return ''
    return abs.startsWith(`${REPO}/`) ? abs.slice(REPO.length + 1) : undefined
  }

  /** Module file of a repo-relative stem (`.js` → `.ts` source mapping, extensionless and index tails). */
  private moduleFile(rel: string): string | undefined {
    const js = /\.([cm]?)js$/.exec(rel)
    const stems = js
      ? [`${rel.slice(0, -js[0].length)}.${js[1]}ts`, `${rel.slice(0, -js[0].length)}.tsx`, rel]
      : [rel]
    for (const stem of stems)
      for (const tail of RESOLVE_TAILS) if (this.kindOf(stem + tail) === 'file') return stem + tail
    return undefined
  }

  /** Resolution of a fully known specifier string evaluated in `file`. */
  classifyExact(file: string, spec: string): SpecifierResolution {
    const rel = this.repoRel(file, spec)
    if (rel === undefined) return { kind: 'external', specifier: spec }
    const target = rel === '' ? undefined : this.moduleFile(rel)
    if (target) return { kind: 'module', target }
    if (rel !== '' && this.kindOf(rel) === 'dir') return { kind: 'scope', dir: rel }
    return { kind: 'opaque', reason: `unresolved repo module ${rel || '(repo root)'}` }
  }

  classify(file: string, v: Value): SpecifierResolution[] {
    const out = new Map<string, SpecifierResolution>()
    for (const o of optionsOf(v)) {
      if (o.k !== 'str') continue
      const r = this.classifyParts(file, o.parts)
      out.set(JSON.stringify(r), r)
    }
    return [...out.values()]
  }

  private classifyParts(file: string, parts: readonly Part[]): SpecifierResolution {
    const exact = exactText(parts)
    if (exact !== undefined) return this.classifyExact(file, exact)
    const h = parts.findIndex(p => !isLit(p))
    const first = parts[h]
    const lead = parts
      .slice(0, h)
      .map(p => (isLit(p) ? p.lit : ''))
      .join('')
    if (h > 0 && /[?#]/.test(lead)) return this.classifyExact(file, stripQuery(lead)) // cache-busting query
    if (!first || isLit(first)) return { kind: 'opaque', reason: 'unfoldable specifier' }
    if (underTmp(lead)) return { kind: 'external', specifier: `${lead}…` }
    if (first.hole === 'caller') return { kind: 'caller-supplied', via: first.why }
    // A collection entry used as one path segment below a known repo directory (`join(dir, entry.id, 'x.ts')`)
    // scopes the site to that directory; any other runtime value fails closed.
    const next = parts[h + 1]
    const segment =
      first.hole === 'entry' &&
      lead.endsWith('/') &&
      (!next || (isLit(next) && next.lit.startsWith('/')))
    const dir = segment ? this.repoRel(file, lead) : undefined
    if (dir && this.kindOf(dir) === 'dir') return { kind: 'scope', dir }
    return { kind: 'opaque', reason: `runtime value (${first.why})` }
  }

  ev(e: ts.Expression, env: Env): Value {
    const x = unwrap(e)
    if (ts.isStringLiteral(x) || ts.isNoSubstitutionTemplateLiteral(x)) return lit(x.text)
    if (ts.isTemplateExpression(x)) {
      const pieces: Value[] = [lit(x.head.text)]
      for (const span of x.templateSpans)
        pieces.push(this.ev(span.expression, env), lit(span.literal.text))
      return concat(pieces)
    }
    if (ts.isBinaryExpression(x)) {
      const op = x.operatorToken.kind
      if (op === ts.SyntaxKind.PlusToken)
        return concat([this.ev(x.left, env), this.ev(x.right, env)])
      if (op === ts.SyntaxKind.QuestionQuestionToken || op === ts.SyntaxKind.BarBarToken)
        return alts([this.ev(x.left, env), this.ev(x.right, env)])
      return hole('data', 'binary expression')
    }
    if (ts.isConditionalExpression(x))
      return alts([this.ev(x.whenTrue, env), this.ev(x.whenFalse, env)])
    if (ts.isIdentifier(x)) return this.evIdentifier(x, env)
    if (ts.isPropertyAccessExpression(x)) return this.evMember(x, env)
    if (ts.isElementAccessExpression(x)) return this.member(this.ev(x.expression, env), '[index]')
    if (ts.isCallExpression(x)) return this.evCall(x, env)
    if (ts.isNewExpression(x) && ts.isIdentifier(x.expression) && x.expression.text === 'URL') {
      const args = (x.arguments ?? []).map(a => this.ev(a, env))
      if (isGlobal('URL', x) && args.length > 0)
        return args.length === 1 ? args[0] : lift(args.slice(0, 2), urlResolve)
    }
    return hole('data', ts.SyntaxKind[x.kind])
  }

  private evIdentifier(x: ts.Identifier, env: Env): Value {
    const b = findBinding(x.text, x)
    if (b) return this.evBinding(b, x.text, env)
    // Before the file is read: a bare `return` folds as a synthetic `undefined`, which is in none.
    if (x.text === 'undefined') return NONE
    const file = x.getSourceFile().fileName
    if (x.text === '__dirname') return lit(posix.join(REPO, posix.dirname(file)))
    if (x.text === '__filename') return lit(posix.join(REPO, file))
    return hole('data', `global ${x.text}`)
  }

  private evBinding(b: Binding, name: string, env: Env): Value {
    switch (b.kind) {
      case 'var': {
        const decl = b.decl as ts.VariableDeclaration
        const init = decl.initializer
        if (!init || (!isConstDecl(decl) && reassigned(decl.getSourceFile(), name)))
          return hole('data', `mutable ${name}`)
        return this.withPath(
          this.guarded(decl, () => this.ev(init, env)),
          b,
          env,
        )
      }
      case 'param': {
        const param = b.decl as ts.ParameterDeclaration
        const bound = env.get(param)
        const label = ts.isIdentifier(param.name) ? param.name.text : 'destructured'
        const v = this.withPath(bound ?? hole('caller', `parameter ${label}`), b, env)
        return !bound && b.path.length === 0 && param.initializer
          ? alts([v, this.ev(param.initializer, env)])
          : v
      }
      case 'import':
        if (NODE_MODULES[b.module] === 'worker_threads' && b.name === 'workerData')
          return hole('caller', 'workerData')
        return b.module.startsWith('.')
          ? this.exportedConst(b)
          : hole('data', `import ${b.module}#${b.name}`)
      case 'fn':
        return hole('data', `function ${name}`)
      case 'loop':
        return b.values.length > 0
          ? alts(b.values.map(value => this.ev(value, env)))
          : hole('entry', b.why)
      case 'other':
        return hole('data', b.why)
    }
  }

  private withPath(
    base: Value,
    b: { readonly path: readonly string[]; readonly dflt: ts.Expression | undefined },
    env: Env,
  ): Value {
    const v = b.path.reduce((acc, step) => this.member(acc, step), base)
    return b.dflt ? alts([v, this.ev(b.dflt, env)]) : v
  }

  /** Exported top-level `const` of an imported repo module (`export const X = …` or `const X …; export { X }`). */
  private exportedConst(b: Extract<Binding, { kind: 'import' }>): Value {
    const resolved = this.classifyExact(b.from, b.module)
    const sf = resolved.kind === 'module' ? this.source(resolved.target) : null
    if (!sf) return hole('data', `import ${b.module}#${b.name}`)
    let local = b.name
    for (const s of sf.statements)
      if (
        ts.isExportDeclaration(s) &&
        !s.moduleSpecifier &&
        s.exportClause &&
        ts.isNamedExports(s.exportClause)
      )
        for (const el of s.exportClause.elements)
          if (el.name.text === b.name) local = (el.propertyName ?? el.name).text
    const hit = bindingsOf(sf).get(local)
    if (hit?.kind !== 'var' || hit.path.length > 0)
      return hole('data', `import ${b.module}#${b.name}`)
    return this.evBinding(hit, local, new Map())
  }

  private member(v: Value, prop: string): Value {
    return alts(
      optionsOf(v).map(o => {
        if (o.k !== 'str') return hole('data', `.${prop} of undefined`)
        const only = o.parts.length === 1 ? o.parts[0] : undefined
        if (only && !isLit(only)) return hole(only.hole, `${only.why}.${prop}`)
        if (prop === 'href') return o
        if (prop === 'pathname') return fileUrlToPath([o.parts])
        return hole('data', `.${prop}`)
      }),
    )
  }

  private evMember(x: ts.PropertyAccessExpression, env: Env): Value {
    const obj = unwrap(x.expression)
    const prop = x.name.text
    const file = x.getSourceFile().fileName
    if (ts.isMetaProperty(obj) && obj.keywordToken === ts.SyntaxKind.ImportKeyword) {
      if (prop === 'url') return lit(FILE_SCHEME + posix.join(REPO, file))
      if (prop === 'filename') return lit(posix.join(REPO, file))
      if (prop === 'dirname') return lit(posix.join(REPO, posix.dirname(file)))
    }
    if (ts.isIdentifier(obj) && obj.text === 'process' && isGlobal('process', obj))
      return prop === 'argv' ? hole('caller', 'process.argv') : hole('data', `process.${prop}`)
    return this.member(this.ev(obj, env), prop)
  }

  /** `node:path` / `node:url` builtin named by a callee (any import alias or destructuring), e.g. `path.join`. */
  private builtinOf(callee: ts.Expression): string | undefined {
    if (ts.isPropertyAccessExpression(callee)) {
      const owner = this.builtinOf(unwrap(callee.expression))?.split('.')
      // `path.join` (default / namespace import), `posix.join`, `path.posix.join`.
      if (owner && ['*', 'default', 'posix'].includes(owner[1]))
        return `${owner[0]}.${callee.name.text}`
      return undefined
    }
    if (!ts.isIdentifier(callee)) return undefined
    const b = findBinding(callee.text, callee)
    if (b?.kind === 'import')
      return NODE_MODULES[b.module] ? `${NODE_MODULES[b.module]}.${b.name}` : undefined
    if (b?.kind !== 'var' || b.path.length !== 1 || !b.decl.initializer) return undefined
    const init = unwrap(b.decl.initializer)
    if (!ts.isCallExpression(init)) return undefined
    const loader =
      init.expression.kind === ts.SyntaxKind.ImportKeyword ||
      (ts.isIdentifier(init.expression) && init.expression.text === 'require')
    const arg0 = init.arguments[0]
    const mod = loader && arg0 && ts.isStringLiteral(arg0) ? NODE_MODULES[arg0.text] : undefined
    return mod ? `${mod}.${b.path[0]}` : undefined
  }

  private evCall(x: ts.CallExpression, env: Env): Value {
    const callee = unwrap(x.expression)
    const args = x.arguments.map(a => this.ev(a, env))
    const builtin = this.builtinOf(callee)
    const op = builtin ? BUILTIN_OPS[builtin] : undefined
    if (op) return lift(args, op, true)
    if (ts.isPropertyAccessExpression(callee)) {
      const obj = unwrap(callee.expression)
      if (ts.isIdentifier(obj) && obj.text === 'process' && isGlobal('process', obj))
        return callee.name.text === 'cwd'
          ? lit(REPO)
          : hole('data', `process.${callee.name.text}()`)
      const recv = this.ev(obj, env)
      return callee.name.text === 'toString' && args.length === 0
        ? recv
        : this.member(recv, `${callee.name.text}()`)
    }
    if (!ts.isIdentifier(callee)) return hole('data', 'computed call')
    if (callee.text === 'String' && isGlobal('String', callee)) return args[0] ?? lit('')
    const fn = this.localFn(callee)
    if (!fn) return hole('data', `call ${callee.text}()`)
    return this.guarded(fn, () => {
      const rets = returnExprs(fn)
      const bound = this.bindParams(fn, args)
      return !rets
        ? hole('data', 'bodiless function')
        : rets.length === 0
          ? NONE
          : alts(rets.map(r => this.ev(r, bound)))
    })
  }

  private localFn(callee: ts.Identifier): FnLike | undefined {
    const b = findBinding(callee.text, callee)
    if (b?.kind === 'fn') return b.fn
    if (
      b?.kind !== 'var' ||
      b.path.length > 0 ||
      !b.decl.initializer ||
      !isConstDecl(b.decl as ts.VariableDeclaration)
    )
      return undefined
    const init = unwrap(b.decl.initializer)
    return ts.isArrowFunction(init) || ts.isFunctionExpression(init) ? init : undefined
  }

  /** Parameter environment of a call: missing arguments take the parameter default (else `undefined`). */
  bindParams(fn: FnLike, args: readonly Value[]): Env {
    const bound = new Map<ts.ParameterDeclaration, Value>()
    fn.parameters.forEach((p, i) => {
      const arg = args[i]
      bound.set(
        p,
        p.dotDotDotToken
          ? hole('data', 'rest parameter')
          : (arg ?? (p.initializer ? this.ev(p.initializer, bound) : NONE)),
      )
    })
    return bound
  }

  /** Re-entrant evaluation of one binding / function (recursion, import cycles) folds to a data hole. */
  private guarded(node: ts.Node, run: () => Value): Value {
    if (this.inProgress.has(node)) return hole('data', 'recursive binding')
    this.inProgress.add(node)
    try {
      return run()
    } finally {
      this.inProgress.delete(node)
    }
  }

  /**
   * Environments for a site inside a helper: one per call site when the helper is a non-exported named local
   * function referenced only as a direct callee (`lib('./x.mjs')`); otherwise its parameters stay caller holes.
   */
  siteEnvs(site: ts.Node): Env[] {
    let fn: ts.Node | undefined = site.parent
    while (fn && !isFnLike(fn)) fn = fn.parent
    if (!fn || !isFnLike(fn)) return [new Map()]
    const helper = fn
    const holder = ts.isFunctionDeclaration(helper) ? helper : helper.parent
    const name = ts.isFunctionDeclaration(holder)
      ? holder.name
      : ts.isVariableDeclaration(holder) && ts.isIdentifier(holder.name)
        ? holder.name
        : undefined
    const statement = ts.isVariableDeclaration(holder) ? holder.parent.parent : holder
    if (!name || hasModifier(statement, ts.SyntaxKind.ExportKeyword)) return [new Map()]
    const calls: ts.CallExpression[] = []
    let escapes = false
    const visit = (n: ts.Node): void => {
      if (ts.isIdentifier(n) && n.text === name.text && n !== name) {
        if (ts.isCallExpression(n.parent) && n.parent.expression === n) calls.push(n.parent)
        else escapes = true
      }
      ts.forEachChild(n, visit)
    }
    visit(site.getSourceFile())
    if (escapes || calls.length === 0) return [new Map()]
    return calls.map(c =>
      this.bindParams(
        helper,
        c.arguments.map(a => this.ev(a, new Map())),
      ),
    )
  }
}
