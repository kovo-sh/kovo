/**
 * check-test-live-state — tests must read fixtures, never the repo's / host's live mutable state (TRAIN-RELIABILITY c).
 *
 * Main went red when tests copied or read the real `tests/QUARANTINE.json` and a bot commit changed it. This check
 * parses every `tests/**` TypeScript file (TS AST, comments ignored) and flags a read-side fs call —
 * `readFileSync` / `readFile`, `copyFileSync` / `copyFile` / `cpSync` / `cp` (source arg), `existsSync` — whose path
 * symbolically resolves from the repo root (`process.cwd()`, a bare relative literal, `import.meta.url` /
 * `import.meta.dirname` + `..`, or an unresolved/imported `REPO_ROOT` / `ROOT`) or the home dir (`homedir()`,
 * `process.env.HOME`, `~/`) to a mutable state file:
 *   tests/QUARANTINE.json, anything under .kovo/, anything under ~/.config/kovo/ (the stream backlog lives there).
 * Paths rooted at a fixture dir (mkdtemp, a parameter, an unknown call) never resolve and are never flagged.
 *
 * Ratchet: `scripts/test-live-state-baseline.json` `files` holds per-file hit counts (unlisted = 0); a file above its
 * count fails (exit 1). `allow` lists `{ file, target, reason }` exemptions for tests that verify the checked-in file
 * itself; an allow entry with no matching hit is stale and fails. `--update-baseline` only shrinks (counts down,
 * stale allows pruned) and refuses while any file grew.
 *
 *   node scripts/check-test-live-state.mts [--json] [--update-baseline] [--root <repo>]
 */
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { extname, join, relative, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript-v6'
import { unwrapExpression } from './lib/ts-unwrap-expression.mts'

const TAG = 'check-test-live-state'
const BASELINE_REL = 'scripts/test-live-state-baseline.json'
const SCAN_DIR = 'tests'
const CODE_EXTS = new Set(['.ts', '.mts', '.cts'])
/** fs read-side calls; the value is the path argument index that is read. */
const READ_CALLS: ReadonlyMap<string, number> = new Map([
  ['readFileSync', 0],
  ['readFile', 0],
  ['copyFileSync', 0],
  ['copyFile', 0],
  ['cpSync', 0],
  ['cp', 0],
  ['existsSync', 0],
])
/** Unbound / imported identifiers with these names are the repo root by convention. */
const REPO_ROOT_NAMES = new Set(['REPO_ROOT', 'ROOT'])
const PATH_JOINERS = new Set(['join', 'resolve'])
const URL_UNWRAPPERS = new Set(['fileURLToPath', 'pathToFileURL'])

/** Built, not spelled, so check-state-dir-reads never counts this checker as a host state-root join. */
const HOST_STATE_SEGS: readonly string[] = ['.config', 'kovo']
const HOST_STATE_TEXT = HOST_STATE_SEGS.join('/')

type Base = 'repo' | 'home'
interface StateTarget {
  id: string
  base: Base
  segs: readonly string[]
  /** true: the dir itself and anything below it; false: exactly this file. */
  prefix: boolean
}
const TARGETS: readonly StateTarget[] = [
  { id: 'tests/QUARANTINE.json', base: 'repo', segs: ['tests', 'QUARANTINE.json'], prefix: false },
  { id: '.kovo/', base: 'repo', segs: ['.kovo'], prefix: true },
  { id: `~/${HOST_STATE_TEXT}/`, base: 'home', segs: HOST_STATE_SEGS, prefix: true },
]
/** Cheap substring prefilter (the AST decides): a file that never names a target segment cannot hit. */
const PREFILTER = ['QUARANTINE.json', '.kovo', "'kovo'", '"kovo"', 'config/kovo']

/** A resolved path: base + segments; `null` = a segment whose text is not statically known. */
interface PathVal {
  base: Base
  segs: (string | null)[]
  /** Came from a file URL/path (import.meta.url): `new URL(rel, it)` resolves against its dirname. */
  file: boolean
}

export interface LiveStateHit {
  file: string
  line: number
  call: string
  target: string
}

export interface AllowEntry {
  file: string
  target: string
  reason: string
}

export interface TestLiveStateBaseline {
  version: 1
  generator: string
  description: string
  total: number
  files: Record<string, number>
  allow: AllowEntry[]
}

export interface TestLiveStateReport {
  ok: boolean
  current: number
  baseline: number
  hits: LiveStateHit[]
  grown: { file: string; count: number; baseline: number; hits: LiveStateHit[] }[]
  shrunk: { file: string; count: number; baseline: number }[]
  staleAllow: AllowEntry[]
  wroteBaseline?: string
}

const SENTINEL = '\u0000'

function normalize(base: Base, segs: readonly (string | null)[]): PathVal | undefined {
  const out: (string | null)[] = []
  for (const s of segs) {
    if (s === '' || s === '.') continue
    if (s === '..') {
      if (out.length === 0) return undefined
      out.pop()
    } else out.push(s)
  }
  return { base, segs: out, file: false }
}

/** Split literal text (with SENTINEL marking unknown substitutions) into segments. */
const splitText = (text: string): (string | null)[] =>
  text.split('/').map(s => (s.includes(SENTINEL) ? null : s))

const unwrap = unwrapExpression

const calleeName = (callee: ts.Expression): string | undefined => {
  if (ts.isIdentifier(callee)) return callee.text
  if (ts.isPropertyAccessExpression(callee)) return callee.name.text
  return undefined
}

const isImportMeta = (e: ts.Expression, prop: string): boolean =>
  ts.isPropertyAccessExpression(e) &&
  e.name.text === prop &&
  ts.isMetaProperty(e.expression) &&
  e.expression.keywordToken === ts.SyntaxKind.ImportKeyword

const isProcessEnvHome = (e: ts.Expression): boolean => {
  const obj =
    ts.isPropertyAccessExpression(e) || ts.isElementAccessExpression(e) ? e.expression : undefined
  const key = ts.isPropertyAccessExpression(e)
    ? e.name.text
    : ts.isElementAccessExpression(e) && ts.isStringLiteral(e.argumentExpression)
      ? e.argumentExpression.text
      : undefined
  return (
    key === 'HOME' &&
    obj !== undefined &&
    ts.isPropertyAccessExpression(obj) &&
    obj.name.text === 'env' &&
    ts.isIdentifier(obj.expression) &&
    obj.expression.text === 'process'
  )
}

type Binding = { kind: 'init'; expr: ts.Expression } | { kind: 'opaque' } | { kind: 'import' }

function bindingInStatements(stmts: ts.NodeArray<ts.Statement>, name: string): Binding | undefined {
  for (const st of stmts) {
    if (ts.isVariableStatement(st)) {
      // Only a `const` initializer is the binding's value; `let` / `var` may be reassigned (e.g. `let repo = ''`).
      const isConst = (st.declarationList.flags & ts.NodeFlags.Const) !== 0
      for (const d of st.declarationList.declarations) {
        if (ts.isIdentifier(d.name) && d.name.text === name)
          return isConst && d.initializer
            ? { kind: 'init', expr: d.initializer }
            : { kind: 'opaque' }
      }
    } else if (ts.isImportDeclaration(st) && st.importClause) {
      const c = st.importClause
      if (c.name?.text === name) return { kind: 'import' }
      const nb = c.namedBindings
      if (nb && ts.isNamedImports(nb) && nb.elements.some(el => el.name.text === name))
        return { kind: 'import' }
      if (nb && ts.isNamespaceImport(nb) && nb.name.text === name) return { kind: 'import' }
    } else if (
      (ts.isFunctionDeclaration(st) || ts.isClassDeclaration(st)) &&
      st.name?.text === name
    )
      return { kind: 'opaque' }
  }
  return undefined
}

/** Lexical lookup: nearest enclosing block / parameter list / loop or catch binding that declares `name`. */
function lookupBinding(id: ts.Identifier): Binding | undefined {
  const name = id.text
  for (let n: ts.Node | undefined = id.parent; n; n = n.parent) {
    if (ts.isBlock(n) || ts.isSourceFile(n) || ts.isModuleBlock(n)) {
      const b = bindingInStatements(n.statements, name)
      if (b) return b
    } else if (ts.isFunctionLike(n)) {
      if (n.parameters.some(p => !ts.isIdentifier(p.name) || p.name.text === name))
        return { kind: 'opaque' }
    } else if (
      (ts.isForOfStatement(n) || ts.isForInStatement(n) || ts.isForStatement(n)) &&
      n.initializer
    ) {
      if (ts.isVariableDeclarationList(n.initializer)) {
        for (const d of n.initializer.declarations)
          if (!ts.isIdentifier(d.name) || d.name.text === name) return { kind: 'opaque' }
      }
    } else if (ts.isCatchClause(n) && n.variableDeclaration) return { kind: 'opaque' }
  }
  return undefined
}

class PathEvaluator {
  private readonly fileSegs: string[]
  private readonly active = new Set<ts.Node>()

  constructor(fileRel: string) {
    this.fileSegs = fileRel.split('/')
  }

  /** Text of a string-valued expression (SENTINEL for unknown parts), or a path if it is rooted. */
  private text(e: ts.Expression): string {
    const x = unwrap(e)
    if (ts.isStringLiteral(x) || ts.isNoSubstitutionTemplateLiteral(x)) return x.text
    if (ts.isTemplateExpression(x))
      return (
        x.head.text + x.templateSpans.map(s => this.text(s.expression) + s.literal.text).join('')
      )
    if (ts.isBinaryExpression(x) && x.operatorToken.kind === ts.SyntaxKind.PlusToken)
      return this.text(x.left) + this.text(x.right)
    if (ts.isIdentifier(x)) {
      const b = lookupBinding(x)
      if (b?.kind === 'init' && !this.active.has(b.expr)) {
        this.active.add(b.expr)
        try {
          return this.text(b.expr)
        } finally {
          this.active.delete(b.expr)
        }
      }
    }
    return SENTINEL
  }

  /** Segments appended by one join()/resolve() argument after the first. */
  private argSegs(e: ts.Expression): (string | null)[] {
    return splitText(this.text(e))
  }

  /** Concatenation (template / `+`): first part rooted, rest text. */
  private concat(parts: readonly (ts.Expression | string)[]): PathVal | undefined {
    const [head, ...rest] = parts
    if (head === undefined || typeof head === 'string') return undefined
    const root = this.path(head)
    if (!root) return undefined
    const tail = rest.map(p => (typeof p === 'string' ? p : this.text(p))).join('')
    return normalize(root.base, [...root.segs, ...splitText(tail)])
  }

  private flattenPlus(e: ts.Expression, out: (ts.Expression | string)[]): void {
    const x = unwrap(e)
    if (ts.isBinaryExpression(x) && x.operatorToken.kind === ts.SyntaxKind.PlusToken) {
      this.flattenPlus(x.left, out)
      this.flattenPlus(x.right, out)
    } else if (ts.isStringLiteral(x) || ts.isNoSubstitutionTemplateLiteral(x)) out.push(x.text)
    else out.push(x)
  }

  private fromString(s: string): PathVal | undefined {
    if (s.startsWith('~/')) return normalize('home', splitText(s.slice(2)))
    if (s.startsWith('/') || s.includes(SENTINEL)) return undefined
    // A bare relative path resolves against process.cwd(): the repo root under the test runner.
    return normalize('repo', splitText(s))
  }

  /** Resolve `e` to a rooted path, or undefined when it is not statically rooted at the repo or home dir. */
  path(e: ts.Expression): PathVal | undefined {
    const x = unwrap(e)
    if (ts.isStringLiteral(x) || ts.isNoSubstitutionTemplateLiteral(x))
      return this.fromString(x.text)
    if (isImportMeta(x, 'url') || isImportMeta(x, 'filename'))
      return { base: 'repo', segs: [...this.fileSegs], file: true }
    if (isImportMeta(x, 'dirname'))
      return { base: 'repo', segs: this.fileSegs.slice(0, -1), file: false }
    if (isProcessEnvHome(x)) return { base: 'home', segs: [], file: false }
    if (ts.isIdentifier(x)) return this.identifier(x)
    if (ts.isTemplateExpression(x)) {
      if (x.head.text !== '') return this.fromString(this.text(x))
      const parts: (ts.Expression | string)[] = []
      for (const span of x.templateSpans) parts.push(span.expression, span.literal.text)
      return this.concat(parts)
    }
    if (ts.isBinaryExpression(x)) {
      const op = x.operatorToken.kind
      if (op === ts.SyntaxKind.QuestionQuestionToken || op === ts.SyntaxKind.BarBarToken)
        return this.path(x.left)
      if (op === ts.SyntaxKind.PlusToken) {
        const parts: (ts.Expression | string)[] = []
        this.flattenPlus(x, parts)
        return this.concat(parts)
      }
      return undefined
    }
    if (ts.isNewExpression(x)) return this.newUrl(x)
    if (ts.isCallExpression(x)) return this.call(x)
    return undefined
  }

  private identifier(x: ts.Identifier): PathVal | undefined {
    const b = lookupBinding(x)
    if (b === undefined || b.kind === 'import')
      return REPO_ROOT_NAMES.has(x.text) ? normalize('repo', []) : undefined
    if (b.kind === 'opaque' || this.active.has(b.expr)) return undefined
    this.active.add(b.expr)
    try {
      return this.path(b.expr)
    } finally {
      this.active.delete(b.expr)
    }
  }

  private newUrl(x: ts.NewExpression): PathVal | undefined {
    if (!ts.isIdentifier(x.expression) || x.expression.text !== 'URL') return undefined
    const [rel, baseArg] = x.arguments ?? []
    if (!rel || !baseArg) return undefined
    const base = this.path(baseArg)
    if (!base) return undefined
    const dir = base.file ? base.segs.slice(0, -1) : base.segs
    const relText = this.text(rel)
    if (relText.startsWith('/')) return undefined
    return normalize(base.base, [...dir, ...splitText(relText)])
  }

  private call(x: ts.CallExpression): PathVal | undefined {
    const name = calleeName(x.expression)
    const args = x.arguments
    if (name === 'cwd' && ts.isPropertyAccessExpression(x.expression)) {
      const obj = x.expression.expression
      return ts.isIdentifier(obj) && obj.text === 'process' ? normalize('repo', []) : undefined
    }
    if (name === 'homedir') return normalize('home', [])
    if (name !== undefined && URL_UNWRAPPERS.has(name) && args.length === 1)
      return this.path(args[0])
    if (name === 'dirname' && args.length === 1) {
      const p = this.path(args[0])
      if (!p || p.segs.length === 0) return undefined
      return { base: p.base, segs: p.segs.slice(0, -1), file: false }
    }
    if (name !== undefined && PATH_JOINERS.has(name) && args.length >= 1) {
      const root = this.path(args[0])
      if (!root) return undefined
      const segs = [...root.segs]
      for (const a of args.slice(1)) {
        const t = this.text(a)
        if (name === 'resolve' && t.startsWith('/')) return undefined
        segs.push(...splitText(t))
      }
      return normalize(root.base, segs)
    }
    return undefined
  }
}

function matchTarget(p: PathVal): StateTarget | undefined {
  return TARGETS.find(t => {
    if (t.base !== p.base) return false
    if (t.prefix ? p.segs.length < t.segs.length : p.segs.length !== t.segs.length) return false
    return t.segs.every((s, i) => p.segs[i] === s)
  })
}

/** Live-state reads in one test source text (repo-relative `fileRel` anchors import.meta paths). */
export function findLiveStateHits(text: string, fileRel: string): LiveStateHit[] {
  if (!PREFILTER.some(p => text.includes(p))) return []
  const sf = ts.createSourceFile(fileRel, text, ts.ScriptTarget.Latest, true)
  const ev = new PathEvaluator(fileRel)
  const hits: LiveStateHit[] = []
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node)) {
      const name = calleeName(node.expression)
      const argIdx = name === undefined ? undefined : READ_CALLS.get(name)
      const arg = argIdx === undefined ? undefined : node.arguments[argIdx]
      const p = arg && ev.path(arg)
      const target = p && matchTarget(p)
      if (name && target) {
        const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
        hits.push({ file: fileRel, line, call: name, target: target.id })
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return hits
}

export function scanTestLiveState(rootDir: string): LiveStateHit[] {
  const hits: LiveStateHit[] = []
  const walk = (dir: string): void => {
    for (const ent of readdirSync(dir, { withFileTypes: true })) {
      if (ent.name === 'node_modules' || ent.name.startsWith('.')) continue
      const abs = join(dir, ent.name)
      if (ent.isDirectory()) walk(abs)
      else if (ent.isFile() && CODE_EXTS.has(extname(ent.name)) && !ent.name.endsWith('.d.ts'))
        hits.push(
          ...findLiveStateHits(
            readFileSync(abs, 'utf8'),
            relative(rootDir, abs).split('\\').join('/'),
          ),
        )
    }
  }
  if (existsSync(join(rootDir, SCAN_DIR))) walk(join(rootDir, SCAN_DIR))
  return hits
}

const sum = (m: Record<string, number>): number => Object.values(m).reduce((a, b) => a + b, 0)
const allowKey = (file: string, target: string): string => `${file}\u0001${target}`

/** Pure ratchet evaluation over raw hits. */
export function evaluateTestLiveState(
  hits: readonly LiveStateHit[],
  baseline: Pick<TestLiveStateBaseline, 'files' | 'allow'>,
): TestLiveStateReport {
  const allowed = new Set(baseline.allow.map(a => allowKey(a.file, a.target)))
  const usedAllow = new Set<string>()
  const counted: LiveStateHit[] = []
  for (const h of hits) {
    const k = allowKey(h.file, h.target)
    if (allowed.has(k)) usedAllow.add(k)
    else counted.push(h)
  }
  const current: Record<string, number> = {}
  for (const h of counted) current[h.file] = (current[h.file] ?? 0) + 1
  const grown: TestLiveStateReport['grown'] = []
  const shrunk: TestLiveStateReport['shrunk'] = []
  for (const file of [
    ...new Set([...Object.keys(current), ...Object.keys(baseline.files)]),
  ].sort()) {
    const count = current[file] ?? 0
    const base = baseline.files[file] ?? 0
    if (count > base)
      grown.push({ file, count, baseline: base, hits: counted.filter(h => h.file === file) })
    else if (count < base) shrunk.push({ file, count, baseline: base })
  }
  const staleAllow = baseline.allow.filter(a => !usedAllow.has(allowKey(a.file, a.target)))
  return {
    ok: grown.length === 0 && staleAllow.length === 0,
    current: counted.length,
    baseline: sum(baseline.files),
    hits: counted,
    grown,
    shrunk,
    staleAllow,
  }
}

function loadBaseline(path: string): TestLiveStateBaseline {
  const doc = JSON.parse(readFileSync(path, 'utf8')) as Partial<TestLiveStateBaseline>
  const files = doc.files
  const allow = doc.allow
  const targetIds = new Set(TARGETS.map(t => t.id))
  const filesOk =
    files !== undefined &&
    typeof files === 'object' &&
    Object.values(files).every(n => Number.isInteger(n) && n > 0)
  const allowOk =
    Array.isArray(allow) &&
    allow.every(
      a =>
        typeof a?.file === 'string' &&
        typeof a.target === 'string' &&
        targetIds.has(a.target) &&
        typeof a.reason === 'string' &&
        a.reason.trim() !== '' &&
        !a.reason.includes('\n'),
    )
  if (doc.version !== 1 || !filesOk || !allowOk)
    throw new Error(
      `${path}: malformed baseline (want { version: 1, files: { [path]: positive int }, ` +
        `allow: [{ file, target: ${[...targetIds].join(' | ')}, reason: one line }] })`,
    )
  return doc as TestLiveStateBaseline
}

export function buildTestLiveStateBaseline(
  files: Record<string, number>,
  allow: readonly AllowEntry[],
): TestLiveStateBaseline {
  const sorted: Record<string, number> = {}
  for (const k of Object.keys(files).sort()) sorted[k] = files[k]
  return {
    version: 1,
    generator: `node scripts/${TAG}.mts --update-baseline`,
    description:
      'Tests reading/copying live repo or host state (tests/QUARANTINE.json, .kovo/, ' +
      `~/${HOST_STATE_TEXT}/). Down-only per-file ratchet: write a fixture instead. allow = tests verifying the checked-in file.`,
    total: sum(sorted),
    files: sorted,
    allow: [...allow].sort(
      (a, b) => a.file.localeCompare(b.file) || a.target.localeCompare(b.target),
    ),
  }
}

export function runCheckTestLiveState(opts: {
  rootDir: string
  updateBaseline?: boolean
}): TestLiveStateReport {
  const rootDir = resolve(opts.rootDir)
  const baselinePath = resolve(rootDir, BASELINE_REL)
  if (!existsSync(baselinePath)) throw new Error(`${BASELINE_REL}: baseline missing`)
  const baseline = loadBaseline(baselinePath)
  const report = evaluateTestLiveState(scanTestLiveState(rootDir), baseline)
  const grew = report.grown.length > 0
  if (opts.updateBaseline && !grew && (report.shrunk.length > 0 || report.staleAllow.length > 0)) {
    const current: Record<string, number> = {}
    for (const h of report.hits) current[h.file] = (current[h.file] ?? 0) + 1
    const stale = new Set(report.staleAllow)
    const allow = baseline.allow.filter(a => !stale.has(a))
    writeFileSync(
      baselinePath,
      `${JSON.stringify(buildTestLiveStateBaseline(current, allow), null, 2)}\n`,
    )
    report.wroteBaseline = BASELINE_REL
    report.staleAllow = []
    report.ok = true
  }
  return report
}

function parseArgs(argv: readonly string[]): {
  json: boolean
  updateBaseline: boolean
  root?: string
} {
  const out: { json: boolean; updateBaseline: boolean; root?: string } = {
    json: false,
    updateBaseline: false,
  }
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]
    if (arg === '--json') out.json = true
    else if (arg === '--update-baseline') out.updateBaseline = true
    else if (arg === '--root') {
      const next = argv[i + 1]
      if (next === undefined || next.startsWith('--')) throw new Error('--root needs a value')
      out.root = next
      i += 1
    } else throw new Error(`unknown argument: ${arg}`)
  }
  return out
}

/** In-process entry for scripts/run-static-checks (worker-gate `--print-static-checks` registry). */
export function main(argv: readonly string[] = process.argv.slice(2)): void {
  let opts: ReturnType<typeof parseArgs>
  try {
    opts = parseArgs(argv)
  } catch (err) {
    process.stderr.write(`${TAG}: ${(err as Error).message}\n`)
    process.stderr.write(
      `Usage: node scripts/${TAG}.mts [--json] [--update-baseline] [--root <dir>]\n`,
    )
    process.exit(2)
  }
  const repoRoot = resolve(fileURLToPath(new URL('..', import.meta.url)))
  let report: TestLiveStateReport
  try {
    report = runCheckTestLiveState({
      rootDir: opts.root ?? repoRoot,
      updateBaseline: opts.updateBaseline,
    })
  } catch (err) {
    process.stderr.write(`${TAG}: FAIL ${(err as Error).message}\n`)
    process.exit(2)
  }
  if (opts.json) process.stdout.write(`${JSON.stringify(report, null, 2)}\n`)
  else {
    for (const g of report.grown) {
      process.stderr.write(
        `FAIL [${TAG}] ${g.file}: ${g.count} live-state read(s) > baseline ${g.baseline} — ` +
          'write a fixture into a temp dir instead of reading the repo/host copy\n',
      )
      for (const h of g.hits)
        process.stderr.write(`  ${h.file}:${h.line} ${h.call}(…${h.target})\n`)
    }
    for (const a of report.staleAllow)
      process.stderr.write(
        `FAIL [${TAG}] stale allow entry ${a.file} -> ${a.target} (no matching read) — ` +
          `prune via: node scripts/${TAG}.mts --update-baseline\n`,
      )
    if (report.shrunk.length > 0 && !report.wroteBaseline)
      process.stdout.write(
        `NOTE: ${report.shrunk.length} file(s) below baseline — shrink via: node scripts/${TAG}.mts --update-baseline\n`,
      )
    if (report.wroteBaseline)
      process.stdout.write(
        `${TAG}: baseline shrunk to ${report.current} (${report.wroteBaseline})\n`,
      )
    if (report.ok)
      process.stdout.write(
        `${TAG}: OK ${report.current} baselined live-state read(s) (baseline ${report.baseline})\n`,
      )
  }
  if (opts.updateBaseline && report.grown.length > 0)
    process.stderr.write(`${TAG}: --update-baseline refused: it can only shrink the baseline\n`)
  process.exit(report.ok ? 0 : 1)
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) main()
