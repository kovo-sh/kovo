// @kernel
/**
 * C-BIND-2G static guard: every confirmation-kernel site that selects a control, denied witness, baseline or readback
 * to cite reaches the evidence-binding layer (`bindEvidence`, `src/server/kernel/support/evidence-binding.ts`) or is
 * exempt with a one-line reason in `scripts/evidence-binding-baseline.json`, whose `unbound` list stays empty.
 *
 * Everything is derived from the AST, never from a hand list:
 *   - sites: every top-level function of a kernel-manifest file named by a citation-selection verb (`evaluate*`,
 *     `assess*`, `verify*`, `select*`, `find*`; composite / receipt verifiers are `verify*`) whose body reads a cited
 *     evidence field (`*ExchangeId(s)`, `steps`, `hops`, `cited*`), plus every `evaluate*` export the manifest registers;
 *   - binding layer: `bindEvidence` plus every imported predicate whose result decides a bound / unbound branch inside
 *     `bindEvidence`'s own call closure, which spans its operation leaf `observed-operation.ts` (its dimension
 *     delegates; normalizers and decoders are not decisions);
 *   - binding: the site reaches the binding layer through the kernel call graph (imports resolved across files).
 * New oracle entries (`src/server/kernel/oracles/*.ts`, layer `k3`) must import the evidence-binding module, directly or
 * through a leaf module (`oracles/<dir>/**`, layer `k2`) they import a value from; leaves are helpers, not standalone
 * oracles, and their citation sites are still checked one by one. Validated live-shim split targets are verbatim moves,
 * not new files; the legacy set is down-only.
 * Conserved 1-to-1 live-shim keys: a validated `liveShimUntil` split (`scripts/path-moves.json`) moves `<from>::<fn>`
 * verbatim into one target, so every `<member>::<fn>` id compares under its group's canonical key (a baseline entry
 * keyed on `from` or on the target both match); two current ids colliding on one key fail closed.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, posix, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript-v6'
import { CONFIRMATION_ENTRY_ROOTS } from '../scripts/gen-kernel-manifest.ts'
import {
  canonicalLiveShimGroup,
  liveShimSplits,
  loadLiveShimPooling,
  loadRepoMoveLedger,
} from '../scripts/lib/path-aliases.ts'
import { gitScript } from './helpers/git-script.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const BASELINE_REL = 'scripts/evidence-binding-baseline.json'
const BINDING_MODULE = 'src/server/kernel/support/evidence-binding.ts'
const BIND_FN = `${BINDING_MODULE}::bindEvidence`
/** The binding implementation's own operation leaf (shared with the v8 families, which cannot import the primitive). */
const BINDING_LEAF = 'src/server/kernel/support/observed-operation.ts'
const BINDING_IMPL = [BINDING_MODULE, BINDING_LEAF]
const ORACLE_DIR = 'src/server/kernel/oracles/'
/** `scripts/layer-map.json`: `oracles/*.ts` are `k3` oracle entries, `oracles/<dir>/**` their `k2` leaf modules. */
const isOracleEntry = (file: string): boolean => posix.dirname(file) === ORACLE_DIR.slice(0, -1)
const isOracleLeaf = (file: string): boolean => file.startsWith(ORACLE_DIR) && !isOracleEntry(file)
const EVALUATOR_EXPORT_RE = /^evaluate[A-Z]\w*$/
const SITE_NAME_RE = /^(?:evaluate|assess|verify|select|find)[A-Z]\w*$/
const CITED_FIELD_RE = /^(?:\w*ExchangeIds?|steps|hops|cited\w*)$/

interface Baseline {
  readonly unbound: readonly string[]
  readonly exempt: Readonly<Record<string, string>>
  /** Bound sites that still hold a ticketed unbound selection (the guard binds per function, not per selection). */
  readonly residualSelections: Readonly<Record<string, string>>
  readonly oracleFilesWithoutBindingImport: readonly string[]
}
interface ManifestEntry {
  readonly file: string
  readonly matchedExports: readonly string[]
}
interface FnNode {
  readonly id: string
  readonly name: string
  readonly cites: boolean
  readonly refs: ReadonlySet<string>
}
interface ModuleIr {
  readonly imports: ReadonlyMap<string, string>
  readonly reexports: ReadonlyMap<string, string>
  readonly fns: readonly FnNode[]
  /** Top-level function-like nodes by name (class methods as `Class.method`), for the per-selection scan. */
  readonly nodes: ReadonlyMap<string, ts.Node>
  readonly sf: ts.SourceFile
  readonly importsBindingModule: boolean
}
type SourceOf = (file: string) => string | null

const isStringArray = (x: unknown): x is string[] =>
  Array.isArray(x) && x.every(v => typeof v === 'string')

const parseBaseline = (text: string): Baseline => {
  const raw = JSON.parse(text) as Record<string, unknown>
  assert.ok(isStringArray(raw.unbound), 'baseline.unbound must be a string array')
  assert.ok(
    isStringArray(raw.oracleFilesWithoutBindingImport),
    'baseline.oracleFilesWithoutBindingImport must be a string array',
  )
  const reasons = (key: 'exempt' | 'residualSelections'): Record<string, string> => {
    const map = raw[key]
    assert.ok(map && typeof map === 'object' && !Array.isArray(map), `baseline.${key} map`)
    for (const [id, why] of Object.entries(map))
      assert.ok(
        typeof why === 'string' &&
          why.trim().length >= 12 &&
          !why.includes('\n') &&
          why.length <= 200,
        `baseline.${key}[${id}] needs a one-line reason`,
      )
    return map as Record<string, string>
  }
  const residualSelections = reasons('residualSelections')
  for (const [id, why] of Object.entries(residualSelections))
    assert.match(
      why,
      /^[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+: /,
      `residualSelections[${id}] must name a ticket`,
    )
  return {
    unbound: raw.unbound,
    exempt: reasons('exempt'),
    residualSelections,
    oracleFilesWithoutBindingImport: raw.oracleFilesWithoutBindingImport,
  }
}

const resolveSpecifier = (from: string, spec: string): string | null =>
  spec.startsWith('.') ? posix.normalize(posix.join(posix.dirname(from), spec)) : null

/** Module IR: value imports / re-exports (local name -> `file::export`) and every top-level function's references. */
function moduleIr(file: string, text: string): ModuleIr {
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true)
  const imports = new Map<string, string>()
  const reexports = new Map<string, string>()
  const locals = new Map<string, ts.Node>()
  let importsBindingModule = false
  for (const stmt of sf.statements) {
    if (ts.isImportDeclaration(stmt) && ts.isStringLiteral(stmt.moduleSpecifier)) {
      const target = resolveSpecifier(file, stmt.moduleSpecifier.text)
      if (target === BINDING_MODULE) importsBindingModule = true
      const named = stmt.importClause?.namedBindings
      if (!target || stmt.importClause?.isTypeOnly || !named || !ts.isNamedImports(named)) continue
      for (const el of named.elements)
        if (!el.isTypeOnly)
          imports.set(el.name.text, `${target}::${(el.propertyName ?? el.name).text}`)
    } else if (ts.isExportDeclaration(stmt) && stmt.moduleSpecifier && !stmt.isTypeOnly) {
      const target = ts.isStringLiteral(stmt.moduleSpecifier)
        ? resolveSpecifier(file, stmt.moduleSpecifier.text)
        : null
      const clause = stmt.exportClause
      if (!target || !clause || !ts.isNamedExports(clause)) continue
      for (const el of clause.elements)
        if (!el.isTypeOnly)
          reexports.set(el.name.text, `${target}::${(el.propertyName ?? el.name).text}`)
    } else if (ts.isExportDeclaration(stmt) && !stmt.moduleSpecifier && !stmt.isTypeOnly) {
      // Local alias `export { impl as name }`: `name` resolves to this module's `impl`.
      const clause = stmt.exportClause
      if (!clause || !ts.isNamedExports(clause)) continue
      for (const el of clause.elements)
        if (!el.isTypeOnly && el.propertyName)
          reexports.set(el.name.text, `${file}::${el.propertyName.text}`)
    } else if (ts.isFunctionDeclaration(stmt) && stmt.name && stmt.body) {
      locals.set(stmt.name.text, stmt)
    } else if (ts.isVariableStatement(stmt)) {
      for (const d of stmt.declarationList.declarations)
        if (
          ts.isIdentifier(d.name) &&
          d.initializer &&
          (ts.isArrowFunction(d.initializer) || ts.isFunctionExpression(d.initializer))
        )
          locals.set(d.name.text, d.initializer)
    } else if (ts.isClassDeclaration(stmt) && stmt.name) {
      for (const m of stmt.members)
        if (ts.isMethodDeclaration(m) && m.body && ts.isIdentifier(m.name))
          locals.set(`${stmt.name.text}.${m.name.text}`, m)
    }
  }
  const fns: FnNode[] = []
  for (const [name, node] of locals) {
    let cites = false
    const refs = new Set<string>()
    const visit = (n: ts.Node): void => {
      if (ts.isPropertyAccessExpression(n) && CITED_FIELD_RE.test(n.name.text)) cites = true
      if (ts.isBindingElement(n)) {
        const key = n.propertyName ?? n.name
        if (ts.isIdentifier(key) && CITED_FIELD_RE.test(key.text)) cites = true
      }
      if (ts.isIdentifier(n) && !(ts.isPropertyAccessExpression(n.parent) && n.parent.name === n)) {
        const target = imports.get(n.text) ?? (locals.has(n.text) ? `${file}::${n.text}` : null)
        if (target) refs.add(target)
      }
      ts.forEachChild(n, visit)
    }
    ts.forEachChild(node, visit)
    fns.push({ id: `${file}::${name}`, name, cites, refs })
  }
  return { imports, reexports, fns, nodes: locals, sf, importsBindingModule }
}

/**
 * Imported predicates whose call result decides a branch (if / ternary / `!` / `&&` / `||`) in a closure. The closure
 * follows local calls and calls into the binding implementation's other modules ({@link BINDING_IMPL}), where each
 * decision resolves through that module's own imports.
 */
function decisionDelegates(sourceOf: SourceOf, file: string, rootFn: string): Set<string> {
  const mods = new Map<string, { ir: ModuleIr; bodies: Map<string, ts.Node> }>()
  const modOf = (f: string) => {
    if (!mods.has(f)) {
      const text = sourceOf(f)
      if (text === null) return null
      const sf = ts.createSourceFile(f, text, ts.ScriptTarget.Latest, true)
      const bodies = new Map<string, ts.Node>()
      for (const stmt of sf.statements) {
        if (ts.isFunctionDeclaration(stmt) && stmt.name && stmt.body)
          bodies.set(stmt.name.text, stmt)
        if (ts.isVariableStatement(stmt))
          for (const d of stmt.declarationList.declarations)
            if (ts.isIdentifier(d.name) && d.initializer) bodies.set(d.name.text, d.initializer)
      }
      mods.set(f, { ir: moduleIr(f, text), bodies })
    }
    return mods.get(f)!
  }
  const out = new Set<string>()
  const implTarget = (target: string): string | null =>
    BINDING_IMPL.includes(target.slice(0, target.lastIndexOf('::'))) ? target : null
  const seen = new Set<string>()
  const walkFn = (f: string, name: string): void => {
    const mod = modOf(f)
    const body = mod?.bodies.get(name)
    if (!mod || !body || seen.has(`${f}::${name}`)) return
    seen.add(`${f}::${name}`)
    const decide = (e: ts.Expression): void => {
      if (ts.isParenthesizedExpression(e)) return decide(e.expression)
      if (ts.isPrefixUnaryExpression(e) && e.operator === ts.SyntaxKind.ExclamationToken)
        return decide(e.operand)
      if (
        ts.isBinaryExpression(e) &&
        (e.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken ||
          e.operatorToken.kind === ts.SyntaxKind.BarBarToken)
      ) {
        decide(e.left)
        return decide(e.right)
      }
      if (ts.isCallExpression(e) && ts.isIdentifier(e.expression)) {
        const target = mod.ir.imports.get(e.expression.text)
        if (target) out.add(target)
      }
    }
    const visit = (n: ts.Node): void => {
      if (ts.isIfStatement(n)) decide(n.expression)
      if (ts.isConditionalExpression(n)) decide(n.condition)
      if (ts.isCallExpression(n) && ts.isIdentifier(n.expression)) {
        const callee = n.expression.text
        const target = implTarget(mod.ir.imports.get(callee) ?? '')
        if (target)
          walkFn(
            target.slice(0, target.lastIndexOf('::')),
            target.slice(target.lastIndexOf('::') + 2),
          )
        else walkFn(f, callee)
      }
      ts.forEachChild(n, visit)
    }
    visit(body)
  }
  walkFn(file, rootFn)
  return out
}

/**
 * Per-selection scan (BH85). A selection is a raw comparison (`===` / `!==` / `==` / `!=`) of two request-identity
 * projections drawn from distinct roots (two exchanges, steps or facts): a read of a `method` / `route` /
 * `pathAndQuery` / `operationKey` / `opId` field, a call, normalizer or local that carries one, or a helper whose
 * returned value projects one. A raw comparator (a helper whose returned value is such an unbound comparison, e.g.
 * `sameRoute`) makes every call of it a selection too. A selection binds only when a sibling `&&` conjunct reaches the
 * binding layer; an `||` alternative or a binding elsewhere in the function never does (the per-function gap).
 */
const IDENTITY_FIELD_RE = /^(?:method|route|pathAndQuery|operationKey|opId)$/
const EQUALITY_OPS: ReadonlySet<ts.SyntaxKind> = new Set([
  ts.SyntaxKind.EqualsEqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsEqualsToken,
  ts.SyntaxKind.EqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsToken,
])
interface Selection {
  readonly fn: string
  readonly line: number
  readonly bound: boolean
}
const unwrap = (e: ts.Node): ts.Node =>
  ts.isParenthesizedExpression(e) || ts.isNonNullExpression(e) || ts.isAsExpression(e)
    ? unwrap(e.expression)
    : e
const rootOf = (e: ts.Node): string => {
  let n = unwrap(e)
  while (
    ts.isPropertyAccessExpression(n) ||
    ts.isElementAccessExpression(n) ||
    ts.isCallExpression(n)
  )
    n = unwrap(n.expression)
  return ts.isIdentifier(n) ? n.text : ''
}
const isLogical = (n: ts.Node, op: ts.SyntaxKind): n is ts.BinaryExpression =>
  ts.isBinaryExpression(n) && n.operatorToken.kind === op

function scanSelections(
  files: readonly string[],
  irOf: (file: string) => ModuleIr | null,
  canonical: (id: string) => string,
  reachesLayer: (id: string) => boolean,
  skip: (id: string) => boolean,
): Selection[] {
  const refOf = (file: string, name: string): string | null => {
    const ir = irOf(file)
    if (!ir) return null
    const raw = ir.nodes.has(name) ? `${file}::${name}` : ir.imports.get(name)
    return raw ? canonical(raw) : null
  }
  const nodeOf = (id: string): ts.Node | undefined => {
    const sep = id.lastIndexOf('::')
    return irOf(id.slice(0, sep))?.nodes.get(id.slice(sep + 2))
  }
  const fileOf = (id: string): string => id.slice(0, id.lastIndexOf('::'))
  const projectorMemo = new Map<string, boolean>()
  /** Root of a request-identity projection (`''` = unknown root), `null` when `e` projects none. */
  const project = (
    file: string,
    e0: ts.Node,
    locals: ReadonlyMap<string, string>,
  ): string | null => {
    const e = unwrap(e0)
    if (ts.isPropertyAccessExpression(e))
      return IDENTITY_FIELD_RE.test(e.name.text) ? rootOf(e.expression) : null
    if (ts.isElementAccessExpression(e)) return project(file, e.expression, locals)
    if (
      isLogical(e, ts.SyntaxKind.QuestionQuestionToken) ||
      isLogical(e, ts.SyntaxKind.BarBarToken)
    )
      return project(file, e.left, locals) ?? project(file, e.right, locals)
    if (ts.isIdentifier(e))
      return locals.get(e.text) ?? (IDENTITY_FIELD_RE.test(e.text) ? '' : null)
    if (!ts.isCallExpression(e)) return null
    if (ts.isPropertyAccessExpression(e.expression)) {
      const receiver = project(file, e.expression.expression, locals)
      if (receiver !== null) return receiver
    }
    for (const arg of e.arguments) {
      const r = project(file, arg, locals)
      if (r !== null) return r
    }
    const ref = ts.isIdentifier(e.expression) ? refOf(file, e.expression.text) : null
    return ref && isProjector(ref) ? (e.arguments[0] ? rootOf(e.arguments[0]) : '') : null
  }
  const localsOf = (file: string, fn: ts.Node): Map<string, string> => {
    const decls: Array<readonly [string, ts.Expression]> = []
    const out = new Map<string, string>()
    const visit = (n: ts.Node): void => {
      if (ts.isVariableDeclaration(n) && n.initializer) {
        if (ts.isIdentifier(n.name)) decls.push([n.name.text, n.initializer])
        else
          for (const el of n.name.elements) {
            if (!ts.isBindingElement(el) || !ts.isIdentifier(el.name)) continue
            const key =
              el.propertyName && ts.isIdentifier(el.propertyName) ? el.propertyName : el.name
            if (IDENTITY_FIELD_RE.test(key.text)) out.set(el.name.text, rootOf(n.initializer))
          }
      }
      ts.forEachChild(n, visit)
    }
    visit(fn)
    for (let grew = true; grew;) {
      grew = false
      for (const [name, init] of decls) {
        const r = out.has(name) ? null : project(file, init, out)
        if (r !== null) grew = Boolean(out.set(name, r))
      }
    }
    return out
  }
  /** Returned expressions of a function-like node (its concise body, or each `return` outside nested functions). */
  const returnsOf = (fn: ts.Node): ts.Node[] => {
    const body = (fn as ts.FunctionLikeDeclaration).body
    if (!body) return []
    if (!ts.isBlock(body)) return [body]
    const out: ts.Node[] = []
    const visit = (n: ts.Node): void => {
      if (ts.isFunctionLike(n)) return
      if (ts.isReturnStatement(n) && n.expression) out.push(n.expression)
      ts.forEachChild(n, visit)
    }
    ts.forEachChild(body, visit)
    return out
  }
  function isProjector(id: string): boolean {
    if (!projectorMemo.has(id)) {
      projectorMemo.set(id, false)
      const node = nodeOf(id)
      const locals = node ? localsOf(fileOf(id), node) : new Map<string, string>()
      const hit = node ? returnsOf(node).some(r => project(fileOf(id), r, locals) !== null) : false
      projectorMemo.set(id, hit)
    }
    return projectorMemo.get(id)!
  }
  /** Climb `!` / parens / `&&` / `||`: bound only when a sibling `&&` conjunct reaches the binding layer. */
  const climb = (file: string, n: ts.Node): { bound: boolean; top: ts.Node } => {
    const binds = (e: ts.Node): boolean => {
      let hit = false
      const visit = (x: ts.Node): void => {
        if (hit) return
        const ref = ts.isIdentifier(x) ? refOf(file, x.text) : null
        if (ref && reachesLayer(ref)) hit = true
        else ts.forEachChild(x, visit)
      }
      visit(e)
      return hit
    }
    let cur = n
    for (;;) {
      const p = cur.parent
      const and = isLogical(p, ts.SyntaxKind.AmpersandAmpersandToken)
      if (and && binds(p.left === cur ? p.right : p.left)) return { bound: true, top: p }
      if (
        and ||
        isLogical(p, ts.SyntaxKind.BarBarToken) ||
        ts.isParenthesizedExpression(p) ||
        (ts.isPrefixUnaryExpression(p) && p.operator === ts.SyntaxKind.ExclamationToken)
      )
        cur = p
      else return { bound: false, top: cur }
    }
  }
  const ids = files.flatMap(f => [...(irOf(f)?.nodes.keys() ?? [])].map(n => `${f}::${n}`))
  const comparators = new Set<string>()
  const scan = (): Selection[] => {
    const out: Selection[] = []
    for (const id of ids.filter(x => !skip(x))) {
      const file = fileOf(id),
        node = nodeOf(id)!,
        locals = localsOf(file, node),
        returned = new Set(returnsOf(node))
      const visit = (n: ts.Node): void => {
        let hit = false
        if (ts.isBinaryExpression(n) && EQUALITY_OPS.has(n.operatorToken.kind)) {
          const l = project(file, n.left, locals)
          const r = l === null ? null : project(file, n.right, locals)
          hit = l !== null && r !== null && (l === '' || r === '' || l !== r)
        } else if (ts.isCallExpression(n) && ts.isIdentifier(n.expression)) {
          const ref = refOf(file, n.expression.text)
          hit = ref !== null && comparators.has(ref)
        }
        if (hit) {
          const { bound, top } = climb(file, n)
          if (!bound && returned.has(top)) comparators.add(id)
          const line = irOf(file)!.sf.getLineAndCharacterOfPosition(n.getStart()).line + 1
          out.push({ fn: id, line, bound })
        }
        ts.forEachChild(n, visit)
      }
      visit(node)
    }
    return out
  }
  for (let size = -1; size !== comparators.size;) {
    size = comparators.size
    scan()
  }
  return scan()
}

interface Coverage {
  readonly layer: ReadonlySet<string>
  readonly sites: readonly string[]
  readonly bound: ReadonlySet<string>
  /** Oracle entries where neither the entry nor a leaf module it imports a value from imports the binding module. */
  readonly oracleFilesWithoutImport: readonly string[]
  readonly selections: readonly Selection[]
  /** Functions holding at least one selection that does not bind (sorted, unique). */
  readonly unboundSelections: readonly string[]
}

/** Derive sites, the binding layer and reachability over `files` (plus any file their imports name). */
function analyzeCoverage(
  files: readonly string[],
  sourceOf: SourceOf,
  registeredEvaluators: readonly string[],
): Coverage {
  assert.ok(sourceOf(BINDING_MODULE) !== null, `${BINDING_MODULE} must exist`)
  const layer = decisionDelegates(sourceOf, BINDING_MODULE, 'bindEvidence')
  layer.add(BIND_FN)
  const irs = new Map<string, ModuleIr | null>()
  const irOf = (file: string): ModuleIr | null => {
    if (!irs.has(file)) {
      const text = sourceOf(file)
      irs.set(file, text === null ? null : moduleIr(file, text))
    }
    return irs.get(file)!
  }
  const fnById = new Map<string, FnNode>()
  for (const file of files) for (const fn of irOf(file)?.fns ?? []) fnById.set(fn.id, fn)
  const canonical = (id: string, depth = 0): string => {
    const sep = id.lastIndexOf('::')
    const ir = depth < 8 ? irOf(id.slice(0, sep)) : null
    const via = ir?.reexports.get(id.slice(sep + 2))
    return via ? canonical(via, depth + 1) : id
  }
  const memo = new Map<string, boolean>()
  const reaches = (raw: string, stack: Set<string>): boolean => {
    const id = canonical(raw)
    if (layer.has(id)) return true
    if (memo.has(id)) return memo.get(id)!
    if (stack.has(id)) return false
    const fn = fnById.get(id)
    if (!fn) return false
    stack.add(id)
    const hit = [...fn.refs].some(ref => reaches(ref, stack))
    stack.delete(id)
    if (hit || stack.size === 0) memo.set(id, hit)
    return hit
  }
  const valueImportsOf = (file: string): Set<string> => {
    const ids = [...(irOf(file)?.imports.values() ?? [])]
    return new Set(ids.map(id => id.slice(0, id.lastIndexOf('::'))))
  }
  /** An oracle unit is its entry plus the leaf modules the entry imports a value from (a type edge runs no check). */
  const unitImportsBinding = (entry: string): boolean =>
    irOf(entry)?.importsBindingModule !== false ||
    [...valueImportsOf(entry)].some(
      leaf => isOracleLeaf(leaf) && valueImportsOf(leaf).has(BINDING_MODULE),
    )
  const sites = new Set(registeredEvaluators)
  for (const fn of fnById.values()) if (SITE_NAME_RE.test(fn.name) && fn.cites) sites.add(fn.id)
  const sorted = [...sites].sort()
  // The binding implementation (layer members and everything they call) and the primitive's own module are no sites.
  const implementation = new Set<string>()
  const pending = [...layer]
  for (let id = pending.pop(); id !== undefined; id = pending.pop()) {
    if (implementation.has(id)) continue
    implementation.add(id)
    pending.push(...[...(fnById.get(id)?.refs ?? [])].map(ref => canonical(ref)))
  }
  const selections = scanSelections(
    files,
    irOf,
    canonical,
    id => reaches(id, new Set()),
    id => implementation.has(id) || BINDING_IMPL.some(m => id.startsWith(`${m}::`)),
  )
  return {
    layer,
    sites: sorted,
    bound: new Set(sorted.filter(id => reaches(id, new Set()))),
    oracleFilesWithoutImport: files.filter(f => isOracleEntry(f) && !unitImportsBinding(f)).sort(),
    selections,
    unboundSelections: [...new Set(selections.filter(x => !x.bound).map(x => x.fn))].sort(),
  }
}

const repoSource: SourceOf = file => {
  try {
    return readFileSync(join(REPO_ROOT, file), 'utf8')
  } catch {
    return null
  }
}

function manifest(): { files: string[]; evaluators: string[] } {
  const m = JSON.parse(readFileSync(join(REPO_ROOT, 'scripts/kernel-manifest.json'), 'utf8')) as {
    files: string[]
    entries: ManifestEntry[]
  }
  const evaluators = new Set<string>()
  for (const e of m.entries)
    for (const sym of e.matchedExports)
      if (EVALUATOR_EXPORT_RE.test(sym)) evaluators.add(`${e.file}::${sym}`)
  return { files: m.files, evaluators: [...evaluators].sort() }
}

/**
 * The legacy oracle-file list at the base (`null` outside git, or before the list existed). The base is the commit named
 * by `explicit` (`KOVO_GATE_BASE_REF`), else the merge base of HEAD and `main`: an entry that `main` has dropped since a
 * release branch left it is no addition of that branch.
 */
function baseLegacyOracleFiles(root: string, explicit: string): string[] | null {
  const git = (...args: string[]) => spawnSync('git', ['-C', root, ...args], { encoding: 'utf8' })
  if (git('rev-parse', '--is-inside-work-tree').stdout.trim() !== 'true') return null
  const ref = git('rev-parse', '--verify', '--quiet', `${explicit || 'main'}^{commit}`)
  if (ref.status !== 0) {
    assert.equal(explicit, '', `KOVO_GATE_BASE_REF ${explicit} does not resolve to a commit`)
    return null
  }
  const named = ref.stdout.trim()
  const base = explicit ? named : git('merge-base', 'HEAD', named).stdout.trim()
  assert.notEqual(base, '', 'HEAD and main have no merge base here: fetch the full history')
  const shown = git('show', `${base}:${BASELINE_REL}`)
  if (shown.status !== 0) return null
  const list = (JSON.parse(shown.stdout) as Record<string, unknown>).oracleFilesWithoutBindingImport
  return isStringArray(list) ? list : null
}

/** The entries of `listed` that the base does not have; none when there is no base to compare with. */
function addedLegacyOracleFiles(root: string, explicit: string, listed: readonly string[]) {
  const base = baseLegacyOracleFiles(root, explicit)
  return base === null ? [] : listed.filter(f => !base.includes(f))
}

/** `file::fn` -> its live-shim group's canonical `from::fn` (identity outside a validated split). */
const pooling = loadLiveShimPooling(REPO_ROOT)
const keyOf = (id: string): string => {
  const sep = id.lastIndexOf('::')
  return `${canonicalLiveShimGroup(id.slice(0, sep), pooling)}${id.slice(sep)}`
}
/** Keys of `ids`, failing closed when two ids collide on one key (a split may not duplicate a baselined function). */
const uniqueKeys = (ids: readonly string[], what: string): string[] => {
  const keys = ids.map(keyOf)
  assert.deepEqual(
    keys.filter((k, i) => keys.indexOf(k) !== i),
    [],
    `${what}: two ids share one live-shim key (conserved 1-to-1)`,
  )
  return keys.sort()
}

describe('kernel evidence-binding coverage guard (@kernel)', () => {
  const { files, evaluators } = manifest()
  const baseline = parseBaseline(readFileSync(join(REPO_ROOT, BASELINE_REL), 'utf8'))
  const cov = analyzeCoverage(files, repoSource, evaluators)
  const siteKeys = new Set(cov.sites.map(keyOf))
  const boundKeys = new Set([...cov.bound].map(keyOf))

  it('derives the binding layer from bindEvidence: decision delegates only, never normalizers', () => {
    assert.ok(cov.layer.has(BIND_FN))
    assert.ok(cov.layer.size >= 6, `binding layer yielded only ${cov.layer.size} members`)
    const imported = new Set(
      BINDING_IMPL.flatMap(m => [...moduleIr(m, repoSource(m)!).imports.values()]),
    )
    for (const id of cov.layer)
      assert.ok(id === BIND_FN || imported.has(id), `${id} is no import of the primitive`)
    for (const id of cov.layer)
      assert.doesNotMatch(id, /::(?:normalize|decode|credentialHeaderEntries)/)
  })

  it('derives every citation-selection site, including the manifest evaluators and entry roots', () => {
    assert.ok(cov.sites.length >= 55, `derived only ${cov.sites.length} sites`)
    for (const root of CONFIRMATION_ENTRY_ROOTS)
      for (const sym of root.symbols.filter(s => EVALUATOR_EXPORT_RE.test(s)))
        assert.ok(
          evaluators.some(id => keyOf(id) === keyOf(`${root.file}::${sym}`)),
          `${root.file}::${sym} missing from manifest`,
        )
    for (const id of evaluators) assert.ok(siteKeys.has(keyOf(id)), `${id} not covered`)
    for (const verb of ['assess', 'verify', 'select', 'find'])
      assert.ok(
        cov.sites.some(id => id.split('::')[1]!.startsWith(verb)),
        `no ${verb}* site derived`,
      )
    assert.ok(
      boundKeys.has(
        keyOf('src/server/kernel/oracles/anti-abuse-parity.ts::evaluateAntiAbuseParity'),
      ),
    )
  })

  it('every site binds or carries a one-line exemption; the unbound baseline is empty and exemptions are exact', () => {
    assert.deepEqual(
      baseline.unbound,
      [],
      `${BASELINE_REL} unbound must stay empty: bind new sites`,
    )
    const unbound = uniqueKeys(
      cov.sites.filter(id => !cov.bound.has(id)),
      'unbound sites',
    )
    const exempt = uniqueKeys(Object.keys(baseline.exempt), `${BASELINE_REL} exempt`)
    const unboundSelections = cov.unboundSelections.map(keyOf)
    assert.deepEqual(
      unbound.filter(id => !exempt.includes(id)),
      [],
      'citation sites that neither reach bindEvidence nor carry an exemption reason (bind them)',
    )
    assert.deepEqual(
      exempt.filter(id => !unbound.includes(id) && !unboundSelections.includes(id)),
      [],
      `stale ${BASELINE_REL} exemptions (now bound, renamed or deleted): prune them`,
    )
  })

  it('every request-identity selection binds through the layer, is exempt, or is a ticketed residual (exact)', () => {
    const exempt = new Set(uniqueKeys(Object.keys(baseline.exempt), `${BASELINE_REL} exempt`))
    const residual = uniqueKeys(
      Object.keys(baseline.residualSelections),
      `${BASELINE_REL} residualSelections`,
    )
    const unboundSelections = uniqueKeys(cov.unboundSelections, 'unbound selections')
    assert.ok(cov.selections.length >= 150, `derived only ${cov.selections.length} selections`)
    assert.ok(
      cov.selections.some(x => x.bound),
      'no bound selection derived',
    )
    assert.deepEqual(
      unboundSelections.filter(id => !exempt.has(id) && !residual.includes(id)),
      [],
      'raw method/route/path/operation selections outside bindEvidence: bind them, or exempt / ticket them',
    )
    assert.deepEqual(
      residual.filter(id => exempt.has(id) || !unboundSelections.includes(id)),
      [],
      `stale or doubly listed ${BASELINE_REL} residualSelections (now bound, renamed or exempt): prune them`,
    )
    // Residual and exemption reasons pin the exact count, so a new raw selection inside a listed function still fails.
    const reasons = new Map(
      [...Object.entries(baseline.exempt), ...Object.entries(baseline.residualSelections)].map(
        ([id, reason]) => [keyOf(id), reason] as const,
      ),
    )
    const reasonOf = (id: string): string => reasons.get(keyOf(id)) ?? ''
    const counted = cov.unboundSelections.filter(id => {
      const n = cov.selections.filter(x => keyOf(x.fn) === keyOf(id) && !x.bound).length
      return !reasonOf(id).includes(`${n} raw selection${n === 1 ? '' : 's'} `)
    })
    assert.deepEqual(
      counted,
      [],
      'residual / exempt reasons must state the exact unbound selection count',
    )
  })

  it('new kernel oracle files import the evidence-binding module (legacy set is exact and down-only)', () => {
    const listed = [...baseline.oracleFilesWithoutBindingImport].sort()
    // A validated live-shim split moves pre-existing code verbatim: neither its targets nor its pure re-export `from`
    // shim (validated pooling: no code of its own) are new oracle files.
    const splitMembers = new Set(
      [...liveShimSplits(loadRepoMoveLedger(REPO_ROOT))]
        .filter(([from]) => pooling.canonicalOf.has(from))
        .flatMap(([from, targets]) => [from, ...targets]),
    )
    assert.deepEqual(
      cov.oracleFilesWithoutImport.filter(f => !listed.includes(f) && !splitMembers.has(f)),
      [],
      `kernel oracle entries must import ${BINDING_MODULE}, directly or through an imported leaf module`,
    )
    assert.deepEqual(
      listed.filter(f => !cov.oracleFilesWithoutImport.includes(f)),
      [],
      'stale oracleFilesWithoutBindingImport entries: prune them',
    )
    assert.deepEqual(
      addedLegacyOracleFiles(REPO_ROOT, process.env.KOVO_GATE_BASE_REF?.trim() ?? '', listed),
      [],
      'oracleFilesWithoutBindingImport may only shrink: import the evidence-binding module instead',
    )
  })

  it('an older branch keeps what main has dropped since; an entry added after the branch point still fails', t => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-binding-base-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))
    const list = (...files: string[]) => JSON.stringify({ oracleFilesWithoutBindingImport: files })
    gitScript(
      { cwd: root, env: process.env },
      `git init -q -b main
git config user.name fixture
git config user.email fixture@example.test
mkdir -p "$(dirname "$1")"
commit() { printf %s "$2" > "$1"; git add "$1"; git commit -qm list; }
commit "$1" "$2"
git checkout -qb release
git commit -q --allow-empty -m release
git checkout -q main
commit "$1" "$3"
git checkout -q release`,
      ...[BASELINE_REL, list('dropped.ts', 'kept.ts'), list('kept.ts')],
    )
    const added = (explicit: string, ...listed: string[]) =>
      addedLegacyOracleFiles(root, explicit, listed)
    assert.deepEqual(added('', 'dropped.ts', 'kept.ts'), [])
    assert.deepEqual(added('', 'dropped.ts', 'kept.ts', 'new.ts'), ['new.ts'])
    assert.deepEqual(
      added('main', 'dropped.ts', 'kept.ts'),
      ['dropped.ts'],
      'a named base is taken as it is',
    )
    assert.throws(() => added('no-such-base', 'kept.ts'), /does not resolve/)
  })

  it('the analyzer rejects an unbound citation site and accepts direct, delegated and transitive binding', () => {
    const SUPPORT = 'src/server/kernel/support/'
    const fixture = new Map<string, string>([
      [BINDING_MODULE, repoSource(BINDING_MODULE)!],
      [
        `${ORACLE_DIR}fixture-unbound.ts`,
        'export function verifyFixtureControl(r) { return r.controlExchangeId === r.claim }',
      ],
      [
        `${ORACLE_DIR}fixture-direct.ts`,
        "import { bindEvidence } from '../support/evidence-binding.ts'\n" +
          'export function assessFixture(r) { return r.steps.length > 0 && bindEvidence([]).bound }',
      ],
      [
        `${SUPPORT}fixture-helper.ts`,
        "import { sameImpactTarget } from '../invariants/impact-step-binding.ts'\n" +
          'export const same = (a, b) => sameImpactTarget(a, b)',
      ],
      [
        `${SUPPORT}fixture-transitive.ts`,
        "import { same } from './fixture-helper.ts'\n" +
          'const pick = (r) => r.citedSteps.filter(s => same(s, r.claim))\n' +
          'export function selectFixtureReadback(r) { return r.citedSteps.length > 0 ? pick(r) : [] }',
      ],
      [
        `${SUPPORT}fixture-alias.ts`,
        "import { sameImpactTarget } from '../invariants/impact-step-binding.ts'\n" +
          'const sameImpl = (a, b) => sameImpactTarget(a, b)\nexport { sameImpl as sameAlias }',
      ],
      [
        `${SUPPORT}fixture-via-alias.ts`,
        "import { sameAlias } from './fixture-alias.ts'\n" +
          'export function selectFixtureAliased(r) { return r.citedSteps.filter(s => sameAlias(s, r.claim)) }',
      ],
      [
        `${SUPPORT}fixture-normalizer.ts`,
        "import { normalizeHttpOrigin } from '../oracles/sca-corroborated-cve.ts'\n" +
          'export function findFixtureOrigin(r) { return normalizeHttpOrigin(r.baselineExchangeId) }',
      ],
    ])
    const got = analyzeCoverage(
      [...fixture.keys()].filter(f => f !== BINDING_MODULE),
      f => fixture.get(f) ?? null,
      [],
    )
    const ids = (f: string, n: string) => `${f}::${n}`
    assert.deepEqual(
      got.sites.filter(id => !got.bound.has(id)),
      [
        ids(`${ORACLE_DIR}fixture-unbound.ts`, 'verifyFixtureControl'),
        ids(`${SUPPORT}fixture-normalizer.ts`, 'findFixtureOrigin'),
      ],
    )
    assert.ok(got.bound.has(ids(`${SUPPORT}fixture-transitive.ts`, 'selectFixtureReadback')))
    assert.ok(got.bound.has(ids(`${SUPPORT}fixture-via-alias.ts`, 'selectFixtureAliased')))
    assert.deepEqual(got.oracleFilesWithoutImport, [`${ORACLE_DIR}fixture-unbound.ts`])
  })

  it('an oracle entry passes through a binding leaf module, and still fails when entry and leaves all omit it', () => {
    const bindImport = "import { bindEvidence } from '../../support/evidence-binding.ts'\n"
    const leafBody = 'export const check = r => r.ok\nexport type Row = { ok: boolean }\n'
    const entry = (importLine: string) => `${importLine}\nexport const run = r => check(r)\n`
    const fixture = new Map<string, string>([
      [BINDING_MODULE, repoSource(BINDING_MODULE)!],
      [`${ORACLE_DIR}split-bound.ts`, entry("import { check } from './split-bound/planes.ts'")],
      [
        `${ORACLE_DIR}split-bound/planes.ts`,
        `${bindImport}export const check = r => bindEvidence(r).bound\n`,
      ],
      // Helper leaves carry no import of their own and are never listed.
      [`${ORACLE_DIR}split-bound/types.ts`, leafBody],
      // Entry and every leaf omit the module.
      [`${ORACLE_DIR}split-unbound.ts`, entry("import { check } from './split-unbound/planes.ts'")],
      [`${ORACLE_DIR}split-unbound/planes.ts`, leafBody],
      // A binding leaf credits only an entry that imports a value from it.
      [`${ORACLE_DIR}split-no-edge.ts`, 'export const run = r => r.ok\n'],
      [`${ORACLE_DIR}split-no-edge/planes.ts`, `${bindImport}export const check = bindEvidence\n`],
      [
        `${ORACLE_DIR}split-type-edge.ts`,
        "import type { Row } from './split-bound/planes.ts'\nexport const run = (r: Row) => r\n",
      ],
      // A leaf's type-only import of the binding module runs no binding.
      [
        `${ORACLE_DIR}split-type-leaf.ts`,
        entry("import { check } from './split-type-leaf/planes.ts'"),
      ],
      [
        `${ORACLE_DIR}split-type-leaf/planes.ts`,
        `import type { Bound } from '../../support/evidence-binding.ts'\n${leafBody}`,
      ],
    ])
    const got = analyzeCoverage(
      [...fixture.keys()].filter(f => f !== BINDING_MODULE),
      f => fixture.get(f) ?? null,
      [],
    )
    assert.deepEqual(got.oracleFilesWithoutImport, [
      `${ORACLE_DIR}split-no-edge.ts`,
      `${ORACLE_DIR}split-type-edge.ts`,
      `${ORACLE_DIR}split-type-leaf.ts`,
      `${ORACLE_DIR}split-unbound.ts`,
    ])
  })

  it('the per-selection scan flags raw request-identity selections even in a function that binds elsewhere', () => {
    const file = `${ORACLE_DIR}fixture-selection.ts`
    const fixture = new Map<string, string>([
      [BINDING_MODULE, repoSource(BINDING_MODULE)!],
      [
        file,
        "import { bindEvidence } from '../support/evidence-binding.ts'\n" +
          'const routeOf = s => s.route ?? s.pathAndQuery\n' +
          'const sameRouteRaw = (a, b) => routeOf(a) === routeOf(b)\n' +
          // Reaches bindEvidence once, but selects the denial by a raw comparator: the per-function guard passed it.
          'export function selectFixtureDenial(r) {\n' +
          '  return bindEvidence([]).bound && r.steps.find(s => sameRouteRaw(s, r.claim))\n}\n' +
          'export function findFixtureMethod(r) { return r.steps.find(s => s.method === r.claim.method || r.loose) }\n' +
          'export function findFixtureBound(r) {\n' +
          '  return r.steps.find(s => s.method === r.claim.method && bindEvidence([]).bound)\n}\n' +
          "export function findFixtureLiteral(r) { return r.steps.find(s => s.method === 'GET' && s.route === s.route) }\n",
      ],
    ])
    const got = analyzeCoverage([file], f => fixture.get(f) ?? null, [])
    const fns = (bound: boolean) => [
      ...new Set(got.selections.filter(x => x.bound === bound).map(x => x.fn.split('::')[1])),
    ]
    assert.deepEqual(got.unboundSelections, [
      `${file}::findFixtureMethod`,
      `${file}::sameRouteRaw`,
      `${file}::selectFixtureDenial`,
    ])
    assert.ok(
      got.bound.has(`${file}::selectFixtureDenial`),
      'the per-function guard alone passes it',
    )
    assert.deepEqual(fns(true), ['findFixtureBound'])
    assert.ok(
      !fns(false).includes('findFixtureLiteral'),
      'a literal or same-root comparison selects nothing',
    )
  })
})
