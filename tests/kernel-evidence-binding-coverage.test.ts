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
 *     `bindEvidence`'s own call closure (its dimension delegates; normalizers and decoders are not decisions);
 *   - binding: the site reaches the binding layer through the kernel call graph (imports resolved across files).
 * New files under `src/server/kernel/oracles/` must import the evidence-binding module; the legacy set is down-only.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { dirname, join, posix, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'
import { CONFIRMATION_ENTRY_ROOTS } from '../scripts/gen-kernel-manifest.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const BASELINE_REL = 'scripts/evidence-binding-baseline.json'
const BINDING_MODULE = 'src/server/kernel/support/evidence-binding.ts'
const BIND_FN = `${BINDING_MODULE}::bindEvidence`
const ORACLE_DIR = 'src/server/kernel/oracles/'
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
  return { imports, reexports, fns, importsBindingModule }
}

/** Imported predicates whose call result decides a branch (if / ternary / `!` / `&&` / `||`) in a closure. */
function decisionDelegates(file: string, text: string, rootFn: string): Set<string> {
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true)
  const ir = moduleIr(file, text)
  const bodies = new Map<string, ts.Node>()
  for (const stmt of sf.statements) {
    if (ts.isFunctionDeclaration(stmt) && stmt.name && stmt.body) bodies.set(stmt.name.text, stmt)
    if (ts.isVariableStatement(stmt))
      for (const d of stmt.declarationList.declarations)
        if (ts.isIdentifier(d.name) && d.initializer) bodies.set(d.name.text, d.initializer)
  }
  const out = new Set<string>()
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
      const target = ir.imports.get(e.expression.text)
      if (target) out.add(target)
    }
  }
  const seen = new Set<string>()
  const walkFn = (name: string): void => {
    const body = bodies.get(name)
    if (!body || seen.has(name)) return
    seen.add(name)
    const visit = (n: ts.Node): void => {
      if (ts.isIfStatement(n)) decide(n.expression)
      if (ts.isConditionalExpression(n)) decide(n.condition)
      if (ts.isCallExpression(n) && ts.isIdentifier(n.expression)) walkFn(n.expression.text)
      ts.forEachChild(n, visit)
    }
    visit(body)
  }
  walkFn(rootFn)
  return out
}

interface Coverage {
  readonly layer: ReadonlySet<string>
  readonly sites: readonly string[]
  readonly bound: ReadonlySet<string>
  readonly oracleFilesWithoutImport: readonly string[]
}

/** Derive sites, the binding layer and reachability over `files` (plus any file their imports name). */
function analyzeCoverage(
  files: readonly string[],
  sourceOf: SourceOf,
  registeredEvaluators: readonly string[],
): Coverage {
  const bindingText = sourceOf(BINDING_MODULE)
  assert.ok(bindingText !== null, `${BINDING_MODULE} must exist`)
  const layer = decisionDelegates(BINDING_MODULE, bindingText, 'bindEvidence')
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
  const sites = new Set(registeredEvaluators)
  for (const fn of fnById.values()) if (SITE_NAME_RE.test(fn.name) && fn.cites) sites.add(fn.id)
  const sorted = [...sites].sort()
  return {
    layer,
    sites: sorted,
    bound: new Set(sorted.filter(id => reaches(id, new Set()))),
    oracleFilesWithoutImport: files
      .filter(f => f.startsWith(ORACLE_DIR) && irOf(f)?.importsBindingModule === false)
      .sort(),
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

/** The merge base's legacy oracle-file list (`null` outside git, or before the list existed). */
function baseLegacyOracleFiles(): string[] | null {
  const git = (...args: string[]) =>
    spawnSync('git', ['-C', REPO_ROOT, ...args], { encoding: 'utf8' })
  if (git('rev-parse', '--is-inside-work-tree').stdout.trim() !== 'true') return null
  const explicit = process.env.KOVO_GATE_BASE_REF?.trim()
  const ref = git('rev-parse', '--verify', '--quiet', `${explicit || 'main'}^{commit}`)
  if (ref.status !== 0) {
    assert.ok(!explicit, `KOVO_GATE_BASE_REF ${explicit} does not resolve to a commit`)
    return null
  }
  const shown = git('show', `${ref.stdout.trim()}:${BASELINE_REL}`)
  if (shown.status !== 0) return null
  const list = (JSON.parse(shown.stdout) as Record<string, unknown>).oracleFilesWithoutBindingImport
  return isStringArray(list) ? list : null
}

describe('kernel evidence-binding coverage guard (@kernel)', () => {
  const { files, evaluators } = manifest()
  const baseline = parseBaseline(readFileSync(join(REPO_ROOT, BASELINE_REL), 'utf8'))
  const cov = analyzeCoverage(files, repoSource, evaluators)

  it('derives the binding layer from bindEvidence: decision delegates only, never normalizers', () => {
    assert.ok(cov.layer.has(BIND_FN))
    assert.ok(cov.layer.size >= 6, `binding layer yielded only ${cov.layer.size} members`)
    const imported = new Set(moduleIr(BINDING_MODULE, repoSource(BINDING_MODULE)!).imports.values())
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
          evaluators.includes(`${root.file}::${sym}`),
          `${root.file}::${sym} missing from manifest`,
        )
    for (const id of evaluators) assert.ok(cov.sites.includes(id), `${id} not covered`)
    for (const verb of ['assess', 'verify', 'select', 'find'])
      assert.ok(
        cov.sites.some(id => id.split('::')[1]!.startsWith(verb)),
        `no ${verb}* site derived`,
      )
    assert.ok(
      cov.bound.has('src/server/kernel/oracles/anti-abuse-parity.ts::evaluateAntiAbuseParity'),
    )
  })

  it('every site binds or carries a one-line exemption; the unbound baseline is empty and exemptions are exact', () => {
    assert.deepEqual(
      baseline.unbound,
      [],
      `${BASELINE_REL} unbound must stay empty: bind new sites`,
    )
    const unbound = cov.sites.filter(id => !cov.bound.has(id))
    const exempt = Object.keys(baseline.exempt).sort()
    assert.deepEqual(
      unbound.filter(id => !exempt.includes(id)),
      [],
      'citation sites that neither reach bindEvidence nor carry an exemption reason (bind them)',
    )
    assert.deepEqual(
      exempt.filter(id => !unbound.includes(id)),
      [],
      `stale ${BASELINE_REL} exemptions (now bound, renamed or deleted): prune them`,
    )
    const residual = Object.keys(baseline.residualSelections).sort()
    assert.deepEqual(
      residual.filter(id => !cov.bound.has(id)),
      [],
      'residualSelections must name bound sites (an unbound site needs a binding or an exemption)',
    )
  })

  it('new kernel oracle files import the evidence-binding module (legacy set is exact and down-only)', () => {
    const listed = [...baseline.oracleFilesWithoutBindingImport].sort()
    assert.deepEqual(
      cov.oracleFilesWithoutImport.filter(f => !listed.includes(f)),
      [],
      `kernel oracle files must import ${BINDING_MODULE}`,
    )
    assert.deepEqual(
      listed.filter(f => !cov.oracleFilesWithoutImport.includes(f)),
      [],
      'stale oracleFilesWithoutBindingImport entries: prune them',
    )
    const base = baseLegacyOracleFiles()
    if (base !== null)
      assert.deepEqual(
        listed.filter(f => !base.includes(f)),
        [],
        'oracleFilesWithoutBindingImport may only shrink: import the evidence-binding module instead',
      )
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
    assert.deepEqual(got.oracleFilesWithoutImport, [`${ORACLE_DIR}fixture-unbound.ts`])
  })
})
