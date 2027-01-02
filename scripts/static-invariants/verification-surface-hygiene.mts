/**
 * VERIFICATION-SURFACE-HYGIENE: one path per verification capability, locked after the fuzz / replay / eval cutover.
 *
 *  - `eval-spec`: `scripts/flash-dx-evals/` holds the one runnable spec (`decision-points.mts`). A new live decision is
 *    a scenario module under `scripts/lib/flash-decision-eval/scenarios/`, which that spec discovers.
 *  - `metamorphic-suite`: no `*metamorph*.test.ts` under `tests/` beside the two real-TCP host-pipeline suites, and no
 *    retired duplicate suite back under its old name (any directory). A new relation is a mutator family
 *    (`scripts/lib/clean-twin-mutators-*.mts`) or a law (`scripts/lib/algebraic-laws/*.law.mts`), both discovered.
 *  - `shrinker`: a `ddmin*` function outside `scripts/lib/shrink-core.mts` must call a binding imported from it.
 *  - `cohort-leak`: in the Proof-GT provenance module and its importers, a bundle's `cohorts` (free text that can name a
 *    private target) is only counted, compared, or mapped through `publicHandle`.
 *
 * Limit (syntactic): a shrinker under another name, or a provenance object handed to a module that does not import the
 * provenance module, is not seen.
 */
import { posix } from 'node:path'
import ts from 'typescript-v6'
import type {
  FixtureFiles,
  RepoInvariant,
  RepoInvariantContext,
} from '../check-repo-invariants.mts'

const SPEC_DIR = 'scripts/flash-dx-evals'
const SPEC = `${SPEC_DIR}/decision-points.mts`
const SHRINK_CORE = 'scripts/lib/shrink-core.mts'
const PROVENANCE = 'scripts/lib/proof-gt-bundle-provenance.mts'

/** The files of the two real-TCP host-pipeline suites (stems, directly under `tests/`). */
const HOST_PIPELINE_SUITES: ReadonlySet<string> = new Set([
  'metamorphic-protocol-matrix',
  'metamorphic-protocol-matrix-rows-2',
  'metamorphic-protocol-matrix-scenarios',
  'metamorphic-benign-noise-invariance',
])
/** Duplicate suites retired by the cutover whose names do not say `metamorph` (file stems). */
const RETIRED_SUITES: ReadonlySet<string> = new Set([
  'browser-exec-302-prg-replay-parity',
  'kis-replay-determinism-invariance',
  'near-tp-clean-twin-mutators',
  'clean-world-kernel-explorer',
  'clean-world-wire-mutator',
])
const CODE_RE = /\.[cm]?[jt]s$/
const TEST_RE = /\.test\.[cm]?[jt]s$/
const EQUALITY: ReadonlySet<ts.SyntaxKind> = new Set([
  ts.SyntaxKind.EqualsEqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsEqualsToken,
])

const lineOf = (sf: ts.SourceFile, n: ts.Node): number =>
  sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1

/** The import declarations of `rel` that resolve to the repo file `target`. */
const importsOf = (sf: ts.SourceFile, rel: string, target: string): ts.ImportDeclaration[] =>
  sf.statements.filter(
    (st): st is ts.ImportDeclaration =>
      ts.isImportDeclaration(st) &&
      ts.isStringLiteral(st.moduleSpecifier) &&
      posix.join(posix.dirname(rel), st.moduleSpecifier.text) === target,
  )

function evalSpecs(ctx: RepoInvariantContext): string[] {
  const present = ctx.files(SPEC_DIR)
  return [
    ...present
      .filter(rel => rel !== SPEC)
      .map(
        rel =>
          `eval-spec: ${rel} is a second spec beside ${SPEC}; add a scenario module under ` +
          'scripts/lib/flash-decision-eval/scenarios/ instead',
      ),
    ...(present.includes(SPEC) ? [] : [`eval-spec: ${SPEC} is absent`]),
  ]
}

function duplicateSuites(ctx: RepoInvariantContext): string[] {
  return ctx.files('tests').flatMap(rel => {
    const base = posix.basename(rel)
    const stem = base.replace(TEST_RE, '').replace(CODE_RE, '')
    const kept = HOST_PIPELINE_SUITES.has(stem) && posix.dirname(rel) === 'tests'
    const silo = TEST_RE.test(base) && stem.includes('metamorph') && !kept
    if (!silo && !(CODE_RE.test(base) && RETIRED_SUITES.has(stem))) return []
    return [
      `metamorphic-suite: ${rel} duplicates the shared mutation engine; add a mutator family ` +
        '(scripts/lib/clean-twin-mutators-*.mts) or a law (scripts/lib/algebraic-laws/*.law.mts) instead',
    ]
  })
}

/** Local names of the runtime bindings a file imports from the shrink core. */
function coreBindings(sf: ts.SourceFile, rel: string): ReadonlySet<string> {
  const out = new Set<string>()
  for (const { importClause } of importsOf(sf, rel, SHRINK_CORE)) {
    const named = importClause?.namedBindings
    if (importClause === undefined || importClause.isTypeOnly || named === undefined) continue
    if (ts.isNamespaceImport(named)) out.add(named.name.text)
    else for (const e of named.elements) if (!e.isTypeOnly) out.add(e.name.text)
  }
  return out
}

/** True when `n` calls one of `names` (`f(..)`, or `ns.f(..)` on a namespace import). */
function callsAny(n: ts.Node, names: ReadonlySet<string>): boolean {
  if (ts.isCallExpression(n)) {
    const f = ts.isPropertyAccessExpression(n.expression) ? n.expression.expression : n.expression
    if (ts.isIdentifier(f) && names.has(f.text)) return true
  }
  return ts.forEachChild(n, c => callsAny(c, names) || undefined) ?? false
}

function ownShrinkers(sf: ts.SourceFile, rel: string): string[] {
  const core = coreBindings(sf, rel)
  const out: string[] = []
  const visit = (n: ts.Node): void => {
    const fn =
      ts.isFunctionDeclaration(n) || ts.isMethodDeclaration(n)
        ? n
        : ts.isVariableDeclaration(n) &&
            n.initializer !== undefined &&
            (ts.isArrowFunction(n.initializer) || ts.isFunctionExpression(n.initializer))
          ? n
          : null
    const name = fn?.name !== undefined && ts.isIdentifier(fn.name) ? fn.name.text : ''
    if (fn !== null && name.toLowerCase().startsWith('ddmin') && !callsAny(fn, core))
      out.push(
        `shrinker: ${rel}:${lineOf(sf, fn)} ${name} is a second delta-debugging loop; call ${SHRINK_CORE}`,
      )
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

/** `x.map(c => publicHandle(..))`: every mapped element leaves as a hashed handle. */
function mapsToHandle(call: ts.Node): boolean {
  if (!ts.isCallExpression(call)) return false
  const cb = call.arguments[0]
  return (
    cb !== undefined &&
    ts.isArrowFunction(cb) &&
    ts.isCallExpression(cb.body) &&
    ts.isIdentifier(cb.body.expression) &&
    cb.body.expression.text === 'publicHandle'
  )
}

/** A `.cohorts` read whose text cannot reach output: its length, an element equality, or a map to handles. */
function safeCohortRead(read: ts.PropertyAccessExpression): boolean {
  const use = read.parent
  if (ts.isPropertyAccessExpression(use) && use.expression === read)
    return use.name.text === 'length' || (use.name.text === 'map' && mapsToHandle(use.parent))
  return (
    ts.isElementAccessExpression(use) &&
    use.expression === read &&
    ts.isBinaryExpression(use.parent) &&
    EQUALITY.has(use.parent.operatorToken.kind)
  )
}

function cohortLeaks(sf: ts.SourceFile, rel: string): string[] {
  if (rel !== PROVENANCE && importsOf(sf, rel, PROVENANCE).length === 0) return []
  const out: string[] = []
  const visit = (n: ts.Node): void => {
    const raw =
      (ts.isPropertyAccessExpression(n) && n.name.text === 'cohorts' && !safeCohortRead(n)) ||
      (ts.isBindingElement(n) && (n.propertyName ?? n.name).getText(sf) === 'cohorts')
    if (raw)
      out.push(
        `cohort-leak: ${rel}:${lineOf(sf, n)} reads raw bundle cohorts; map them through publicHandle first`,
      )
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

function check(ctx: RepoInvariantContext): string[] {
  const out = [...evalSpecs(ctx), ...duplicateSuites(ctx)]
  for (const rel of [...ctx.files('scripts'), ...ctx.files('tests')]) {
    if (!CODE_RE.test(rel)) continue
    const text = ctx.read(rel)
    if (rel !== SHRINK_CORE && text.toLowerCase().includes('ddmin'))
      out.push(...ownShrinkers(ctx.sourceFile(rel), rel))
    if (rel.startsWith('scripts/') && text.includes('cohorts'))
      out.push(...cohortLeaks(ctx.sourceFile(rel), rel))
  }
  return out
}

const suite = (stem: string): string => ['tests', `${stem}.test.ts`].join('/')
const CLEAN: FixtureFiles = {
  [SPEC]: 'export default {}\n',
  [suite('metamorphic-protocol-matrix')]: 'export {}\n',
  'tests/helpers/golden-metamorphs.ts': 'export {}\n',
  [SHRINK_CORE]: 'export function ddmin(xs, test) {\n  return xs.filter(x => test([x]))\n}\n',
  'scripts/lib/staged.mts':
    "import { ddmin } from './shrink-core.mts'\n" +
    'export const ddminStaged = (xs, test) => ddmin(ddmin(xs, test), test)\n',
  [PROVENANCE]:
    'export const line = p => `Cohort ${p.cohorts.map(c => publicHandle("cohort", c)).join()}`\n' +
    'export const fresh = (p, pulse) => p.cohorts.length === 1 && p.cohorts[0] === pulse\n',
  // Another report's own `cohorts` is not a bundle stamp.
  'scripts/other-report.mts': 'export const n = r => r.cohorts.join()\n',
}

export const invariant: RepoInvariant = {
  id: 'verification-surface-hygiene',
  description:
    'one live eval spec, no duplicate metamorphic suite, one delta-debugging core, no raw cohort in public provenance',
  check,
  fixtures: {
    clean: CLEAN,
    violating: {
      ...CLEAN,
      [`${SPEC_DIR}/one-off.mts`]: 'export default {}\n',
      [suite('sim/metamorphic-silo')]: 'export {}\n',
      [suite('kernel-prop/near-tp-clean-twin-mutators')]: 'export {}\n',
      'scripts/lib/own-shrink.mts':
        "import type { ddmin } from './shrink-core.mts'\n" +
        'export function ddminLocal(xs, test) {\n  return xs.filter(x => test([x]))\n}\n',
      'scripts/report.mts':
        "import { staleness } from './lib/proof-gt-bundle-provenance.mts'\n" +
        "export const line = p => `Cohort ${p.cohorts.join(', ')}`\nexport const { cohorts } = staleness()\n",
    },
  },
}
