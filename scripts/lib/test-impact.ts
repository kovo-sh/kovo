#!/usr/bin/env node
/**
 * Fail-closed reverse-import-graph test selector (Test-Suite v2 Move 3b, `worker-gate.sh --scope=graph`).
 *
 * Given the changed files of a diff, selects the fast suites that can observe the change:
 *
 *   selected = ALWAYS-ON kernel spine (+ cassette replay)
 *            ∪ every fast test whose transitive forward dependency closure contains a changed file
 *            ∪ every fast test whose closure contains an OPAQUE file (a dependency we cannot resolve
 *              statically, e.g. `import(variable)`, or a read of the generated `build/` bundle)
 *            ∪ the whole kernel/parity suite when a change is a KERNEL DEPENDENCY (fail closed: a manifest file, a
 *              file under `src/server/{kernel,proof-kernel}/`, or anything their forward closure observes).
 *
 * Non-literal dynamic imports outside `DYNAMIC_IMPORT_RESOLUTIONS` are folded by `test-impact-url-barrel.mts`
 * (`new URL(lit, import.meta.url)`, `pathToFileURL`, consts, loader helpers); a genuine runtime value stays opaque.
 *
 * The graph follows static and dynamic imports, exact repo paths, and directory references. Unresolved
 * relative imports are checked with a lexer; graph errors and protected paths widen to the full inventory.
 * The closure lanes (merge-gate graph lane, pre-enqueue) route registered JSON, add kernel/parity suites, run
 * the exact closure (no ratio fallback), trace data files through their path / directory referrers, and resolve
 * deleted files as ghost nodes. The default (CLI) lane keeps those FULL plus a 40% closure-ratio fallback.
 * Storage / boundary layers and `scripts/**` tooling are graph-scoped like any other code (a script a shell/npm
 * entrypoint runs also selects the suites spawning that entry); only the gate's own selection machinery
 * (`gateMachineryFiles`), kernel files, manifests, and configs stay FULL. A scoped merge-gate landing owes the
 * post-merge full sweep (`post-merge-full-sweep.mts`), the backstop for any edge this graph cannot see.
 * For ordinary changes, advisory pre-enqueue narrows traversal to concrete edges and targeted guards.
 *
 * CLI:
 *   node scripts/lib/test-impact.ts --changed src/a.ts,src/b.ts [--root <dir>] [--full] [--max-ratio 0.4]
 *   node scripts/lib/test-impact.ts --base <sha>        # changed = base...HEAD + staged/unstaged/untracked
 *   printf 'src/a.ts\n' | node scripts/lib/test-impact.ts --changed-stdin
 * Prints one JSON `ImpactResult`; always exits 0 for a computed result (2 on usage errors).
 */
import { execFileSync } from 'node:child_process'
import { existsSync, readFileSync, readdirSync } from 'node:fs'
import { resolve } from 'node:path'
import { createRequire } from 'node:module'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { PARITY_DATA_PATTERN_ROUTES } from './test-impact-parity-routes.ts'
import { type ChangeBase, narrowClosureTests } from './test-impact-barrel-symbols.mts'
import {
  directObserverTests,
  kernelObservedFiles,
  opaqueSelection,
  reverseReach,
  type ReachScope,
} from './test-impact-opaque.mts'

export { kernelObservedFiles } from './test-impact-opaque.mts'

import {
  buildImportGraph,
  buildReverseEdges,
  isCodeFile,
  listCodeFiles,
  shellEntries,
  shellEntrySeeds,
  toPosixRel,
  type ImportGraph,
  type ShellEntry,
} from './test-impact-graph.ts'

export {
  buildImportGraph,
  buildReverseEdges,
  codeMask,
  DYNAMIC_IMPORT_RESOLUTIONS,
  dynamicImportResolution,
  isCodeFile,
  isTypeOnlyClause,
  scanSource,
  toPosixRel,
  type DynamicImportResolution,
  type ImportGraph,
} from './test-impact-graph.ts'

import { createImportGraphSession, type ImportGraphSession } from './test-impact-session.ts'

export type { ImportGraphSession } from './test-impact-session.ts'
type RepoGuardLister = typeof import('./test-impact-repo-guards.mts').repoGuardTests
/** Repo-wide guard tests (GUARD-SET: a), loaded like the URL/barrel folder: that module imports `listFastTests`. */
const repoGuardTests = (root: string): ReturnType<RepoGuardLister> =>
  (
    createRequire(import.meta.url)('./test-impact-repo-guards.mts') as {
      repoGuardTests: RepoGuardLister
    }
  ).repoGuardTests(root)
/** One tree's import-graph + repo-guard + gate-machinery memo (test-impact-session.ts); the tree must not change while held. */
export const importGraphSession = (): ImportGraphSession =>
  createImportGraphSession(repoGuardTests, gateMachineryFiles)

export interface ImpactOptions {
  /** Force FULL (also honoured: `env.KOVO_GATE_FULL === '1'`). */
  readonly forceFull?: boolean
  /** Impacted non-always-on closure share above which we fall back to FULL (default 0.4; closure lanes: none). */
  readonly maxClosureRatio?: number
  /** Environment consulted for `KOVO_GATE_FULL` (default `process.env`). */
  readonly env?: Readonly<Record<string, string | undefined>>
  /** Kernel diffs: `full` (CLI default), graph closure + kernel/parity suite (pre-enqueue), or `kernel-core`
   *  (worker-gate: closure + every kernel-manifest importer + named core + caller-tagged `isCoreTest` suites). */
  readonly kernelScope?: KernelScope
  /** Advisory enqueue selection with concrete edges and change-specific guards. */
  readonly preEnqueue?: { readonly blocksIndirectImpact: (file: string) => boolean }
  /** Import-graph + repo-guard scan memo shared by calls over one unchanged tree (default: a fresh session per call). */
  readonly graphs?: ImportGraphSession
  /** The ref `changedFiles` were diffed against: a changed module whose evaluation is pure at BOTH the base and the
   *  head narrows its evaluators (default `unknown`: every changed module's evaluation observes, fail closed). */
  readonly changeBase?: ChangeBase
}

export type KernelScope =
  | 'full'
  | 'pre-enqueue-closure'
  | { readonly kind: 'kernel-core'; readonly isCoreTest: (test: string) => boolean }

export interface ImpactResult {
  readonly mode: 'scoped' | 'full'
  readonly reason: string
  /** Sorted union of always-on, closure, and opaque tests (empty in FULL mode). */
  readonly selectedTests: string[]
  readonly alwaysOnTests: string[]
  /** Fast tests whose dependency closure contains a changed file (or a directory prefix covering one). */
  readonly closureTests: string[]
  /** Fast tests with an unresolvable (opaque) dependency; always selected in scoped mode. */
  readonly opaqueTests: string[]
  /** Files that made `opaqueTests` opaque, with how many fast tests each reaches (diagnostics). */
  readonly opaqueSources: Array<{ file: string; tests: number }>
  /** Closure lanes: a changed file is a kernel file, kernel metadata, or observed by the kernel closure (FULL: false). */
  readonly kernelTouched: boolean
  readonly changedFiles: string[]
  /** `urlResolvedEdges`: edges the URL/barrel folder added; `opaqueScriptSources`: non-test unresolved dynamic files. */
  readonly telemetry: { readonly urlResolvedEdges: number; readonly opaqueScriptSources: number }
  readonly fastTestCount: number
  readonly scannedFiles: number
  readonly elapsedMs: number
}

export const DEFAULT_MAX_CLOSURE_RATIO = 0.4

const FAST_TEST_RE = /^tests\/(?:(?:sim|kernel-prop|chaos)\/)?[^/]+\.test\.ts$/
/**
 * Always-on spine of every scoped (non-narrow) selection. The kernel suite (KERNEL_SUITE_RE) joins it whenever a
 * change is kernel-touched: a kernel/metadata file, any file below KERNEL_DIRS, or a kernel-observed dependency.
 */
const ALWAYS_ON_SPINE: ReadonlySet<string> = new Set([
  'tests/kernel-parity-pin.test.ts',
  'tests/tp-scenarios-parity.test.ts',
  'tests/path-parity.test.ts',
  'tests/sys-contract-canary.test.ts',
  'tests/finding-ledger.test.ts',
  'tests/verification-lead-lattice-and-admission.test.ts',
  'tests/sim/v9-cassette-replay.test.ts',
  'tests/sim/recall-default-on-replay.test.ts',
])
const RUN_FAST_TESTS = 'scripts/run-fast-tests.sh'
export const KERNEL_MANIFEST = 'scripts/kernel-manifest.json'
/** Confirmation-kernel source trees: every code file below them roots the kernel-dependency closure. */
export const KERNEL_DIRS: readonly string[] = ['src/server/kernel', 'src/server/proof-kernel']
/** Mandatory kernel/parity suite of a `pre-enqueue-closure` kernel diff (always-on of that lane). */
const KERNEL_SUITE_RE =
  /^tests\/(?:kernel-[^/]+|kernel-prop\/[^/]+|[^/]*parity[^/]*|arch-w0b-kernel-gov|arch-w4c1-kernel-purity)\.test\.ts$/
/** `kernel-core` mandatory safety core (CPU-RADICAL-EFFICIENCY: a), beside every reverse importer of a manifest file. */
const KERNEL_CORE_RE =
  /^tests\/(?:kernel-prop\/[^/]+|[^/]*(?:kernel|parity|contract|invariant|r305)[^/]*|verification-lead-lattice-and-admission)\.test\.ts$/
/** Safety-core anchors: one missing from the fast universe (deleted / tier-excluded / not shipped) fails `kernel-core` closed. */
const KERNEL_CORE_ANCHORS = [
  'tests/kernel-parity-pin.test.ts',
  'tests/sys-contract-canary.test.ts',
  'tests/verification-lead-lattice-and-admission.test.ts',
]
/**
 * Shared pre-enqueue, preflight, and merge-gate routing for flat `scripts/*.json` files.
 * `kernel-metadata` traces kernel/parity suites, manifest readers, and file readers.
 * `scoped` traces data readers and guard tests. `full` runs the whole fast inventory for structural config.
 * A scoped route with a pre-enqueue checker also pins its guards when either the checker or its data file changes.
 * Unclassified files fail closed to FULL and fail `tests/scripts-json-selector-coverage.test.ts`.
 */
type GuardSuites = readonly [string, ...string[]]
export type ScriptsJsonRoute =
  | { readonly mode: 'kernel-metadata'; readonly tests: GuardSuites }
  | {
      readonly mode: 'scoped'
      readonly tests: GuardSuites
      readonly preEnqueueChecker: string | null
    }
  | { readonly mode: 'full'; readonly reason: string }
const scoped = (...tests: GuardSuites): ScriptsJsonRoute => ({
  mode: 'scoped',
  tests,
  preEnqueueChecker: null,
})
const kernelMeta = (...tests: [string, ...string[]]): ScriptsJsonRoute => ({
  mode: 'kernel-metadata',
  tests,
})
/** Move-ledger readers (`scripts/lib/path-aliases.ts` merges `path-moves.json` + every `path-moves.d/*.json` drop-in). */
const MOVE_LEDGER_ROUTE = scoped(
  'tests/arch-suite-bench-scoring-and-move-ledgers.test.ts',
  'tests/arch-w4d-closeout.test.ts',
  'tests/conserved-mass-live-shim-split.test.ts',
  'tests/conserved-mass-baseline-pooling.test.ts',
)
export const SCRIPTS_JSON_TEST_ROUTING: Readonly<Record<string, ScriptsJsonRoute>> = {
  'scripts/adt-primitive-debt-baseline.json': scoped('tests/check-adt-primitive-debt.test.ts'),
  'scripts/arbitrary-caps-baseline.json': scoped('tests/check-no-arbitrary-caps.test.ts'),
  'scripts/architecture-ratchets-baseline.json': scoped(
    'tests/ratchet-base-and-egress-gateway-imports.test.ts',
  ),
  'scripts/audit-code-regex-baseline.json': scoped('tests/check-audit-code-regex.test.ts'),
  'scripts/bl-heuristic-baseline.json': scoped(
    'tests/bl-factory-ranker-and-ratchet.test.ts',
    'tests/bl-ledger-baseline-identity.test.ts',
    'tests/bl-definition-vs-reference-inventory.test.ts',
  ),
  'scripts/brand-casts-baseline.json': scoped('tests/brand-casts-gate.test.ts'),
  'scripts/brand-registry.json': {
    mode: 'full',
    reason: 'brand owner registry: which file may mint each brand',
  },
  'scripts/clone-baseline.json': scoped('tests/suite-governance-ratchets.test.ts'),
  'scripts/coaching-prose-baseline.json': scoped('tests/coaching-prose-ratchet.test.ts'),
  'scripts/evidence-binding-baseline.json': kernelMeta(
    'tests/kernel-evidence-binding-coverage.test.ts',
  ),
  'scripts/evidence-view-pending.json': kernelMeta('tests/kernel-evidence-view-firewall.test.ts'),
  // Advisory shard weights (no suite's behavior depends on them): never a full-suite trigger.
  'scripts/fast-test-timings.json': scoped(
    'tests/fast-test-timings-coverage.test.ts',
    'tests/fast-test-timings-refresh.test.ts',
    'tests/preflight-test-select.test.ts',
  ),
  'scripts/fixture-contamination-baseline.json': scoped(
    'tests/arch-suite-bench-scoring-and-move-ledgers.test.ts',
  ),
  'scripts/handle-leak-baseline.json': scoped('tests/leak-detector-preload.test.ts'),
  'scripts/handle-teardown-baseline.json': scoped('tests/check-handle-teardown.test.ts'),
  'scripts/host-control-plane.json': scoped('tests/sync-host-control-plane.test.ts'),
  'scripts/host-order-window-baseline.json': kernelMeta(
    'tests/kernel-host-order-window-guard.test.ts',
  ),
  'scripts/kernel-cycle-baseline.json': scoped('tests/file-scc-and-layer-gate.test.ts'),
  'scripts/kernel-identity-primitives-baseline.json': scoped(
    'tests/check-kernel-identity-primitives.test.ts',
  ),
  [KERNEL_MANIFEST]: kernelMeta(
    'tests/kernel-parity-pin.test.ts',
    'tests/kernel-split-manifest-scc-planner.test.ts',
    'tests/layering-and-static-analysis-architecture.test.ts',
  ),
  'scripts/kernel-seq-window-baseline.json': kernelMeta('tests/kernel-seq-window-guard.test.ts'),
  'scripts/layer-baseline.json': scoped('tests/architecture-anti-entropy-guards.test.ts'),
  'scripts/layer-map.json': {
    mode: 'full',
    reason: 'architecture layer DAG assigning every module its layer',
  },
  'scripts/legacy-oracle-freeze.json': scoped(
    'tests/check-zero-contention-registries.test.ts',
    'tests/zero-contention-registries-gate.test.ts',
  ),
  'scripts/lossless-binding-firewall-pending.json': scoped(
    'tests/lossless-binding-json-parse-rule.test.ts',
  ),
  'scripts/lossless-binding-identity-keys-pending.json': scoped(
    'tests/check-lossless-binding-firewall-identity-keys.test.ts',
  ),
  'scripts/lossless-binding-pending.json': scoped('tests/check-lossless-binding-firewall.test.ts'),
  'scripts/mjs-legacy-baseline.json': scoped('tests/scripts-mts-guard-and-contracts.test.ts'),
  'scripts/obligation-ir-pending.json': scoped('tests/check-kernel-obligation-ir.test.ts'),
  'scripts/path-moves.json': MOVE_LEDGER_ROUTE,
  'scripts/pipeline-flags-baseline.json': scoped('tests/check-seam-reachability.test.ts'),
  'scripts/plain-object-wire-keys-baseline.json': scoped('tests/plain-object-wire-keys.test.ts'),
  'scripts/port-optionality-baseline.json': scoped('tests/check-port-optionality.test.ts'),
  'scripts/prose-coaching-baseline.json': {
    mode: 'scoped',
    tests: ['tests/check-prose-coaching-ratchet.test.ts'],
    preEnqueueChecker: 'scripts/check-prose-coaching-ratchet.mts',
  },
  'scripts/scripts-scope-baseline.json': scoped('tests/scripts-mts-guard-and-contracts.test.ts'),
  'scripts/security-optional-baseline.json': scoped('tests/security-entry-guards.test.ts'),
  'scripts/semantic-regex-ratchet.json': scoped('tests/check-no-semantic-regex.test.ts'),
  'scripts/size-baseline.json': scoped('tests/suite-governance-ratchets.test.ts'),
  'scripts/state-dir-reads-baseline.json': scoped('tests/check-state-dir-reads.test.ts'),
  'scripts/status-literals-baseline.json': scoped('tests/kernel-guards.test.ts'),
  'scripts/strict-scope-baseline.json': scoped('tests/check-strict-scope.test.ts'),
  'scripts/test-live-state-baseline.json': scoped('tests/check-test-live-state.test.ts'),
  'scripts/tp-invariance-baseline.json': scoped('tests/kernel-tp-invariance-fuzzer.test.ts'),
  'scripts/unwired-baseline.json': scoped('tests/ratchet-base-ref-baseline-gates.test.ts'),
}
/** Nested data-file families: parity corpus/pin JSONs and `scripts/path-moves.d/*.json` move-ledger drop-ins. */
const DATA_PATTERN_ROUTES: ReadonlyArray<readonly [RegExp, ScriptsJsonRoute]> = [
  [
    /^tests\/parity\/(?:corpus|pin-signatures)\/[^/]+\.json$/,
    kernelMeta(
      'tests/kernel-parity-pin.test.ts',
      'tests/kernel-parity-pin-per-file-directory.test.ts',
      'tests/check-contract-change-history.test.ts',
    ),
  ],
  [/^scripts\/path-moves\.d\/[^/]+\.json$/, MOVE_LEDGER_ROUTE],
  ...PARITY_DATA_PATTERN_ROUTES,
]
/**
 * The one routing lookup for checked-in DATA files (flat `scripts/*.json` + DATA_PATTERN_ROUTES) shared by the
 * pre-enqueue/merge-gate graph selector, the worker preflight selector, and `worker-gate.sh`'s hard-protected set.
 * `undefined`: not routed data (a flat `scripts/*.json` without a row fails closed to FULL in the graph selector).
 */
export function dataFileRoute(file: string): ScriptsJsonRoute | undefined {
  for (const [re, route] of DATA_PATTERN_ROUTES) if (re.test(file)) return route
  return Object.hasOwn(SCRIPTS_JSON_TEST_ROUTING, file)
    ? SCRIPTS_JSON_TEST_ROUTING[file]
    : undefined
}
/** Tier rows (`"tier|tests/x.test.ts|reason"`) in run-fast-tests.sh EXCLUDE_SPECS / UI_TIER_PINNED. */
const TIER_ROW_RE = /^\s*"[a-z][a-z0-9-]*\|(tests\/[^|"]+\.test\.ts)\|/gm

/**
 * The gate's own selection machinery (always FULL): these shell roots plus the forward import closure (under
 * `scripts/`) of the runner and selector modules. A bug here can under-select every gate, so a diff to it never
 * trusts its own selection. Every other `scripts/**` file is graph-scoped (worker-gate.sh's hard set reads this too).
 */
const GATE_MACHINERY_ROOTS = [
  'scripts/worker-gate.sh',
  'scripts/run-fast-tests.sh',
  'docs/reverify-v5.sh',
  'scripts/run-fast-tests.mjs',
  'scripts/lib/test-impact.ts',
  'scripts/lib/test-impact-graph.ts', // test-impact.ts's extracted graph half: its call-site loads are the selector's
  'scripts/lib/gate-graph-select.mts',
  'scripts/lib/preflight-test-select.ts',
  'scripts/gen-kernel-manifest.ts',
  'scripts/test-tiers.ts',
]
/**
 * Modules a shell root runs or loads (a token the import graph cannot see; a guard test pins each to its shell root):
 * machinery by their static closure only. Their call-site loads (`await import()` inside dispatch/reap subcommands,
 * merge-batch reruns) are not: those run only on the subcommand that takes them.
 */
const GATE_MACHINERY_SHELL_LOADED = [
  'scripts/pool-scheduler.mjs', // run-fast-tests.sh --pool; the gate/shard placement path
  'scripts/lib/forbid-local-heavy.mts', // run-fast-tests.sh / worker-gate.sh entry guard
  'scripts/lib/fast-test-hang-classifier.mts', // run-fast-tests.sh exec
  'scripts/runtime-profile.ts', // run-fast-tests.sh hermetic env
]
/** Changed paths that always force FULL (checked before the allowlist so the reason is specific). */
const FULL_TRIGGERS: ReadonlyArray<readonly [RegExp, string]> = [
  [/^src\/server\/execution\.ts$/, 'execution hub (src/server/execution.ts)'],
  [/^scripts\/(?!.*\.(?:ts|mts|mjs)$)/, 'non-TS script, shell, or config (scripts/**)'],
  [/^package[^/]*\.json$/, 'package manifest'],
  [/^tsconfig[^/]*\.json$/, 'TypeScript config'],
  [/^tests\/QUARANTINE\.json$/, 'quarantine ledger'],
  [/^tests\/parity\//, 'parity corpus (tests/parity/**)'],
  [/^\.github\//, 'CI config (.github/**)'],
]
/** Non-code files whose readers are found via path literals (docs pinned by suites). */
const NON_CODE_SCOPED_RE = /^(?:(?:docs|plans|\.agents|\.opencode)\/.+|[^/]+\.md)$/
/** Nested build inputs and dotfiles (closure-lane data routing keeps them FULL: they configure whole trees). */
const NESTED_BUILD_INPUT_RE =
  /(?:^|\/)(?:package(?:-lock)?\.json|tsconfig[^/]*\.json|Dockerfile[^/]*|\.[^/]+|[^/]+\.(?:sh|bash))$/
const TRACED_TOPS = new Set(['src', 'worker', 'tests', 'scripts'])

/** Kernel closure roots: every manifest file plus every code file under KERNEL_DIRS (existing files only). */
function kernelRoots(root: string, kernel: ReadonlySet<string>): string[] {
  const dirs = KERNEL_DIRS.filter(d => existsSync(resolve(root, d))).flatMap(d =>
    listCodeFiles(root, d),
  )
  return [...new Set([...kernel, ...dirs])].filter(f => existsSync(resolve(root, f))).sort()
}

export function listFastTests(
  root: string,
  changed: readonly string[] = [],
): { universe: string[]; excluded: Set<string> } {
  const excluded = new Set<string>()
  const runner = resolve(root, RUN_FAST_TESTS)
  if (existsSync(runner)) {
    for (const m of readFileSync(runner, 'utf8').matchAll(TIER_ROW_RE)) excluded.add(m[1])
  }
  const universe = new Set(
    changed.filter(
      f => /^tests\/.+\.test\.ts$/.test(f) && !excluded.has(f) && existsSync(resolve(root, f)),
    ),
  )
  for (const sub of ['', 'sim/', 'kernel-prop/', 'chaos/']) {
    let names: string[]
    try {
      names = readdirSync(resolve(root, 'tests', sub))
    } catch {
      continue
    }
    for (const name of names) {
      const rel = `tests/${sub}${name}`
      if (FAST_TEST_RE.test(rel) && !excluded.has(rel)) universe.add(rel)
    }
  }
  return { universe: [...universe].sort(), excluded }
}

/** The checkout this selector runs from (the gate's own tree; a fixture's symlinked selector resolves to its source). */
const SELECTOR_ROOT = resolve(fileURLToPath(new URL('../..', import.meta.url)))

/**
 * GATE_MACHINERY_ROOTS plus the forward import closure (under `scripts/`) of the code roots, scanned in the checkout
 * the running selector belongs to: the machinery is the code this gate itself executes. A root is an entry program, so
 * its call-site loads run in the gate and are followed; below the roots only static imports are (a module's lazy
 * `import()` runs only on the subcommand that takes it). Throws on a broken closure.
 */
export function gateMachineryFiles(): Set<string> {
  const code = [...GATE_MACHINERY_ROOTS, ...GATE_MACHINERY_SHELL_LOADED].filter(
    f => isCodeFile(f) && existsSync(resolve(SELECTOR_ROOT, f)),
  )
  const graph = buildImportGraph(SELECTOR_ROOT, code, true)
  const entries = new Set(GATE_MACHINERY_ROOTS)
  const seen = new Set([...GATE_MACHINERY_ROOTS, ...GATE_MACHINERY_SHELL_LOADED])
  const stack = [...code]
  while (stack.length > 0) {
    const f = stack.pop()!
    const lazy = entries.has(f) ? undefined : graph.lazyImports.get(f)
    for (const [t, kind] of graph.forward.get(f) ?? []) {
      if (kind !== 'import' || lazy?.has(t) || seen.has(t) || !t.startsWith('scripts/')) continue
      seen.add(t)
      stack.push(t)
    }
  }
  return seen
}

/**
 * `traced`: graph-traced as is (closure lanes: deleted files are ghost graph nodes); `data`: traced via its referrers.
 */
type ChangeClass = 'traced' | 'data' | { readonly full: string }

function classifyChanged(
  root: string,
  f: string,
  kernelFull: ReadonlySet<string>,
  machinery: () => ReadonlySet<string>,
  precise: boolean,
): ChangeClass {
  if (kernelFull.has(f)) return { full: `touches confirmation-kernel file: ${f}` }
  if ((f.startsWith('scripts/') || f.startsWith('docs/')) && machinery().has(f))
    return { full: `touches gate selection machinery: ${f}` }
  for (const [re, label] of FULL_TRIGGERS) if (re.test(f)) return { full: `touches ${label}: ${f}` }
  const top = f.split('/')[0]
  const isCode = isCodeFile(f)
  const exists = existsSync(resolve(root, f))
  const traced = TRACED_TOPS.has(top) && f.includes('/')
  if (
    traced &&
    !isCode &&
    (!precise || NESTED_BUILD_INPUT_RE.test(f) || f.includes('/node_modules/'))
  )
    return { full: `non-code file under ${top}/ is not graph-traceable: ${f}` }
  if (traced) {
    if (f.includes('/node_modules/')) return { full: `touches vendored dependency: ${f}` }
    if (!isCode) return 'data'
    if (!exists && !precise)
      return { full: `deleted/missing code file requires full inventory: ${f}` }
    return 'traced'
  }
  if (!isCode && NON_CODE_SCOPED_RE.test(f)) return 'traced'
  return { full: `path outside graph-scoping allowlist: ${f}` }
}

/** Changed files a shell/npm entrypoint may run (scripts/** that exist or closure lanes; closure-lane data files). */
const shellRunnable = (root: string, f: string, precise: boolean): boolean =>
  f.startsWith('scripts/')
    ? existsSync(resolve(root, f)) || precise
    : precise && TRACED_TOPS.has(f.split('/')[0]) && !isCodeFile(f)

/**
 * Compute the fast tests impacted by `changedFiles` (repo-relative POSIX paths). Never throws:
 * every internal error is reported as a FULL result (fail-closed).
 */
export function computeImpactedTests(
  repoRoot: string,
  changedFiles: readonly string[],
  opts: ImpactOptions = {},
): ImpactResult {
  const t0 = performance.now()
  const root = resolve(repoRoot)
  const changed = [...new Set(changedFiles.map(toPosixRel).filter(Boolean))].sort()
  let fastTestCount = 0
  let scannedFiles = 0
  let telemetry = { urlResolvedEdges: 0, opaqueScriptSources: 0 }
  const full = (reason: string): ImpactResult => ({
    mode: 'full',
    reason,
    selectedTests: [],
    alwaysOnTests: [],
    closureTests: [],
    opaqueTests: [],
    opaqueSources: [],
    kernelTouched: false,
    changedFiles: changed,
    telemetry,
    fastTestCount,
    scannedFiles,
    elapsedMs: Math.round(performance.now() - t0),
  })
  const env = opts.env ?? process.env
  if (opts.forceFull || env.KOVO_GATE_FULL === '1' || env.KOVO_GATE_FORCE_FULL === '1')
    return full('forced full gate (KOVO_GATE_FULL=1, KOVO_GATE_FORCE_FULL=1, or --full)')
  if (changed.length === 0) return full('empty changed-file list')
  try {
    const kernelCore = typeof opts.kernelScope === 'object' ? opts.kernelScope : undefined
    const kernel = new Set<string>()
    const manifestPath = resolve(root, KERNEL_MANIFEST)
    if (existsSync(manifestPath)) {
      const manifest = JSON.parse(readFileSync(manifestPath, 'utf8')) as { files?: unknown }
      if (!Array.isArray(manifest.files)) return full(`malformed ${KERNEL_MANIFEST}`)
      for (const f of manifest.files) if (typeof f === 'string') kernel.add(f.trim())
    }
    // The core seeds from every manifest file: an absent/empty manifest cannot bound it (callers verify it strictly).
    if (kernelCore && kernel.size === 0)
      return full(`kernel-core lane needs a non-empty ${KERNEL_MANIFEST}`)
    let shell: ShellEntry[] | undefined
    const graphs = opts.graphs ?? importGraphSession()
    const machinery = graphs.machinery
    const loadGuards = () => graphs.guards(root)
    const preEnqueue = opts.preEnqueue
    const kernelClosure = !!preEnqueue || !!kernelCore || opts.kernelScope === 'pre-enqueue-closure'
    const [metadataChanged, scopedJson, guardTests, dataFiles]: string[][] = [[], [], [], []]
    /** Shell/npm entrypoints running a changed file: seeds traced like changed files (their spawning suites). */
    const shellSeeds = new Set<string>()
    const shellRunners = new Map<string, string[]>()
    for (const f of changed) {
      const route = kernelClosure ? dataFileRoute(f) : undefined
      if (kernelClosure && !route && /^scripts\/[^/]+\.json$/.test(f))
        return full(`unclassified scripts/*.json (register it in SCRIPTS_JSON_TEST_ROUTING): ${f}`)
      if (route?.mode === 'full')
        return full(`touches full-suite config JSON (${route.reason}): ${f}`)
      if (route) {
        ;(route.mode === 'scoped' ? scopedJson : metadataChanged).push(f)
        guardTests.push(...route.tests)
        continue
      }
      const scopedShell =
        !!preEnqueue &&
        f.startsWith('scripts/') &&
        f.endsWith('.sh') &&
        !machinery().has(f) &&
        [...loadGuards().edges.values()].some(edges =>
          edges.some(([target, kind]) => kind === 'path' && target === f),
        )
      const cls = scopedShell
        ? 'data'
        : classifyChanged(
            root,
            f,
            kernelClosure ? new Set<string>() : kernel,
            machinery,
            kernelClosure,
          )
      if (typeof cls === 'object') return full(cls.full)
      if (cls === 'data') dataFiles.push(f)
      const viaShell = shellRunnable(root, f, kernelClosure)
        ? shellEntrySeeds((shell ??= shellEntries(root)), f)
        : []
      if (viaShell.length > 0) shellRunners.set(f, viaShell)
      for (const e of viaShell) shellSeeds.add(e)
    }
    // Deleted files (closure lanes) are ghost graph nodes: referrers that still name one gain an edge to it.
    const ghosts = new Set(kernelClosure ? changed.filter(f => !existsSync(resolve(root, f))) : [])
    const kernelChanged = kernelClosure
      ? changed.filter(f => kernel.has(f) || (!!kernelCore && f.startsWith('src/server/kernel/')))
      : []
    // Kernel changes retain the full kernel/parity suite and its import, manifest, and opaque closure.
    let narrowLane = kernelChanged.length + metadataChanged.length > 0 ? undefined : preEnqueue
    const { universe } = listFastTests(root, preEnqueue ? changed : [])
    fastTestCount = universe.length
    if (universe.length === 0) return full('no fast tests discovered')
    const kRoots = kernelRoots(root, kernel)
    const graphRoots = [...new Set([...universe, ...kRoots])]
    const guardScan = loadGuards()
    let graph = graphs.graph(root, graphRoots, !!narrowLane, ghosts, guardScan.edges)
    let kernelView = kernelObservedFiles(graph, kRoots)
    if (narrowLane && kernelView.dynamic)
      kernelView = kernelObservedFiles(graphs.graph(root, kRoots, false, ghosts), kRoots)
    const kernelChangedSet = new Set(kernelChanged)
    const inKernelDir = (f: string): boolean => KERNEL_DIRS.some(d => f.startsWith(`${d}/`))
    const kernelDeps = changed.filter(
      f => !kernelChangedSet.has(f) && (inKernelDir(f) || kernelView.observes(f)),
    )
    const kernelTouched = kernelChanged.length + metadataChanged.length + kernelDeps.length > 0
    if (narrowLane && kernelTouched) {
      narrowLane = undefined // a kernel dependency is never narrowed: rebuild with every scope edge
      graph = graphs.graph(root, graphRoots, false, ghosts, guardScan.edges)
    }
    const narrow = narrowLane
    scannedFiles = graph.forward.size
    const opaqueScriptSources = [...graph.opaque].filter(
      f => graph.dynamicFiles.has(f) && !f.startsWith('tests/'),
    ).length
    telemetry = { urlResolvedEdges: graph.urlResolvedEdges, opaqueScriptSources }

    const edges = buildReverseEdges(graph)
    const core = kernelTouched ? kernelCore : undefined
    if (core) {
      const failClosed =
        changed.find(f => graph.opaque.has(f) || (f.startsWith('tests/') && ghosts.has(f))) ??
        KERNEL_CORE_ANCHORS.find(t => !universe.includes(t))
      if (failClosed)
        return full(
          `kernel-core lane fails closed (opaque/deleted change or missing safety anchor): ${failClosed}`,
        )
    }
    const changedSet = new Set([...changed, ...shellSeeds])
    const universeSet = new Set(universe)
    const { reverse, reverseImport } = edges
    const reachScope: ReachScope = {
      ...edges,
      changed: changedSet,
      tests: universeSet,
      narrow,
    }
    // A scoped-routed JSON seeds its route's guards (below) + direct observers only, never its readers' closures.
    const scopedSet = new Set(scopedJson)
    const seeds = new Set([...changedSet].filter(f => !scopedSet.has(f)))
    for (const f of scopedJson) for (const t of directObserverTests(reachScope, f)) seeds.add(t)
    const dirRootTests = new Set<string>()
    const dirObservers = (f: string, refs: ReadonlyMap<string, ReadonlySet<string>>): string[] =>
      [...refs].flatMap(([dir, referrers]) =>
        f === dir || f.startsWith(`${dir}/`) ? [...referrers] : [],
      )
    for (const f of dataFiles) {
      // A data file is observed by its path referrers and by test walkers / runtime loaders of an ancestor dir.
      const observers = [
        ...(reverse.get(f) ?? []),
        ...dirObservers(f, graph.preciseDirRefs),
        ...dirObservers(f, graph.dirRefs),
        ...dirObservers(f, graph.runtimeDirRefs),
        ...(shellRunners.get(f) ?? []),
      ]
      if (observers.length === 0)
        return full(
          `non-code file under ${f.split('/')[0]}/ has no path referrer or ancestor directory reference: ${f}`,
        )
      for (const o of observers) seeds.add(o)
    }
    if (kernelClosure && changed.some(f => /^scripts\/[^/]+\.json$/.test(f)))
      guardTests.push('tests/scripts-json-selector-coverage.test.ts')
    if (!narrow) {
      for (const t of guardTests) seeds.add(t)
      // Manifest readers observe every kernel file without a direct edge.
      if (kernelTouched) seeds.add(KERNEL_MANIFEST)
    }
    for (const f of changed.filter(c => !scopedSet.has(c))) {
      for (const r of dirObservers(f, graph.preciseDirRefs).concat(
        narrow ? [] : dirObservers(f, graph.dirRefs),
      )) {
        seeds.add(r)
        dirRootTests.add(r)
      }
    }
    const guards = new Set(guardTests)
    // kernel-core: every test importing ANY kernel file (directly or via tests/** helpers) + tagged/named core suites.
    const kernelImporters = new Set<string>()
    const importerStack = core ? [...kernel] : []
    while (importerStack.length > 0) {
      for (const r of reverseImport.get(importerStack.pop()!) ?? []) {
        if (!r.startsWith('tests/') || kernelImporters.has(r)) continue
        kernelImporters.add(r)
        importerStack.push(r)
      }
    }
    const coreTest = (t: string): boolean =>
      kernelImporters.has(t) || KERNEL_CORE_RE.test(t) || !!core?.isCoreTest(t)
    // Repo-wide guards read files the import graph cannot tie to a change: always on in every scoped selection.
    const repoGuards = new Set(guardScan.tests.filter(t => universeSet.has(t)))
    // Cache traffic rides a stderr line, not `reason`: a selection (plan) stays byte-identical cold vs warm.
    process.stderr.write(
      `test-impact: repo-guards=${repoGuards.size} repo_guard_cache_hits=${guardScan.cache.hits} ` +
        `repo_guard_cache_misses=${guardScan.cache.misses}\n`,
    )
    const alwaysOnTests = universe.filter(
      t =>
        repoGuards.has(t) ||
        (narrow
          ? guards.has(t)
          : ALWAYS_ON_SPINE.has(t) ||
            (kernelTouched && KERNEL_SUITE_RE.test(t)) ||
            (core && coreTest(t))),
    )
    const alwaysOnSet = new Set(alwaysOnTests)
    const changeBase = opts.changeBase ?? { kind: 'unknown' }
    const hit = narrowClosureTests(root, graph, changed, changeBase, seeds, s =>
      reverseReach(reachScope, s),
    )
    const closureTests = [...hit].filter(f => universeSet.has(f)).sort() // symbol-level barrels
    const { tests: opaqueTests, sources: opaqueSources } = opaqueSelection(reachScope, graph)
    const impacted = new Set([...closureTests, ...opaqueTests].filter(t => !alwaysOnSet.has(t)))
    const maxRatio =
      opts.maxClosureRatio ?? (kernelClosure ? Number.POSITIVE_INFINITY : DEFAULT_MAX_CLOSURE_RATIO)
    const ratio = impacted.size / universe.length
    if (ratio > maxRatio) {
      return full(
        `impacted closure ${impacted.size}/${universe.length} (${(ratio * 100).toFixed(1)}%) exceeds ` +
          `${(maxRatio * 100).toFixed(0)}% of fast tests`,
      )
    }
    const selectedTests = [...new Set([...alwaysOnTests, ...impacted])].sort()
    const jsonLane = scopedJson.length > 0 ? `${scopedJson.length} scoped-json file(s)` : ''
    const lane = kernelTouched
      ? `${core ? 'kernel-core' : kernelClosure ? 'pre-enqueue kernel-closure' : 'kernel-dependency closure'} ` +
        `(${kernelChanged.length} kernel file(s))` +
        (kernelDeps.length > 0 ? ` + ${kernelDeps.length} kernel-dependency file(s)` : '') +
        (metadataChanged.length > 0 ? ` + ${metadataChanged.length} kernel-metadata file(s)` : '') +
        (jsonLane && ` + ${jsonLane}`)
      : jsonLane && `pre-enqueue ${jsonLane}`
    return {
      mode: 'scoped',
      reason:
        (lane && `${lane}, `) +
        `graph-scoped: ${selectedTests.length}/${universe.length} fast tests ` +
        `(${alwaysOnTests.length} always-on, ${closureTests.length} closure, ${opaqueTests.length} opaque) ` +
        `for ${changed.length} changed file(s); repo-guards: ${repoGuards.size}` +
        `; dir-root safety ${universe.filter(t => dirRootTests.has(t)).length}` +
        (shellSeeds.size > 0 ? `; via shell/npm entrypoint(s): ${[...shellSeeds].join(', ')}` : ''),
      selectedTests,
      alwaysOnTests,
      closureTests,
      opaqueTests,
      opaqueSources,
      kernelTouched,
      changedFiles: changed,
      telemetry,
      fastTestCount,
      scannedFiles,
      elapsedMs: Math.round(performance.now() - t0),
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err)
    // Telemetry: a stale import or unreadable file must never widen the gate to FULL silently.
    process.stderr.write(`test-impact: graph resolution error, selecting FULL inventory: ${msg}\n`)
    return full(`graph builder error (fail-closed): ${msg}`)
  }
}

/** Changed files of `base...HEAD` plus staged, unstaged, and untracked working-tree changes. */
export function changedFilesSince(repoRoot: string, base: string): string[] {
  const git = (...args: string[]): string =>
    execFileSync('git', ['-c', 'core.quotepath=false', ...args], {
      cwd: repoRoot,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    })
  const out = new Set<string>()
  const add = (raw: string): void => {
    for (const line of raw.split(/\r?\n/)) {
      const f = toPosixRel(line.trim())
      if (f) out.add(f)
    }
  }
  add(git('diff', '--name-only', `${base}...HEAD`))
  add(git('diff', '--cached', '--name-only'))
  add(git('diff', '--name-only'))
  add(git('ls-files', '--others', '--exclude-standard'))
  return [...out].sort()
}

function main(argv: readonly string[]): number {
  let root = process.cwd()
  let changed: string[] | null = null
  let base: string | null = null
  let forceFull = false
  let maxClosureRatio: number | undefined
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    const val = (): string => {
      const v = argv[++i]
      if (v === undefined) throw new Error(`${a} requires a value`)
      return v
    }
    if (a === '--root') root = val()
    else if (a === '--changed') changed = [...(changed ?? []), ...val().split(',')]
    else if (a === '--changed-stdin')
      changed = [...(changed ?? []), ...readFileSync(0, 'utf8').split(/\r?\n/)]
    else if (a === '--base') base = val()
    else if (a === '--full') forceFull = true
    else if (a === '--max-ratio') maxClosureRatio = Number(val())
    else {
      process.stderr.write(`test-impact: unknown option ${a}\n`)
      return 2
    }
  }
  if (changed === null && base === null) {
    process.stderr.write('test-impact: pass --changed <files>, --changed-stdin, or --base <sha>\n')
    return 2
  }
  let files = changed ?? []
  if (base !== null) {
    try {
      files = [...files, ...changedFilesSince(root, base)]
    } catch {
      process.stdout.write(
        `${JSON.stringify({ ...computeImpactedTests(root, [], { forceFull: true }), reason: `cannot diff against base '${base}'` })}\n`,
      )
      return 0
    }
  }
  process.stdout.write(
    `${JSON.stringify(
      computeImpactedTests(root, files, {
        forceFull,
        maxClosureRatio,
        ...(base !== null && { changeBase: { kind: 'git', ref: base } }),
      }),
    )}\n`,
  )
  return 0
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  // After evaluation: the lazily `require`d URL/barrel folder imports this module, which must be evaluated by then.
  setImmediate(() => (process.exitCode = main(process.argv.slice(2))))
}
