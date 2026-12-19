/**
 * Route tables and gate-machinery classification of the fail-closed test selector (`test-impact.ts`), shared by the
 * merge-gate graph lane (`gate-graph-select.mts`, `gate-lane-plan.mts`), the worker preflight selector, pre-enqueue,
 * and `worker-gate.sh`'s hard-protected set.
 *
 * Gate machinery comes in two classes:
 *   - the RUNNER (`gateRunnerFiles`): the files that execute the selected suites or plan the lane. A diff to one never
 *     trusts any selection: always the full fast suite. Exact paths, no closure.
 *   - the SELECTOR (`gateSelectorFiles`): the selection code's own import closure. FULL by default; the gate's lane
 *     plan (`gate-lane-plan.mts`, a runner file) traces it like any code (`selectorCode: 'traced'`) AND runs the base
 *     tree's selector over the same diff, taking the union, so a selector bug cannot under-select its own landing.
 * Every other `scripts/**` file (pool / lease / lock helpers, the hang classifier) goes through the import graph.
 */
import { existsSync } from 'node:fs'
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { PARITY_DATA_PATTERN_ROUTES } from './test-impact-parity-routes.ts'
import { buildImportGraph, isCodeFile } from './test-impact-graph.ts'

export const KERNEL_MANIFEST = 'scripts/kernel-manifest.json'
/**
 * Shared pre-enqueue, preflight, and merge-gate routing for flat `scripts/*.json` files.
 * `kernel-metadata` traces kernel/parity suites, manifest readers, and file readers.
 * `scoped` traces data readers and guard tests. `referrers` (structural registries every reader consults in full) is
 * traced like any data file: the full reverse reach of its path / directory referrers, plus its guard suites.
 * `full` runs the whole fast inventory.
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
  | { readonly mode: 'referrers'; readonly tests: GuardSuites; readonly reason: string }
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
    mode: 'referrers',
    tests: ['tests/brand-casts-gate.test.ts', 'tests/brands-registry-custody.test.ts'],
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
    mode: 'referrers',
    tests: [
      'tests/layering-and-static-analysis-architecture.test.ts',
      'tests/file-scc-and-layer-gate.test.ts',
    ],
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

/**
 * The gate's test runner and lane planner (always FULL): a bug here can mis-run or mis-plan every gate. Modules these
 * load are NOT included: they are graph-scoped (a shell-run one also selects the suites spawning its shell entry).
 */
const GATE_RUNNER_FILES: readonly string[] = [
  'scripts/worker-gate.sh',
  'scripts/run-fast-tests.sh',
  'docs/reverify-v5.sh',
  'scripts/run-fast-tests.mjs',
  'scripts/pool-scheduler.mjs', // run-fast-tests.sh --pool; the gate/shard placement path
  'scripts/runtime-profile.ts', // run-fast-tests.sh hermetic env
  'scripts/test-tiers.ts', // run-fast-tests.sh tiers + the lane's kernel/critical test classification
  'scripts/gen-kernel-manifest.ts', // worker-gate.sh kernel-membership check
  'scripts/lib/gate-lane-plan.mts', // the graph-lane plan (base ∪ tip selector, kernel-core lane)
]
/** Roots of the selection code whose closure is the selector class (`gateSelectorFiles`). */
const GATE_SELECTOR_ROOTS: readonly string[] = [
  'scripts/lib/test-impact.ts',
  'scripts/lib/test-impact-graph.ts', // test-impact.ts's extracted graph half: its call-site loads are the selector's
  'scripts/lib/test-impact-routes.mts',
  'scripts/lib/gate-graph-select.mts',
  'scripts/lib/preflight-test-select.ts',
]

/** The runner class: always FULL (worker-gate.sh's hard-protected set and test-impact's machinery trigger). */
export function gateRunnerFiles(): Set<string> {
  return new Set(GATE_RUNNER_FILES)
}

/** The checkout this selector runs from (the gate's own tree; a fixture's symlinked selector resolves to its source). */
const SELECTOR_ROOT = resolve(fileURLToPath(new URL('../..', import.meta.url)))

/**
 * The selector class: GATE_SELECTOR_ROOTS plus their forward import closure under `scripts/`, minus runner files,
 * scanned in the checkout the running selector belongs to. A root is an entry program, so its call-site loads are
 * followed; below the roots only static imports are. Throws (callers fail closed to FULL) on a broken closure or an
 * opaque member (an import the graph cannot resolve would hide a selector file).
 */
export function gateSelectorFiles(): Set<string> {
  const code = GATE_SELECTOR_ROOTS.filter(f => existsSync(resolve(SELECTOR_ROOT, f)))
  const graph = buildImportGraph(SELECTOR_ROOT, code, true)
  const entries = new Set(GATE_SELECTOR_ROOTS)
  const seen = new Set(code)
  const stack = [...code]
  while (stack.length > 0) {
    const f = stack.pop()!
    if (graph.opaque.has(f)) throw new Error(`gate selector closure has an opaque member: ${f}`)
    const lazy = entries.has(f) ? undefined : graph.lazyImports.get(f)
    for (const [t, kind] of graph.forward.get(f) ?? []) {
      if (kind !== 'import' || lazy?.has(t) || seen.has(t) || !t.startsWith('scripts/')) continue
      seen.add(t)
      stack.push(t)
    }
  }
  for (const f of GATE_RUNNER_FILES) seen.delete(f)
  return seen
}
