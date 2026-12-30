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
type GuardSuites = readonly [string, ...string[]]
/**
 * Route of a checked-in DATA file, shared by pre-enqueue, the worker preflight selector, the merge-gate graph lane,
 * and `worker-gate.sh`'s hard-protected set. Derived from the path (no per-file table to register a new JSON in):
 *   - `kernel-metadata`: the kernel manifest and the parity corpus / pin signatures (kernel/parity suite + readers);
 *   - `scoped`: a flat TP scenario record (its scenario gate suites only);
 *   - `full`: structural config every module's placement depends on (`STRUCTURAL_CONFIG_JSON`);
 *   - `referrers`: every other `scripts/*.json` or `scripts/<name>.d/*.json` drop-in (generated baselines, pending
 *     ledgers, move ledgers): its readers (files naming it by path; a drop-in's directory / sibling-ledger readers)
 *     and the suites one reverse edge from a reader run beside the always-on spine; the static checkers run
 *     unconditionally in every gate. A JSON with no reader outside `tests/` fails closed to FULL in the selector.
 */
export type ScriptsJsonRoute =
  | { readonly mode: 'kernel-metadata'; readonly tests: GuardSuites }
  | { readonly mode: 'scoped'; readonly tests: GuardSuites }
  | { readonly mode: 'referrers' }
  | { readonly mode: 'full'; readonly reason: string }
/** Structural config: a layer / brand-owner change re-places modules no import edge names, so it runs everything. */
const STRUCTURAL_CONFIG_JSON: ReadonlyMap<string, string> = new Map([
  ['scripts/brand-registry.json', 'brand owner registry: which file may mint each brand'],
  ['scripts/layer-map.json', 'architecture layer DAG assigning every module its layer'],
])
/**
 * The code roots a change is graph-traced under: a code file there reaches the suites that import, spawn, read or walk
 * it, a data file needs an observer (else FULL). An untracked file under one bypasses the graph cache.
 */
export const GRAPH_CODE_ROOTS = ['src', 'worker', 'tests', 'scripts', 'packages', 'tools'] as const
/**
 * Shipped trees (the CLI, the run viewer): their code is also copied, packed or served by directory at run time, so a
 * changed code file there is routed like a data file (runtime directory readers count; no observer at all is FULL).
 */
export const isShippedTreeFile = (f: string): boolean => /^(?:packages|tools)\//.test(f)
/** Nested build inputs and dotfiles: they configure whole trees, so no data route ever scopes one. */
export const NESTED_BUILD_INPUT_RE =
  /(?:^|\/)(?:package(?:-lock)?\.json|tsconfig[^/]*\.json|Dockerfile[^/]*|\.[^/]+|[^/]+\.(?:sh|bash))$/
/** A flat `scripts/*.json` or a JSON drop-in of a `scripts/<name>.d/` directory. */
const SCRIPTS_DATA_JSON_RE = /^scripts\/(?:[^/]+\.d\/)?[^/]+\.json$/
const PARITY_PIN_DATA_RE = /^tests\/parity\/(?:corpus|pin-signatures)\/[^/]+\.json$/
const KERNEL_MANIFEST_ROUTE: ScriptsJsonRoute = {
  mode: 'kernel-metadata',
  tests: ['tests/kernel-parity-pin.test.ts'],
}
const PARITY_PIN_ROUTE: ScriptsJsonRoute = {
  mode: 'kernel-metadata',
  tests: [
    'tests/kernel-parity-pin.test.ts',
    'tests/kernel-parity-pin-per-file-directory.test.ts',
    'tests/check-contract-change-history.test.ts',
  ],
}
const REFERRERS: ScriptsJsonRoute = Object.freeze({ mode: 'referrers' })

/** The one data-file route lookup (see `ScriptsJsonRoute`); `undefined`: not routed data (graph-classified as is). */
export function dataFileRoute(file: string): ScriptsJsonRoute | undefined {
  if (file === KERNEL_MANIFEST) return KERNEL_MANIFEST_ROUTE
  if (PARITY_PIN_DATA_RE.test(file)) return PARITY_PIN_ROUTE
  for (const [re, route] of PARITY_DATA_PATTERN_ROUTES) if (re.test(file)) return route
  const structural = STRUCTURAL_CONFIG_JSON.get(file)
  if (structural !== undefined) return { mode: 'full', reason: structural }
  return SCRIPTS_DATA_JSON_RE.test(file) && !NESTED_BUILD_INPUT_RE.test(file)
    ? REFERRERS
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
  // pool-scheduler.mjs's own body, split by responsibility: probe, placement, remote scripts and remote runs
  'scripts/lib/pool-node-probe.mts',
  'scripts/lib/pool-ssh-exec.mts',
  'scripts/lib/pool-node-select.mts',
  'scripts/lib/pool-remote-gate.mts',
  'scripts/lib/pool-remote-job.mts',
  'scripts/lib/pool-remote-script.mts',
  'scripts/lib/pool-remote-ship.mts',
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
export const SELECTOR_ROOT = resolve(fileURLToPath(new URL('../..', import.meta.url)))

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
