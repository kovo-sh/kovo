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
import { buildImportGraph } from './test-impact-graph.ts'

export {
  dataFileRoute,
  GRAPH_CODE_ROOTS,
  isShippedTreeFile,
  KERNEL_MANIFEST,
  NESTED_BUILD_INPUT_RE,
  type ScriptsJsonRoute,
} from './test-impact-data-routes.mts'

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
