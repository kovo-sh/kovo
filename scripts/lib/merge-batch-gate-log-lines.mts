/**
 * Gate log lines with a reader elsewhere, each with one source of truth here:
 *   - the gate-start line (merge-batch-default-gate.mts); the perf digest (perf-telemetry-layers.mts `gates`) matches it;
 *   - `HOST_TIMEOUT_CLEARED` (sharded-gate-run.mts): the test files one shard only timed out on and another node passed.
 *     Its shard's section keeps the FAIL rows (they are the evidence against that node), so whoever reads a gate log's
 *     failing test files must leave these out (`hostTimeoutClearedFiles`, merge-batch-main-red.mts).
 */

export const GATE_START_TAG = 'GATE_START'

/** The first line of every gate log: `GATE_START label=<l> pin=<p|none> hint=<h|any>`. */
export function formatGateStartLine(
  label: string,
  pinned: string | undefined,
  hint: string | undefined,
): string {
  return `${GATE_START_TAG} label=${label} pin=${pinned || 'none'} hint=${hint || 'any'}`
}

/** `[sharded-gate] HOST_TIMEOUT_CLEARED shard=<spec> from=<node> to=<node> files=<f,...>`: written above the gate log's
 *  first shard section for each shard whose timeouts all passed elsewhere, one line per run that passed some of them. */
export function formatHostTimeoutCleared(c: {
  readonly spec: string
  readonly from: string
  readonly to: string
  readonly files: readonly string[]
}): string {
  return `[sharded-gate] HOST_TIMEOUT_CLEARED shard=${c.spec} from=${c.from} to=${c.to} files=${c.files.join(',')}`
}

/** Ends a sharded gate's part of a gate log whose single-node fallback writes the rest: `HOST_TIMEOUT_CLEARED` says
 *  nothing about that second run of the same files. */
export const SINGLE_NODE_GATE_LINE =
  '[sharded-gate] SINGLE_NODE_GATE: the output of the single-node gate follows'

const CLEARED_RE = /^\[sharded-gate\] HOST_TIMEOUT_CLEARED shard=\S+ from=\S+ to=\S+ files=(\S+)$/gm
const FIRST_SECTION_RE = /^==== shard \S+ @ \S+ \(exit /m

/** The files a gate log's coordinator cleared. Only its lines above the first shard section count: a section is test
 *  output, and one section read alone (that node's own run) clears nothing. Pure. */
export function hostTimeoutClearedFiles(log: string): ReadonlySet<string> {
  const head = log.slice(0, FIRST_SECTION_RE.exec(log)?.index ?? 0)
  return new Set([...head.matchAll(CLEARED_RE)].flatMap(m => m[1].split(',')))
}
