/**
 * The merge-batch gate's gate-start log line (merge-batch-default-gate.mts). The perf digest (perf-telemetry-layers.mts
 * `gates`) matches this token, so it has one source of truth here.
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
