/**
 * The merge-batch gate's cache-hit and gate-start log lines (merge-batch-default-gate.mts). The perf digest
 * (perf-telemetry-layers.mts `gateTreeCacheHitPct`) matches these tokens, so they have one source of truth here.
 */

export const GATE_CACHE_HIT_TOKEN = 'gate-cache hit'
export const GATE_START_TAG = 'GATE_START'

/** `merge-batch: gate-cache hit (tree <t>, base tree <b>); skipping <cmd>`. */
export function formatGateCacheHitLine(tree: string, baseTree: string, gateCmd: string): string {
  return `merge-batch: ${GATE_CACHE_HIT_TOKEN} (tree ${tree}, base tree ${baseTree}); skipping ${gateCmd}`
}

/** The first line of every gate log: `GATE_START label=<l> pin=<p|none> hint=<h|any>`. */
export function formatGateStartLine(
  label: string,
  pinned: string | undefined,
  hint: string | undefined,
): string {
  return `${GATE_START_TAG} label=${label} pin=${pinned || 'none'} hint=${hint || 'any'}`
}
