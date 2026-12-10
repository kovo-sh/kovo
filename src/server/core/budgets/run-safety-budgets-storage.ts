// Run-scoped funnel-ledger row ceilings (`static_surface_rows`, `swarm_unit_ledger`) + store read page sizes.

/**
 * Default page size of `FindingCodec.queryFindings` when the caller passes no `limit` (callers page with
 * `limit`/`offset`). An id lookup pages by its id count instead, so a point lookup is never truncated.
 */
export const FINDING_QUERY_PAGE_ROWS = 500

/**
 * Page size (memory bound only, never a truncation) of the endpoint-probe 404 check, which pages the run's whole
 * exchange history for one origin+method until it reaches a verdict.
 */
// kovo-cap: physical:ROUTE_PROBE_EXCHANGE_PAGE_ROWS (per-page row load; the scan itself is exhaustive)
export const ROUTE_PROBE_EXCHANGE_PAGE_ROWS = 200

/**
 * Character ceiling of an operator triage note (verification-lead disposition): a storage-bloat guard. An
 * over-ceiling note is rejected (fail closed), never silently truncated.
 */
// kovo-cap: physical:OPERATOR_NOTE_MAX_CHARS (stored operator note length; over-ceiling input rejected)
export const OPERATOR_NOTE_MAX_CHARS = 4_000

/**
 * Funnel-ledger row ceilings, scaled to the run workload: a lane persists at most
 * `max(floorRows, workload * rowsPerWorkloadUnit)` rows, bounded by the finite `hardCeilingRows` OOM / disk guard.
 * The static-surface lane's workload is its projected row count (route IR records + sink hypotheses, each already
 * bounded by its own extraction ceiling); the swarm lane's is the planned unit count at swarm launch (frontier-minted,
 * streamed and blueprint units grow past it). Never silent: an overflow row is counted (`dropped`) and reported with
 * `truncated: true` on `session.static_surface.index_persisted` / `swarm.unit_ledger.flushed`.
 */
export const FUNNEL_LEDGER_ROW_BUDGETS = Object.freeze({
  floorRows: 2_048,
  rowsPerWorkloadUnit: 4,
  hardCeilingRows: 100_000,
} as const)

/** Workload-scaled funnel-ledger row cap (see {@link FUNNEL_LEDGER_ROW_BUDGETS}). */
export function resolveFunnelLedgerRowCap(workload: number): number {
  const units = Number.isFinite(workload) ? Math.max(0, Math.trunc(workload)) : 0
  const scaled = Math.max(
    FUNNEL_LEDGER_ROW_BUDGETS.floorRows,
    units * FUNNEL_LEDGER_ROW_BUDGETS.rowsPerWorkloadUnit,
  )
  return Math.min(FUNNEL_LEDGER_ROW_BUDGETS.hardCeilingRows, scaled)
}

/**
 * Physical OOM / DoS ceilings on directory entries visited per GC walk root (bounds lstat/readdir work): the
 * orphan sweep (`scratch/`, `artifacts/`, `agent-sessions/`) and the TTL temp-file purge. Never silent: a walk
 * that hits its ceiling reports `walkTruncated: true` and degrades the maintenance cycle's completeness verdict.
 */
// kovo-cap: physical:GC_WALK_OOM_GUARD — directory entries visited per orphan-sweep root.
export const ORPHAN_SWEEP_WALK_MAX_ENTRIES = 50_000
// kovo-cap: physical:GC_WALK_OOM_GUARD — directory entries visited per TTL temp-purge root.
export const TTL_TEMP_PURGE_WALK_MAX_ENTRIES = 25_000
