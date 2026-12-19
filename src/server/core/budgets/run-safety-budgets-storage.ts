// Store read page sizes + storage OOM / bloat ceilings.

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
 * Physical OOM / DoS ceilings on directory entries visited per GC walk root (bounds lstat/readdir work): the
 * orphan sweep (`scratch/`, `artifacts/`, `agent-sessions/`) and the TTL temp-file purge. Never silent: a walk
 * that hits its ceiling reports `walkTruncated: true` and degrades the maintenance cycle's completeness verdict.
 */
// kovo-cap: physical:GC_WALK_OOM_GUARD — directory entries visited per orphan-sweep root.
export const ORPHAN_SWEEP_WALK_MAX_ENTRIES = 50_000
// kovo-cap: physical:GC_WALK_OOM_GUARD — directory entries visited per TTL temp-purge root.
export const TTL_TEMP_PURGE_WALK_MAX_ENTRIES = 25_000
