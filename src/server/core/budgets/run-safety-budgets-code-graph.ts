/**
 * `kovo-graph sql` physical ceilings. The raw read-only SQL passthrough is served to sandboxed workers as a host
 * builtin, and worker input can be steered by the untrusted white-box repository, so a query (unbounded recursive CTE,
 * large cross join) must never block the host event loop or grow host memory without bound. The engine runs each
 * `sql` query in a child process (`discovery/code-graph/sql-child.ts`) that is SIGKILLed past either ceiling; the
 * caller gets exit 1 with a stderr line naming the ceiling (never a silent truncation).
 */

import { resolveBoundedBudgetCap } from './run-safety-budgets-bounds.ts'

/** Wall-clock ceiling for one `kovo-graph sql` query child (spawn + open + step every row). */
// kovo-cap: physical:CODE_GRAPH_SQL_BUDGETS (host event-loop stall ceiling; exceeding it fails closed with exit 1)
const CODE_GRAPH_SQL_TIMEOUT_MS = 10_000
/** Stdout ceiling for one `kovo-graph sql` query child (buffered in host memory before the shell spill applies). */
// kovo-cap: physical:CODE_GRAPH_SQL_BUDGETS (host memory ceiling; exceeding it fails closed with exit 1)
const CODE_GRAPH_SQL_MAX_OUTPUT_BYTES = 16 * 1024 * 1024

/** Env overrides; each may only lower its ceiling (clamped to the hard value above). */
const CODE_GRAPH_SQL_ENV_KEYS = {
  timeoutMs: 'KOVO_CODE_GRAPH_SQL_TIMEOUT_MS',
  maxOutputBytes: 'KOVO_CODE_GRAPH_SQL_MAX_OUTPUT_BYTES',
} as const

export interface CodeGraphSqlBudgets {
  readonly timeoutMs: number
  readonly maxOutputBytes: number
}

/** Resolve the `kovo-graph sql` child ceilings (read per query, so an operator lowering takes effect at once). */
export function resolveCodeGraphSqlBudgets(): CodeGraphSqlBudgets {
  return {
    timeoutMs: resolveBoundedBudgetCap(
      undefined,
      CODE_GRAPH_SQL_ENV_KEYS.timeoutMs,
      CODE_GRAPH_SQL_TIMEOUT_MS,
      CODE_GRAPH_SQL_TIMEOUT_MS,
    ),
    maxOutputBytes: resolveBoundedBudgetCap(
      undefined,
      CODE_GRAPH_SQL_ENV_KEYS.maxOutputBytes,
      CODE_GRAPH_SQL_MAX_OUTPUT_BYTES,
      CODE_GRAPH_SQL_MAX_OUTPUT_BYTES,
    ),
  }
}

/**
 * Wall-clock ceiling the run-shared plane's first preparation waits on the white-box code-graph build, so the Root's
 * one-time orientation card and opening turn see `code-graph.md`. An untrusted repository must never stall the scan:
 * past it the plane opens without a graph (counted `surface.code_graph.stage_wait_timeout`); the build keeps running
 * and publishes later, and the bridge joins it at close.
 */
// kovo-cap: physical:CODE_GRAPH_STAGE_WAIT (host stall ceiling on plane preparation; past it fails open, counted)
const CODE_GRAPH_STAGE_WAIT_MS = 30_000

/** Resolve the plane-preparation wait on the code-graph build (`KOVO_CODE_GRAPH_STAGE_WAIT_MS` may only lower it). */
export function resolveCodeGraphStageWaitMs(): number {
  return resolveBoundedBudgetCap(
    undefined,
    'KOVO_CODE_GRAPH_STAGE_WAIT_MS',
    CODE_GRAPH_STAGE_WAIT_MS,
    CODE_GRAPH_STAGE_WAIT_MS,
  )
}
