/**
 * Engine wall-clock budget for an operator-requested harness deadline (CLI `--timeout-sec`, realistic-bench
 * `--max-duration-ms`): the deadline minus a finalize margin (10%, at most 2 minutes, never below 1 minute) so the engine
 * winds down and writes its report before the harness deadline stops the run. Handed to `Execution` as
 * `maxDurationMs` (`resolveRunWallClockBudget`'s `explicitMs`). Pure.
 */
export function engineRunDurationMs(harnessDeadlineMs: number): number {
  const totalMs = Math.floor(harnessDeadlineMs)
  return Math.max(60_000, totalMs - Math.min(120_000, Math.floor(totalMs * 0.1)))
}
