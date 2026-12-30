/** How a live gauntlet scan ended, read off its `summary.json` (`readLiveSummary` in `runner.mts`). */

/**
 * The operator limit that ended a scan cleanly: its `--budget-usd` (`budget_paused`, or a run the engine settled at
 * `usd_budget`, which exits 0), or the `--timeout-sec` deadline of an incomplete run. `null`: no such stop.
 */
export function cleanIncompleteStop(
  s: Readonly<Record<string, unknown>>,
): 'budget' | 'deadline' | null {
  if (s.status === 'budget_paused') return 'budget'
  const settled = (s.status === 'stopped' || s.status === 'complete') && s.outcome !== 'failed'
  if (settled && s.stopReason === 'usd_budget') return 'budget'
  const deadline =
    s.status === 'stopped' && s.outcome === 'completed' && s.stopReason === 'deadline'
  return deadline ? 'deadline' : null
}
