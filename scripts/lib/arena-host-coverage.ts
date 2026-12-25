/**
 * C39-E7: project the host runtime's earned-completion `CoverageSummary` (`rt.getCoverageSummary()`) onto the arena
 * fairness gate's `HostCoverageSummary`. Every field is read from the host-owned ledger, never engine self-report:
 *   - `tier0Total` / `tier0Open`: tier-0 obligations, and those not yet at a terminal outcome;
 *   - `uninspectedModules` (white-box): source modules the run never read, unranked;
 *   - `openAtStop`: pending + blocked obligations plus (white-box) those unread modules.
 */
import {
  isTerminalOutcome,
  OBLIGATION_OUTCOMES,
  type CoverageSummary,
} from '../../src/server/core/coverage/coverage-summary.ts'
import { stopReasonFromCounters, type HostCoverageSummary } from './arena-fairness.ts'

function hostCoverageSummaryFromRuntime(s: CoverageSummary): HostCoverageSummary {
  const tier0 = s.byTier[0]
  const tier0Total = OBLIGATION_OUTCOMES.reduce((n, o) => n + tier0[o], 0)
  const tier0Open = OBLIGATION_OUTCOMES.reduce(
    (n, o) => n + (isTerminalOutcome(o) ? 0 : tier0[o]),
    0,
  )
  const owed = s.frontier.pending.length + s.frontier.blocked.length
  if (!s.whiteBox) return { mode: 'black_box', tier0Total, tier0Open, openAtStop: owed }
  const uninspectedModules = s.sourceModules.uninspected.length
  const openAtStop = owed + uninspectedModules
  return { mode: 'white_box', tier0Total, tier0Open, openAtStop, uninspectedModules }
}

/** Stop accounting of one in-process arena cell, read at engine stop (before the runtime is disposed). */
export interface CellHostStop {
  readonly stopReason: string
  readonly budgetUsd: number
  /** Absent on hosts that do not track coverage obligations (the legacy `confirmedCount === 0` rule applies). */
  readonly coverageSummary?: HostCoverageSummary
}

/** Attested engine stop reason (`*.stop.<reason>` counters) plus the host ledger's `rt.getCoverageSummary()`. */
export function hostCellStop(
  rt: { getCoverageSummary?: (() => CoverageSummary) | undefined },
  counters: Readonly<Record<string, number>>,
  budgetUsd: number,
): CellHostStop {
  const summary = rt.getCoverageSummary?.()
  return {
    stopReason: stopReasonFromCounters(counters),
    budgetUsd,
    ...(summary === undefined ? {} : { coverageSummary: hostCoverageSummaryFromRuntime(summary) }),
  }
}
