/**
 * C39-E7: project the host runtime's earned-completion `CoverageSummary` (`rt.getCoverageSummary()`) onto the arena
 * fairness gate's `HostCoverageSummary`. Every field is read from the host-owned ledger, never engine self-report:
 *   - `tier0Total` / `tier0Open`: tier-0 obligations, and those not yet at a terminal outcome;
 *   - `uninspectedCriticalFrontier`: handler modules that gate completion (white-box with zero Route-IR routes) and
 *     are still uninspected — the same tier filter `HostCoverageLedger` gates completion on;
 *   - `openAtStop`: pending + blocked obligations plus that gating module frontier;
 *   - `gtC` (black-box / dynamic discovery): Good-Turing coverage as `{ covered: N - f1, total: N }`, saturated
 *     exactly when the host estimator is (`N > 0`, zero singletons).
 */
import {
  isTerminalOutcome,
  OBLIGATION_OUTCOMES,
  type CoverageSummary,
} from '../../src/server/core/coverage/coverage-summary.ts'
import { stopReasonFromCounters, type HostCoverageSummary } from './arena-fairness.ts'

/** Module tiers the host completion gate blocks on (`HostCoverageLedger.gatingModules`: tier 0 and 1). */
const GATING_MODULE_TIERS: ReadonlySet<number> = new Set([0, 1])

function hostCoverageSummaryFromRuntime(s: CoverageSummary): HostCoverageSummary {
  const tier0 = s.byTier[0]
  const tier0Total = OBLIGATION_OUTCOMES.reduce((n, o) => n + tier0[o], 0)
  const tier0Open = OBLIGATION_OUTCOMES.reduce(
    (n, o) => n + (isTerminalOutcome(o) ? 0 : tier0[o]),
    0,
  )
  const uninspectedCriticalFrontier = s.sourceModules.gatesCompletion
    ? s.sourceModules.uninspected.filter(m => GATING_MODULE_TIERS.has(m.tier)).length
    : 0
  const openAtStop =
    s.frontier.pending.length + s.frontier.blocked.length + uninspectedCriticalFrontier
  const base = { tier0Total, tier0Open, openAtStop, uninspectedCriticalFrontier }
  if (s.blackBox === null) return { mode: 'white_box', ...base }
  const { observations, singletons } = s.blackBox
  return {
    mode: 'black_box',
    ...base,
    gtC: { covered: observations - singletons, total: observations },
  }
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
