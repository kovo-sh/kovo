/**
 * The swarm's global turn ceiling: ONE derivation (`scripts/check-budget-single-source.ts` canonical resolver) shared
 * by the coding swarm's seam bridge (`cfg.maxTurns`), the v9 turn driver and the legacy coordinator's CAM pool share.
 */
import type { SwarmTurnWindowInput } from '../../core/budgets/run-safety-budgets-workload.ts'
import { resolveSwarmTurnWindow, resolveV9GlobalTurnBudget } from '../../run-safety-budgets.ts'

export function resolveSwarmGlobalTurnCeiling(
  input: SwarmTurnWindowInput & { readonly budgetUsd?: number },
) {
  const window = resolveSwarmTurnWindow(input)
  const usd = input.budgetUsd !== undefined ? { budgetUsd: input.budgetUsd } : {}
  return {
    window,
    maxTurns: resolveV9GlobalTurnBudget({ maxDurationMs: window.windowMs, ...usd }).maxTurns,
  }
}
