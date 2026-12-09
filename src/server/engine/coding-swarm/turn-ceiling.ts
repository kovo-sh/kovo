/**
 * The v9 turn driver's global turn ceiling: ONE derivation (`scripts/check-budget-single-source.ts` canonical
 * resolver). The coding swarm's seam bridge no longer derives a synthetic `cfg.maxTurns` from wall-clock seconds:
 * its engines are bounded by the operator `budgetUsd`, an explicit `maxTurns`, and the run deadline `AbortSignal`.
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
