/**
 * `tenancy_handle_squat` variant of the `tenancy` host preparation (`layer: verify`, selection only): the handle-squat
 * kernel orders its own choreography (`prove-handle-squat-settlement.ts`, bound onto the round's host ports by
 * `prove-tenancy-settlement.ts` `settleHandleSquatRound`), never the canary claim or the auto-matrix sweep.
 */
import type { RouteSettlementContext } from '../oracle-module-contract.ts'
import { HANDLE_SQUAT_ORACLE } from '../prove-handle-squat-settlement.ts'
import type { SettlementPlan } from '../projector/sealed-settlement.ts'
import type { RoundExecutionResult } from '../prove-round-state.ts'
import { settleHandleSquatRound } from '../prove-tenancy-settlement.ts'

/** The handle-squat settlement of a `tenancy` arm routed from its canonical name; `null` for every other route. */
export async function settleHandleSquatVariant(
  plan: SettlementPlan,
  ctx: RouteSettlementContext,
): Promise<RoundExecutionResult | null> {
  if (ctx.plan.route.canonical !== HANDLE_SQUAT_ORACLE) return null
  const { core, state, input } = ctx
  return settleHandleSquatRound(plan, core, state, input)
}
