/**
 * `tenancy_handle_squat` variant of the `tenancy` host preparation (`layer: verify`, selection only): the handle-squat
 * kernel orders its own choreography (`prove-handle-squat-settlement.ts`, bound onto the round's host ports by
 * `choreography/families/tenancy.choreography.ts` `settleHandleSquatRound`), never the canary claim.
 */
import type { RouteSettlementContext } from '../oracle-module-contract.ts'
import type { JudgeBuffer } from '../projector/judge-buffer.ts'
import type { RoundExecutionResult } from '../prove-round-state.ts'
import { settleHandleSquatRound } from '../choreography/families/tenancy.choreography.ts'

/** The handle-squat settlement of a `tenancy` arm routed from its canonical name; `null` for every other route. */
export async function settleHandleSquatVariant(
  buffer: JudgeBuffer,
  ctx: RouteSettlementContext,
): Promise<RoundExecutionResult | null> {
  if (ctx.plan.route.canonical !== 'tenancy_handle_squat') return null
  const { core, state, input } = ctx
  return settleHandleSquatRound(buffer, core, state, input)
}
