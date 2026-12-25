/**
 * Host preparation of `tenancy` (`layer: verify`): the handle-squat variant's own choreography
 * (`oracles/tenancy-handle-squat.variant.ts`), else the cross-tenant canary claim's controls and re-arms
 * (`choreography/families/tenancy.choreography.ts`, whose rejections the `choreography/families/tenancy.choreography.ts` armers re-arm). The next send often depends on the kernel's last verdict, so every evaluation is
 * made here, once, on the pass's judge buffer (`projector/judge-buffer.ts`), which the builder commits.
 */
import type { ArmPrepare, RouteSettlementContext } from '../oracle-module-contract.ts'
import { GENERATED_CHOREOGRAPHIES } from '../oracles/generated-oracle-choreographies.ts'
import { settleHandleSquatVariant } from '../oracles/tenancy-handle-squat.variant.ts'
import { openJudgeBuffer, type JudgeBuffer, type SealedRound } from '../projector/judge-buffer.ts'
import type { RoundExecutionResult } from '../prove-round-state.ts'

export const prepare: ArmPrepare<SealedRound> = async ctx => {
  const buffer = openJudgeBuffer(ctx.core)
  return { kind: 'ready', evidence: buffer.seal(await standingOf(buffer, ctx)) }
}

async function standingOf(
  buffer: JudgeBuffer,
  ctx: RouteSettlementContext,
): Promise<RoundExecutionResult> {
  const squat = await settleHandleSquatVariant(buffer, ctx)
  if (squat !== null) return squat
  return GENERATED_CHOREOGRAPHIES.tenancy.settle(buffer, ctx)
}
