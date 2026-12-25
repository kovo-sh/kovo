/**
 * Host preparation of `tenancy` (`layer: verify`): the handle-squat variant's own choreography
 * (`oracles/tenancy-handle-squat.variant.ts`), else the cross-tenant canary claim's controls and re-arms
 * (`prove-tenancy-settlement.ts`, whose rejections the `oracles/tenancy/rejection-armer.obligation.ts` armers re-arm). The next send often depends on the kernel's last verdict, so every evaluation is
 * made here, once, on the pass's judge buffer (`projector/judge-buffer.ts`), which the builder commits.
 */
import type { ArmPrepare, RouteSettlementContext } from '../oracle-module-contract.ts'
import { settleHandleSquatVariant } from '../oracles/tenancy-handle-squat.variant.ts'
import { openJudgeBuffer, type JudgeBuffer, type SealedRound } from '../projector/judge-buffer.ts'
import type { RoundExecutionResult } from '../prove-round-state.ts'
import { settleTenancy } from '../prove-tenancy-settlement.ts'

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
  const { core, state, input, usedPlaintexts } = ctx
  return settleTenancy(buffer, core, state, input, { kind: 'enabled', usedPlaintexts })
}
