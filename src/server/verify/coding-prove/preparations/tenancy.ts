/**
 * Host preparation of `tenancy` (`layer: verify`): the handle-squat variant's own choreography
 * (`oracles/tenancy-handle-squat.variant.ts`), else the cross-tenant canary claim's controls and re-arms
 * (`prove-tenancy-settlement.ts`, whose rejections the `oracles/tenancy/rejection-armer.obligation.ts` armers re-arm). Only
 * a read round then sweeps the auto-matrix (`support/auto-matrix-adoption.ts`): a write / delete round's verdict is its own
 * (no read fact before its replay). The next send often depends on the kernel's last verdict, so every evaluation is a
 * sealed judgment (`projector/sealed-settlement.ts`) the host plans from and the builder runs.
 */
import type { ArmPrepare, RouteSettlementContext } from '../oracle-module-contract.ts'
import { settleHandleSquatVariant } from '../oracles/tenancy-handle-squat.variant.ts'
import {
  newSettlementPlan,
  sealRelay,
  sealRound,
  type SettlementPlan,
} from '../projector/sealed-settlement.ts'
import { withTenantPersonaHint } from '../prove-rejection-diagnostics.ts'
import type { RoundExecutionResult } from '../prove-round-state.ts'
import { autoMatrixRead, settleTenancy } from '../prove-tenancy-settlement.ts'
import { settleWithAutoMatrix } from '../support/auto-matrix-adoption.ts'

export const prepare: ArmPrepare = async ctx => {
  const plan = newSettlementPlan(ctx.core)
  return { kind: 'tenancy', round: sealRound(plan, await standingOf(plan, ctx)) }
}

async function standingOf(
  plan: SettlementPlan,
  ctx: RouteSettlementContext,
): Promise<RoundExecutionResult> {
  const squat = await settleHandleSquatVariant(plan, ctx)
  if (squat !== null) return squat
  const { core, state, input, usedPlaintexts } = ctx
  const own = await settleTenancy(plan, core, state, input, { kind: 'enabled', usedPlaintexts })
  const exchanges = [...state.exchanges]
  const settled = sealRelay(plan, own, r =>
    withTenantPersonaHint(r, exchanges, core.personaMap.values()),
  )
  if ((input.mode ?? 'read') !== 'read') return settled
  const read = autoMatrixRead(plan, core, input, usedPlaintexts)
  return settleWithAutoMatrix(plan, core, state, input, settled, 'adopt_same_endpoint_read', read)
}
