/**
 * `tenancy` route settlement (`layer: verify`; the untouched kernels judge), discovered by
 * `scripts/gen-oracle-module-index.mts` and settled through `route-settlement-dispatch.ts`:
 * the aggregate-count variant on its own kernel witness (`tenancy-aggregate-count.variant.ts`), the handle-squat variant
 * on its own sibling settlement (`tenancy-handle-squat.variant.ts`), else the cross-tenant
 * canary claim (`prove-tenancy-settlement.ts`, whose rejections the `tenancy/rejection-armer.obligation.ts` armers
 * re-arm). Only a read round then sweeps the auto-matrix (`support/auto-matrix-adoption.ts`): a write / delete round's
 * verdict is its own (no read fact before its replay).
 */
import type { RouteSettle } from '../oracle-module-contract.ts'
import { withTenantPersonaHint } from '../prove-rejection-diagnostics.ts'
import { autoMatrixRead, settleTenancy } from '../prove-tenancy-settlement.ts'
import { settleWithAutoMatrix } from '../support/auto-matrix-adoption.ts'
import { settleAggregateCountVariant } from './tenancy-aggregate-count.variant.ts'
import { settleHandleSquatVariant } from './tenancy-handle-squat.variant.ts'

export const settle: RouteSettle = async ctx => {
  const aggregate = settleAggregateCountVariant(ctx)
  if (aggregate !== null) return aggregate
  const squat = settleHandleSquatVariant(ctx)
  if (squat !== null) return squat
  const { core, state, input, usedPlaintexts } = ctx
  const own = await settleTenancy(core, state, input, { kind: 'enabled', usedPlaintexts })
  const settled = withTenantPersonaHint(own, state.exchanges, core.personaMap.values())
  if ((input.mode ?? 'read') !== 'read') return settled
  const read = autoMatrixRead(core, input, usedPlaintexts)
  return settleWithAutoMatrix(core, state, input, settled, 'adopt_same_endpoint_read', read)
}
