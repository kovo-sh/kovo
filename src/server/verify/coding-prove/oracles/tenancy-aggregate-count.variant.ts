/**
 * `tenancy_aggregate_count` variant of the `tenancy` route settlement (`layer: verify`, selection only): PGT2-K4, a
 * scalar count's causal step linearity (never a canary echo) settles on its own kernel witness
 * (`prove-aggregate-count-route.ts`, `evaluateAggregateCountWitness`), never through the canary claim or the
 * auto-matrix sweep.
 */
import { AGGREGATE_COUNT_ORACLE_ID } from '../../../kernel/oracles/tenancy-count-delta-witness.ts'
import type { RouteSettlementContext } from '../oracle-module-contract.ts'
import { settleAggregateCountRound } from '../prove-aggregate-count-route.ts'
import type { RoundExecutionResult } from '../prove-round-state.ts'

/** The aggregate-count settlement of a `tenancy` arm routed from its canonical name; `null` for every other route. */
export function settleAggregateCountVariant(
  ctx: RouteSettlementContext,
): Promise<RoundExecutionResult> | null {
  if (ctx.plan.route.canonical !== AGGREGATE_COUNT_ORACLE_ID) return null
  return settleAggregateCountRound(ctx.core, ctx.state, ctx.input)
}
