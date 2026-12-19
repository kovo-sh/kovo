/**
 * `sensitive_disclosure` variant of the `field_scope_rls` route settlement (`layer: verify`, selection only): the
 * causal authorized-read disclosure route (PGT-E5) shares the field-level authz settlement kind but settles through
 * its own causal claim (`prove-sensitive-disclosure-route.ts` -> `kernel.evaluateCausalProof`, relayed verbatim).
 */
import type { RouteSettlementContext } from '../oracle-module-contract.ts'
import type { RoundExecutionResult } from '../prove-round-state.ts'
import {
  SENSITIVE_DISCLOSURE_ORACLE,
  settleSensitiveDisclosureRound,
} from '../prove-sensitive-disclosure-route.ts'

/** The causal disclosure settlement of a `field_scope_rls` arm routed from its canonical name; `null` for every other. */
export function settleSensitiveDisclosureVariant(
  ctx: RouteSettlementContext,
): Promise<RoundExecutionResult> | null {
  if (ctx.plan.route.canonical !== SENSITIVE_DISCLOSURE_ORACLE) return null
  return settleSensitiveDisclosureRound(ctx.core, ctx.state, ctx.input)
}
