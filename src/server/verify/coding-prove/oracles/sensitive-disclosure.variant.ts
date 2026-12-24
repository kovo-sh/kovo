/**
 * `sensitive_disclosure` variant of the `field_scope_rls` settlement kind (`layer: verify`, selection only): the causal
 * authorized-read disclosure route (PGT-E5) shares the field-level authz settlement kind but settles its own causal
 * claim, so its host preparation is its own (`prove-sensitive-disclosure-route.ts`).
 */
import type { PreparedRound, RouteSettlementContext } from '../oracle-module-contract.ts'
import { SENSITIVE_DISCLOSURE_ORACLE } from '../projector/disclosure-settlement.ts'
import { prepareSensitiveDisclosure } from '../prove-sensitive-disclosure-route.ts'

/** The host preparation of a `field_scope_rls` arm routed from the disclosure route; `null` for every other route. */
export async function prepareSensitiveDisclosureVariant(
  ctx: RouteSettlementContext,
): Promise<PreparedRound | null> {
  if (ctx.plan.route.canonical !== SENSITIVE_DISCLOSURE_ORACLE) return null
  return { kind: 'disclosure', disclosure: await prepareSensitiveDisclosure(ctx) }
}
