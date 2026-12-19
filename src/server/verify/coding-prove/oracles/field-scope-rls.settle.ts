/**
 * `field_scope_rls` route settlement (`layer: verify`): the causal `sensitive_disclosure` route settles on its own
 * variant (`sensitive-disclosure.variant.ts`); every other canonical route of the kind through the field-level authz
 * settlement (`prove-field-scope-settlement.ts`).
 */
import type { RouteSettle } from '../oracle-module-contract.ts'
import { settleFieldScopeRls } from '../prove-field-scope-settlement.ts'
import { settleSensitiveDisclosureVariant } from './sensitive-disclosure.variant.ts'

export const settle: RouteSettle = async ctx =>
  settleSensitiveDisclosureVariant(ctx) ?? settleFieldScopeRls(ctx.core, ctx.state, ctx.input)
