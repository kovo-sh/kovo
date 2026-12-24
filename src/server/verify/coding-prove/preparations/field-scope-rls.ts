/** Host preparation of `field_scope_rls` (`layer: verify`): the anonymous replay of the round's cited read. */
import type { ArmPrepare } from '../oracle-module-contract.ts'
import { prepareSensitiveDisclosureVariant } from '../oracles/sensitive-disclosure.variant.ts'
import { fieldScopeAnonProbeOf } from '../projector/builders/field-scope-rls.ts'
import { armPlannedAnonReplay } from '../prove-neg-control-planner.ts'

export const prepare: ArmPrepare = async ctx => {
  const disclosure = await prepareSensitiveDisclosureVariant(ctx)
  if (disclosure !== null) return disclosure
  const probe = fieldScopeAnonProbeOf(ctx)
  if (probe !== null) await armPlannedAnonReplay(ctx.core, ctx.state, ctx.input, probe)
  return { kind: 'transcript' }
}
