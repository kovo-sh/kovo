/** Host preparation of `field_scope_rls` (`layer: verify`): the anonymous replay of the round's cited read. */
import type { ArmPrepare } from '../oracle-module-contract.ts'
import { prepareSensitiveDisclosureVariant } from '../oracles/sensitive-disclosure.variant.ts'
import {
  fieldScopeAnonProbeOf,
  type FieldScopeEvidence,
} from '../projector/builders/field-scope-rls.ts'
import { armPlannedAnonReplay } from '../choreography/neg-controls.ts'

export const prepare: ArmPrepare<FieldScopeEvidence> = async ctx => {
  const disclosure = await prepareSensitiveDisclosureVariant(ctx)
  if (disclosure !== null) return { kind: 'ready', evidence: { kind: 'disclosure', disclosure } }
  const probe = fieldScopeAnonProbeOf(ctx)
  // The kernel credits only the probe's own request, so the replay keeps every mint the probe sent.
  if (probe !== null)
    await armPlannedAnonReplay(ctx.core, ctx.state, ctx.input, probe, {
      placement: 'any',
      keepSecrets: ctx.state.canaries
        .filter(c => probe.usedHandles.includes(c.handle))
        .map(c => c.plaintext),
    })
  return { kind: 'ready', evidence: { kind: 'transcript' } }
}
