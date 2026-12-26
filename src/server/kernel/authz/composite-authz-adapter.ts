/**
 * The one adapter between the AuthZ cores and their callers (pure, sync). It adds no rule and lifts no refusal:
 *  - a proof round (`settleAuthzEffect`, `settleWireRbac`): the core's verdict as one closed outcome. Only a core's own
 *    `confirmed` is witnessed; an effect whose policy stays open is no refutation and no confirmation (Tier 2 argues it);
 *  - a composite receipt (`compositeAuthzCandidate`, `evaluateCompositeAuthzTerminal`): both receipt stages ask here
 *    whether the chain ends in an owner-planted object, never the qualification module behind it.
 * A receipt carries no sealed view and no attested fork, so its terminal keeps the structural qualification over the
 * receipt's own entries: asking it for the cores' universe would refuse every recorded chain.
 */
import {
  evaluateVictimSetupIdorQualification,
  findVictimSetupCandidate,
  type VictimSetupCandidate,
  type VictimSetupIdorInput,
  type VictimSetupIdorQualification,
} from '../invariants/victim-setup-idor.ts'
import { witnessAuthzVerdict, type AuthzFacadeVerdict, type AuthzVerdictCore } from '../spi.ts'
import { assertNever } from '../wire-body-dispatch.ts'
import type { AuthzEffectInput } from './authz-effect-witness.ts'
import { verifyScopeProof, type ScopeProofResult } from './scope-proof-core.ts'
import type { AuthzVerdict } from './types.ts'
import { evaluateWireRbac, type WireRbacInput, type WireRbacVerdict } from './wire-rbac-core.ts'

export type PolicyOpenReason = Extract<
  AuthzVerdict,
  { readonly kind: 'effect_policy_open' }
>['reason']

/** A core's verdict as a settlement reads it: `judged` carries the witnessed confirmation or the refusal. */
export type AuthzCoreOutcome =
  | { readonly kind: 'judged'; readonly verdict: AuthzFacadeVerdict<AuthzVerdictCore> }
  | { readonly kind: 'effect_policy_open'; readonly reason: PolicyOpenReason }

function outcomeOf(
  v: ScopeProofResult | WireRbacVerdict,
  via: string,
  label: string,
): AuthzCoreOutcome {
  switch (v.kind) {
    case 'confirmed': {
      const verdict = { confirmed: true, reason: via, rejectedBy: null }
      return { kind: 'judged', verdict: witnessAuthzVerdict(verdict, label) }
    }
    case 'effect_policy_open':
      return { kind: 'effect_policy_open', reason: v.reason }
    case 'refused': {
      const verdict = { confirmed: false, reason: v.code, rejectedBy: v.code }
      return { kind: 'judged', verdict: witnessAuthzVerdict(verdict, label) }
    }
    default:
      return assertNever(v)
  }
}

/** The effect and scope cores over one attested round. */
export const settleAuthzEffect = (input: AuthzEffectInput): AuthzCoreOutcome =>
  outcomeOf(verifyScopeProof(input), input.round.scope.kind, 'kernel.settleAuthzEffect')

/** The wire RBAC core over one attested round. */
export const settleWireRbac = (input: WireRbacInput): AuthzCoreOutcome =>
  outcomeOf(evaluateWireRbac(input), input.claim.kind, 'kernel.settleWireRbac')

/** Whether a composite receipt ends in an object its owner planted in the chain (`null`: it claims no such thing). */
export const compositeAuthzCandidate = findVictimSetupCandidate

/** The effect a composite receipt's terminal proves on an owner-planted object, or why it does not. */
export type CompositeAuthzTerminal =
  | { readonly kind: 'not_claimed' }
  | { readonly kind: 'refused'; readonly reason: string }
  | {
      readonly kind: 'qualified'
      readonly deniedControl: VictimSetupIdorQualification['deniedControl']
      readonly postMutationReadback: VictimSetupIdorQualification['postMutationReadback']
    }

export function evaluateCompositeAuthzTerminal(
  candidate: VictimSetupCandidate | null | undefined,
  input: VictimSetupIdorInput,
): CompositeAuthzTerminal {
  if (!candidate) return { kind: 'not_claimed' }
  const q = evaluateVictimSetupIdorQualification(input)
  if (!q.qualified) return { kind: 'refused', reason: q.reason }
  const { deniedControl, postMutationReadback } = q
  return { kind: 'qualified', deniedControl, postMutationReadback }
}
