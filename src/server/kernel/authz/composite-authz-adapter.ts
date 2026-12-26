/**
 * The one adapter between the AuthZ cores and their callers (pure, sync). It adds no rule and lifts no refusal:
 *  - a proof round (`settleAuthzEffect`, `settleWireRbac`): the core's verdict as one closed, unwitnessed outcome; the
 *    kernel facade (`kernel/index.ts`) witnesses its confirmation. An effect whose policy stays open is no refutation and no confirmation (Tier 2 argues it);
 *  - a composite receipt (`evaluateCompositeAuthzTerminal`): the structural qualification of its owner-planted object as
 *    one closed terminal.
 * A receipt carries no sealed view and no attested fork, so its terminal keeps that structural qualification: asking it
 * for the cores' universe would refuse every recorded chain.
 */
import { assertNever } from '../wire-body-dispatch.ts'
import type { AuthzEffectInput } from './authz-effect-witness.ts'
import { verifyScopeProof, type ScopeProofResult } from './scope-proof-core.ts'
import type { AuthzVerdict } from './types.ts'
import { evaluateWireRbac, type WireRbacInput, type WireRbacVerdict } from './wire-rbac-core.ts'

export type PolicyOpenReason = Extract<
  AuthzVerdict,
  { readonly kind: 'effect_policy_open' }
>['reason']

/** A core's own confirmation or refusal, not yet witnessed. */
export type AuthzCoreJudgment =
  | { readonly confirmed: true; readonly reason: string; readonly rejectedBy: null }
  | { readonly confirmed: false; readonly reason: string; readonly rejectedBy: string }

/** A core's verdict as one closed outcome: `V` is the bare judgment here, its witnessed verdict at the kernel facade. */
export type AuthzCoreOutcome<V = AuthzCoreJudgment> =
  | { readonly kind: 'judged'; readonly verdict: V }
  | { readonly kind: 'effect_policy_open'; readonly reason: PolicyOpenReason }

function outcomeOf(v: ScopeProofResult | WireRbacVerdict, via: string): AuthzCoreOutcome {
  switch (v.kind) {
    case 'confirmed':
      return { kind: 'judged', verdict: { confirmed: true, reason: via, rejectedBy: null } }
    case 'effect_policy_open':
      return { kind: 'effect_policy_open', reason: v.reason }
    case 'refused':
      return { kind: 'judged', verdict: { confirmed: false, reason: v.code, rejectedBy: v.code } }
    default:
      return assertNever(v)
  }
}

/** The effect and scope cores over one attested round. */
export const settleAuthzEffect = (input: AuthzEffectInput): AuthzCoreOutcome =>
  outcomeOf(verifyScopeProof(input), input.round.scope.kind)

/** The wire RBAC core over one attested round. */
export const settleWireRbac = (input: WireRbacInput): AuthzCoreOutcome =>
  outcomeOf(evaluateWireRbac(input), input.claim.kind)

/** The effect a composite receipt's terminal proves on an owner-planted object, or why it does not. */
export type CompositeAuthzTerminal<Entry> =
  | { readonly kind: 'not_claimed' }
  | { readonly kind: 'refused'; readonly reason: string }
  | {
      readonly kind: 'qualified'
      readonly deniedControl: Entry | undefined
      readonly postMutationReadback: Entry | undefined
    }

/** `q`: the structural qualification of the owner-planted object (`null`: the chain names none). */
export function evaluateCompositeAuthzTerminal<Entry>(
  q: {
    readonly qualified: boolean
    readonly reason: string
    readonly deniedControl?: Entry
    readonly postMutationReadback?: Entry
  } | null,
): CompositeAuthzTerminal<Entry> {
  if (q === null) return { kind: 'not_claimed' }
  if (!q.qualified) return { kind: 'refused', reason: q.reason }
  const { deniedControl, postMutationReadback } = q
  return { kind: 'qualified', deniedControl, postMutationReadback }
}
