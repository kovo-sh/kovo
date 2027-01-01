/**
 * Whose access an access-control verdict settles ({@link AccessSubject}): one persona's, and for a signed-out request only
 * with the carriers the probe presented. An effect sealed for the policy review settles it as any other verdict does.
 */
import { ANONYMOUS_PERSONA, canonicalPersonaId } from '../../core/auth/unauthenticated-persona.ts'
import {
  type AnonymousCarrierFootprint,
  carrierNamesOf,
  claimNamesOf,
  type ProbedInput,
  type SealedClaims,
  type SurfaceAnswer,
  type SurfaceProof,
} from '../../core/coverage/surface-ledger-types.ts'
import { type ParamName, schemaParamNameOf } from '../../protocol/param-name.ts'
import type { ProofFamily } from '../../verify/coding-prove/oracle-spec-row-helpers.ts'
import { proofFamiliesOf } from '../../verify/coding-prove/prove-oracle-routing.ts'
import { assertNever } from './seam-contracts.ts'

/** What a request presented. `signed_in`: a persona's own session. `unrecorded`: signed out, and no record says. */
type CarrierFootprint =
  | AnonymousCarrierFootprint
  | { readonly kind: 'signed_in' }
  | { readonly kind: 'unrecorded' }

/** Whose access an answer or a verdict speaks of. A settling verdict closes all access control of its subject. */
export interface AccessSubject {
  readonly persona: string
  readonly carrierFootprint: CarrierFootprint
}

export function accessSubjectOf({
  persona: sentAs,
  anonymousCarriers,
}: Pick<SurfaceAnswer | SurfaceProof, 'persona' | 'anonymousCarriers'>): AccessSubject {
  const persona = canonicalPersonaId(sentAs)
  if (persona !== ANONYMOUS_PERSONA) return { persona, carrierFootprint: { kind: 'signed_in' } }
  return { persona, carrierFootprint: anonymousCarriers ?? { kind: 'unrecorded' } }
}

/** The families a round answers: its oracle's, and those of the claims the host sealed of it. */
export const answeredFamiliesOf = ({ oracle, verdict }: SurfaceProof): readonly ProofFamily[] => {
  const sealed = verdict.kind === 'policy_sealed' ? claimNamesOf(verdict.sealed) : []
  return [...new Set([oracle, ...sealed].flatMap(proofFamiliesOf))]
}

/**
 * Whether a `policy_sealed` round settles access control for its subject: the host sealed an effect of it on any
 * access-control claim, or named no claim (an older row), and the review has not dropped it. The policy review decides that
 * effect, whatever claim names it.
 */
export function sealsAccess(sealed: SealedClaims): boolean {
  switch (sealed.kind) {
    case 'named':
      return sealed.claims.flatMap(proofFamiliesOf).includes('authz')
    case 'unnamed':
      return true
    case 'dropped':
      return false
    default:
      return assertNever(sealed, 'SealedClaims')
  }
}

/**
 * Whether a verdict on a request that presented `judged` speaks for one that presented `asked`: only the same carriers do.
 * A verdict that does not say what it presented never speaks for a request that is known to have presented something; an
 * answer that does not say is told apart from none.
 */
function isSameFootprint(judged: CarrierFootprint, asked: CarrierFootprint): boolean {
  switch (asked.kind) {
    case 'signed_in':
    case 'unrecorded':
      return true
    case 'bare':
      return judged.kind !== 'presented'
    case 'presented':
      return (
        judged.kind === 'presented' &&
        JSON.stringify(carrierNamesOf(judged)) === JSON.stringify(carrierNamesOf(asked))
      )
    default:
      return assertNever(asked, 'CarrierFootprint')
  }
}

/** The served-id parameter `param` is, as the row spells it: a GraphQL argument is read off the variable of its own name. */
const servedNameOf = ({ plane, name }: ParamName): string | null => {
  switch (plane) {
    case 'query':
    case 'body':
      return name
    case 'graphql_arg':
      return `variables.${name}`
    case 'header':
    case 'cookie':
      return null
    default:
      return assertNever(plane, 'ParamPlane')
  }
}

/** Which of `servedIdParams`, by schema name, a round varied (none: it named no served id, or the host's record names nothing). */
export function servedIdsAddressedBy(
  addressed: ProbedInput,
  servedIdParams: readonly string[],
): ReadonlySet<string> {
  const ids = new Set(servedIdParams.map(schemaParamNameOf))
  const names = addressed.kind === 'params' ? addressed.params.map(servedNameOf) : []
  return new Set(names.flatMap(name => (name !== null && ids.has(name) ? [name] : [])))
}

/**
 * Whether one persona's settling verdicts (`addressed`: what each tested) judge its access to every object a request with
 * `servedIdParams` names. A refusal says nothing of the ids sent beside the one it was drawn by, so each needs a verdict
 * that varied it and no other served id. Verdicts that name none of them may all have tested the same one: however many
 * settled, they cover a single id, and only where it is the last one left.
 */
function isAccessJudged(
  servedIdParams: readonly string[],
  addressed: readonly ProbedInput[],
): boolean {
  if (addressed.length === 0) return false
  const left = new Set(servedIdParams.map(schemaParamNameOf))
  const varied = addressed.map(a => servedIdsAddressedBy(a, servedIdParams))
  for (const ids of varied) if (ids.size === 1) for (const id of ids) left.delete(id)
  return left.size <= (varied.some(ids => ids.size === 0) ? 1 : 0)
}

/** One subject a settling verdict judged, and what its round addressed. */
export interface AccessClaim {
  readonly subject: AccessSubject
  readonly addressed: ProbedInput
}

/** Reads whether `claims` judge all of a subject's access to the objects `servedIdParams` name. */
export function accessJudgeOf(
  claims: readonly AccessClaim[],
  servedIdParams: readonly string[],
): (subject: AccessSubject) => boolean {
  return ({ persona, carrierFootprint }) =>
    isAccessJudged(
      servedIdParams,
      claims
        .filter(
          ({ subject }) =>
            subject.persona === persona &&
            isSameFootprint(subject.carrierFootprint, carrierFootprint),
        )
        .map(c => c.addressed),
    )
}
