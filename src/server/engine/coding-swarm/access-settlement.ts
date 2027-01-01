/**
 * Which access an access-control verdict settles ({@link AccessSettlementKey}): one persona's, for a signed-out request only
 * with the carriers the probe presented, and for an effect sealed for the policy review only on the claims the host sealed.
 */
import { ANONYMOUS_PERSONA, canonicalPersonaId } from '../../core/auth/unauthenticated-persona.ts'
import {
  type AnonymousCarrierFootprint,
  carrierNamesOf,
  type ProbedInput,
  type SurfaceAnswer,
  type SurfaceProof,
} from '../../core/coverage/surface-ledger-types.ts'
import { type ParamName, schemaParamNameOf } from '../../protocol/param-name.ts'
import type { ProofFamily } from '../../verify/coding-prove/oracle-spec-row-helpers.ts'
import {
  describeOracles,
  proofFamiliesOf,
  routesOfLabel,
} from '../../verify/coding-prove/prove-oracle-routing.ts'
import { assertNever } from './seam-contracts.ts'

declare const sealedAuthzSubClass: unique symbol
/** One access-control claim, by the name its capsules are sealed under (`sealedAs`). Minted off the oracle registry alone. */
export type SealedAuthzSubClass = string & { readonly [sealedAuthzSubClass]: true }

/** The access-control claims `label` speaks for (`[]`: none). */
const authzSubClassesOf = (label: string): SealedAuthzSubClass[] =>
  routesOfLabel(label)
    .filter(r => r.proofFamily === 'authz')
    .map(r => r.spec.sealedAs as SealedAuthzSubClass)

/** Every access-control claim the host can seal. */
const AUTHZ_SUB_CLASSES: ReadonlySet<SealedAuthzSubClass> = new Set(
  describeOracles().flatMap(r => authzSubClassesOf(r.canonical)),
)

/** What a request presented. `signed_in`: a persona's own session. `unrecorded`: signed out, and no record says. */
type CarrierFootprint =
  | AnonymousCarrierFootprint
  | { readonly kind: 'signed_in' }
  | { readonly kind: 'unrecorded' }

export interface AccessSettlementKey {
  readonly persona: string
  readonly carrierFootprint: CarrierFootprint
  readonly sealedClaimKind: 'all_authz' | SealedAuthzSubClass
}

/** Whose access an answer or a verdict speaks of. */
type AccessSubject = Pick<AccessSettlementKey, 'persona' | 'carrierFootprint'>

export function accessSubjectOf({
  persona: sentAs,
  anonymousCarriers,
}: Pick<SurfaceAnswer | SurfaceProof, 'persona' | 'anonymousCarriers'>): AccessSubject {
  const persona = canonicalPersonaId(sentAs)
  if (persona !== ANONYMOUS_PERSONA) return { persona, carrierFootprint: { kind: 'signed_in' } }
  return { persona, carrierFootprint: anonymousCarriers ?? { kind: 'unrecorded' } }
}

/** The families a round answers: its oracle's, and those of the claims the host sealed of it. */
export const answeredFamiliesOf = ({
  oracle,
  sealedClaims = [],
}: SurfaceProof): readonly ProofFamily[] => [
  ...new Set([oracle, ...sealedClaims].flatMap(proofFamiliesOf)),
]

/** The keys a settling access-control verdict closes. A seal that names no claim (an older row) closes them all. */
export function accessSettlementKeysOf(proof: SurfaceProof): readonly AccessSettlementKey[] {
  const subject = accessSubjectOf(proof)
  if (proof.verdict.kind !== 'policy_sealed' || proof.sealedClaims === undefined)
    return [{ ...subject, sealedClaimKind: 'all_authz' }]
  const claims = new Set(proof.sealedClaims.flatMap(authzSubClassesOf))
  return [...claims].map(sealedClaimKind => ({ ...subject, sealedClaimKind }))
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
  const varied = addressed.map(a => {
    const names = a.kind === 'params' ? a.params.map(servedNameOf) : []
    return new Set(names.flatMap(name => (name !== null && left.has(name) ? [name] : [])))
  })
  for (const ids of varied) if (ids.size === 1) for (const id of ids) left.delete(id)
  return left.size <= (varied.some(ids => ids.size === 0) ? 1 : 0)
}

/** One key a settling verdict closes, and what its round addressed. */
export interface AccessClaim {
  readonly key: AccessSettlementKey
  readonly addressed: ProbedInput
}

/**
 * Reads whether `claims` judge all of a subject's access to the objects `servedIdParams` name: by verdicts on access control
 * as a whole, or by one on each claim the host can seal.
 */
export function accessJudgeOf(
  claims: readonly AccessClaim[],
  servedIdParams: readonly string[],
): (subject: AccessSubject) => boolean {
  return ({ persona, carrierFootprint }) => {
    const own = claims.filter(
      ({ key }) =>
        key.persona === persona && isSameFootprint(key.carrierFootprint, carrierFootprint),
    )
    const isJudgedOn = (kinds: readonly AccessSettlementKey['sealedClaimKind'][]): boolean =>
      isAccessJudged(
        servedIdParams,
        own.filter(c => kinds.includes(c.key.sealedClaimKind)).map(c => c.addressed),
      )
    return (
      isJudgedOn(['all_authz']) ||
      [...AUTHZ_SUB_CLASSES].every(claim => isJudgedOn(['all_authz', claim]))
    )
  }
}
