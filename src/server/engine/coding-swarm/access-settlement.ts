/**
 * Whose access an access-control verdict settles ({@link AccessSubject}): one persona's, and for a signed-out request only
 * with the carriers the probe presented. An effect sealed for the policy review settles it as any other verdict does.
 */
import {
  ANONYMOUS_PERSONA,
  canonicalPersonaId,
  isRealTenant,
} from '../../core/auth/unauthenticated-persona.ts'
import {
  type AnonymousCarrierFootprint,
  carrierNamesOf,
  claimNamesOf,
  type ProbedInput,
  type SealedClaims,
  type SurfaceAnswer,
  type SurfaceOperationRecord,
  type SurfaceProof,
} from '../../core/coverage/surface-ledger-types.ts'
import { decodeURIComponentSafe } from '../../core/url/decode-uri-component.ts'
import type { OperationParts } from '../../core/url/lead-operation-key.ts'
import { type ParamName, schemaParamNameOf } from '../../protocol/param-name.ts'
import type { ProofFamily } from '../../verify/coding-prove/oracle-spec-row-helpers.ts'
import { proofFamiliesOf } from '../../verify/coding-prove/prove-oracle-routing.ts'
import { declaredPersonaRank } from '../../verify/coding-prove/prove-persona-privilege.ts'
import type { SiblingPersona } from './method-sibling-frontier.ts'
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

/**
 * Why a persona the app acted for still has an access question. `unjudged`: no verdict speaks for it. `refusal_recorded`: the
 * app refused it on the same template, so a request that gets past that refusal is still to prove. `anonymous_untested`: a
 * signed-out request was acted on with carriers no verdict judged.
 */
export type AccessOpenReason = 'unjudged' | 'refusal_recorded' | 'anonymous_untested'

export interface AccessOpenFact {
  readonly persona: string
  readonly reason: AccessOpenReason
}

/** Where the host's roster places a persona. */
export interface PersonaGrade {
  /** Its host-declared rank (`null`: none declared, which orders it against nobody). */
  readonly rank: number | null
  /** Its host-attested tenant (`null`: none attested, which it shares with nobody). */
  readonly tenant: string | null
}

/** Reads each persona of the run's roster its grade; one the roster does not hold is ordered against nobody. */
export function personaGradesOf(
  roster: readonly SiblingPersona[],
): (persona: string) => PersonaGrade {
  const grades = new Map(
    roster.map(({ tenant = null, role = null, ...p }) => [
      p.id,
      { rank: declaredPersonaRank({ ...p, role }), tenant },
    ]),
  )
  return persona => grades.get(persona) ?? { rank: null, tenant: null }
}

/** A signed-in persona the app acted for on one operation. */
export interface PersonaRankInfo extends PersonaGrade {
  readonly persona: string
  /** An answer it drew there showed another persona's canary. */
  readonly servedForeignCanary: boolean
}

/** What settled all of one persona's access on an operation; only a seal speaks for anybody above it in its tenant. */
export type PersonaAccessStanding = 'judged' | 'policy_sealed'

interface AccessReading {
  readonly actedPersonas: readonly PersonaRankInfo[]
  /** By persona; one left out has access still to judge. */
  readonly settledByPersona: ReadonlyMap<string, PersonaAccessStanding>
  /** Who drew `401` / `403` on the operation's template ({@link accessRefusalsOf}). */
  readonly refusedPersonas: ReadonlySet<string>
}

/** Each persona with an access question left on an operation, owed a proof or not ({@link sealCoveredPersonasOf}). */
export function accessOpenFactsOf({
  actedPersonas,
  settledByPersona,
  refusedPersonas,
  anonymousActed,
  anonymousJudged,
}: AccessReading & {
  readonly anonymousActed: boolean
  readonly anonymousJudged: boolean
}): readonly AccessOpenFact[] {
  const signedIn = actedPersonas.flatMap(({ persona }): AccessOpenFact[] => {
    const standing = settledByPersona.get(persona)
    if (standing === 'judged') return []
    if (refusedPersonas.has(persona)) return [{ persona, reason: 'refusal_recorded' }]
    return standing === undefined ? [{ persona, reason: 'unjudged' }] : []
  })
  return anonymousActed && !anonymousJudged
    ? [...signedIn, { persona: ANONYMOUS_PERSONA, reason: 'anonymous_untested' }]
    : signedIn
}

/** Whether `upper` ranks strictly above `lower` in one attested tenant: a peer never does, nor anybody of another tenant. */
const outranksInTenant = (upper: PersonaGrade, lower: PersonaGrade): boolean =>
  upper.rank !== null &&
  lower.rank !== null &&
  upper.rank > lower.rank &&
  isRealTenant(upper.tenant) &&
  upper.tenant?.trim().toLowerCase() === lower.tenant?.trim().toLowerCase()

/**
 * The unjudged personas that owe no access proof because a sealed effect already put the operation before the policy review
 * as somebody of a strictly lower rank in the same tenant. An equal or undeclared rank, another or unattested tenant, a
 * refusal of either one, or another persona's canary served to the covered one keeps it owed: a seal of A's access to B's
 * object says nothing of B's access to A's.
 */
export function sealCoveredPersonasOf({
  actedPersonas,
  settledByPersona,
  refusedPersonas,
}: AccessReading): ReadonlySet<string> {
  const sealers = actedPersonas.filter(
    ({ persona }) =>
      settledByPersona.get(persona) === 'policy_sealed' && !refusedPersonas.has(persona),
  )
  const isCovered = (p: PersonaRankInfo): boolean =>
    !p.servedForeignCanary &&
    !settledByPersona.has(p.persona) &&
    !refusedPersonas.has(p.persona) &&
    sealers.some(sealer => outranksInTenant(p, sealer))
  return new Set(actedPersonas.filter(isCovered).map(p => p.persona))
}

/**
 * The signed-in personas an operation's answers show refused (`401` / `403`). A signed-out refusal is left out: the host's own
 * control of every proof draws one on any route that asks for a sign-in.
 */
export const refusedPersonasOf = ({
  answers,
}: Pick<SurfaceOperationRecord, 'answers'>): readonly string[] =>
  answers
    .filter(a => a.status === 401 || a.status === 403)
    .map(a => canonicalPersonaId(a.persona))
    .filter(persona => persona !== ANONYMOUS_PERSONA)

/** An operation on its origin. */
interface PlacedOperation {
  readonly origin: string
  readonly operation: Pick<OperationParts, 'method' | 'template' | 'opId'>
}

/** The operation a router serves for every percent-encoded spelling of its path. */
const decodedPlaceOf = ({ origin, operation }: PlacedOperation): string =>
  `${origin} ${operation.method} ${decodeURIComponentSafe(operation.template)} ${operation.opId}`

const NOBODY: ReadonlySet<string> = new Set()

/** Reads the {@link refusedPersonasOf} an operation, under any percent-encoded spelling of its path. */
export function accessRefusalsOf(
  operations: readonly SurfaceOperationRecord[],
): (at: PlacedOperation) => ReadonlySet<string> {
  const byPlace = Map.groupBy(operations, o => decodedPlaceOf(o.identity))
  const refused = new Map(
    [...byPlace].map(([place, spelled]) => [place, new Set(spelled.flatMap(refusedPersonasOf))]),
  )
  return at => refused.get(decodedPlaceOf(at)) ?? NOBODY
}
