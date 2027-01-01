/**
 * The operations of the run's surface with a proof family still open, as one raw read of the ledger's records. Only a
 * confirmation, a refutation or, for access control, an effect sealed for the policy review settles (`isSettling`), and
 * only what its {@link SettledClaim} covers: a rejected header proof leaves access control open, and so does a round as one
 * persona while another one served `2xx` there has had none, or on one of several served ids sent together. A refuted input
 * claim covers the one sink its oracle tried, so it closes nothing: the parameter is listed with that oracle (`testedBy`).
 * Nothing is ranked, clipped or gated (Harness Law 3), and no path is guessed: a source route is listed under its mounted
 * spellings, one row each, only on mounts the app named or its handler file's own routes show (`mountedSpellingsOf`).
 * A row is one `OperationVariantKey` of its operation: requests that sent another undeclared action, or served object ids in
 * other query or body parameters, do another thing or reach other objects, so each is a row settled by its own rounds.
 */
import { answersByBaseline } from '../../core/coverage/run-surface-ledger.ts'
import {
  isServedAnswer,
  type ObservedMountFact,
  carrierNamesOf,
  type AnonymousCarrierFootprint,
  type RunSurfaceSnapshot,
  type SurfaceAnswer,
  type SurfaceDiscoverySource,
  type SurfaceOperationRecord,
  type SurfaceProof,
  type ProbedInput,
} from '../../core/coverage/surface-ledger-types.ts'
import { ANONYMOUS_PERSONA, canonicalPersonaId } from '../../core/auth/unauthenticated-persona.ts'
import { isStateChangingMethod } from '../../core/http/method-semantics.ts'
import { signInMountsOf } from '../../core/http/prg-write-redirect.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { splitLeadOperationKey, type SurfaceOperation } from '../../core/url/lead-operation-key.ts'
import type { ProofFamily } from '../../verify/coding-prove/oracle-spec-row-helpers.ts'
import { refutedReadingOf } from '../../verify/leads/reject-lattice.ts'
import type { ParamKnowledge, ParamFrontier, ProvedParam } from './param-frontier.ts'
import type { ParamName } from '../../protocol/param-name.ts'
import {
  accessJudgeOf,
  type AccessOpenFact,
  accessOpenFactsOf,
  accessRefusalsOf,
  type AccessSubject,
  accessSubjectOf,
  answeredFamiliesOf,
  type PersonaAccessStanding,
  type PersonaGrade,
  sealCoveredPersonasOf,
  sealsAccess,
  servedIdsAddressedBy,
} from './access-settlement.ts'
import { type ActedBasis, hasActed, isTellingRedirect, rowBasisOf } from './acted-basis.ts'
import { anonymousCarrierSplitsOf, type AnonymousCarrierSplit } from './anonymous-carrier-split.ts'
import { catchAllProjectionOf, showsRoute } from './catch-all-projection.ts'
import { assertNever } from './seam-contracts.ts'
import {
  type OperationVariant,
  operationVariantsOf,
  servedIdParamsOfVariant,
  variantPathOf,
} from './operation-variants.ts'
import { withServedIdParams } from './served-id-params.ts'
import {
  isRedirect,
  mountedSpellingsOf,
  placeOf,
  standsAsSpelled,
} from './mounted-source-spelling.ts'

/** The families every operation is asked: it stays open until each is settled. */
const OPEN_ON_EVERY_OPERATION = ['authz', 'input_execution', 'header_contract'] as const
/** The families only some operations are asked ({@link askedProofFamiliesOf}). */
type AnswerFamily = 'cross_site' | 'protocol_state'
export type AskedProofFamily = (typeof OPEN_ON_EVERY_OPERATION)[number] | AnswerFamily

/**
 * What one settling verdict answers on its operation:
 * - `operation`: its family's question, for every request there. In `input_execution` only a confirmation makes one.
 * - `object`: who may reach the served object its round `addressed`, for the persona and carriers of its `subject`. A
 *   request that sent several served ids is judged once each has a verdict of its own (`accessJudgeOf`).
 */
export type SettledClaim =
  | {
      readonly scope: 'operation'
      readonly family: Exclude<ProofFamily, 'authz'>
    }
  | {
      readonly scope: 'object'
      readonly family: 'authz'
      readonly subject: AccessSubject
      readonly addressed: ProbedInput
    }

/**
 * How far this run's personas got on an operation, strongest first: `2xx` to two or more in one state universe, `2xx` but
 * never to two in one universe, no `2xx` but a redirect that `isTellingRedirect` keeps (a signed-in persona's, or a
 * signed-out one's that hands something over) or that answers a write carried out (`hasActed`), or neither (refused,
 * failed, never sent, or only bounced signed out).
 */
type PersonaCoverage = 'cross_persona_2xx' | 'single_persona_2xx' | 'redirect_only' | 'unserved'

/** One operation of a named list, spelled as its `route-coverage.json` `operations` row spells it. */
export interface UnprovedOperationRow {
  readonly op: string
  readonly origin: CanonicalOrigin
  /** The query or body parameters its requests sent a served object id in, sorted (`[]`: none); part of the row's identity. */
  readonly wireObservedServedIdParams: readonly string[]
}

/** Who sent a round's probe or an explored request, and one persona the host recorded as owner of its object. */
export interface ProberOwnerPair {
  readonly prober: string
  readonly attestedOwner: string
}

/** A persona answered `2xx`, and whose object the host attests that answer held. */
export interface ServedOwner {
  readonly prober: string
  readonly owner:
    | { readonly kind: 'attested'; readonly persona: string }
    /** No answer it drew showed another persona's canary: its own object, a shared one or an unmarked one. */
    | { readonly kind: 'unattested' }
}

/**
 * One operation with a proof family still open: answered (`isAdmitted`), or named by source or a spec whether or not a
 * request reached it. Raw facts only: no rank, no severity, no next step.
 */
export interface OpenOperationRow {
  readonly method: string
  /** `/template[?declared-branch | ?undeclared-action][#protocol-op]`, spelled as the app serves it. */
  readonly pathTemplate: string
  readonly origin: CanonicalOrigin
  /** {@link UnprovedOperationRow.wireObservedServedIdParams}: the third part of the row's identity. */
  readonly wireObservedServedIdParams: readonly string[]
  /** Every persona this run saw answered there and each distinct status it drew (`{}`: no request reached it). */
  readonly answeringPersonas: Readonly<Record<string, readonly number[]>>
  /**
   * Each distinct set of carriers an answered signed-out request presented (`[]`: none was answered, or no record says what
   * it presented). Only a `bare` one shows what the app answers somebody who holds nothing.
   */
  readonly anonymousCarriers: readonly AnonymousCarrierFootprint[]
  /** Each distinct signed-out refusal that a further carrier turned into a serve ({@link anonymousCarrierSplitsOf}). */
  readonly anonymousSplits: readonly AnonymousCarrierSplit[]
  /**
   * Read off the same answers, universes kept apart: `answeringPersonas` alone does not tell them apart, so two personas
   * served there never count as one state's coverage.
   */
  readonly personaCoverage: PersonaCoverage
  /** Personas whose every `2xx` there was a GraphQL answer of errors and no field asked for: not served (left out: none). */
  readonly graphqlRefusedPersonas?: readonly string[]
  /** The first arm of {@link ActedBasis}, in its order, that any of its answers shows. */
  readonly actedBasis: ActedBasis
  /** The distinct routes its redirects pointed at, whoever drew them (`[]`: none, or no `Location`). */
  readonly redirectLocations: readonly string[]
  /** Settled prove rounds of this run on it, whatever each verdict. */
  readonly proveAttempts: number
  /**
   * Each distinct prober and host-attested object owner of those rounds, then of the explored answers, first-seen order
   * (`[]`: no owner attested).
   */
  readonly proberOwnerPairs: readonly ProberOwnerPair[]
  /** What each persona answered `2xx` there, its access not yet judged on every served id sent there, was served. */
  readonly servedOwners: readonly ServedOwner[]
  /**
   * Asked families (`askedProofFamiliesOf`) not settled there; `authz` stays while a persona served `2xx` has no settlement
   * of its own on each served id, with the carriers it presented, unless a seal covers it (`sealCoveredPersonasOf`).
   */
  readonly outstandingProofFamilies: readonly AskedProofFamily[]
  /** Those of them no prove round ended in a verdict on, for any persona (a round the host never armed is none). */
  readonly untriedProofFamilies: readonly AskedProofFamily[]
  /**
   * Once a verdict settled somebody's access there: each persona with an access question left, one a seal covers included, so
   * a fact here is no proof owed by itself (left out: no such verdict, or nobody is left).
   */
  readonly accessOpen?: readonly AccessOpenFact[]
  /** Whether anything declares its parameters, and how far this run got on the declared ones. */
  readonly params: ParamKnowledge
}

/** Distinct personas `answers` shows drew an answer `is` admits, whatever phase saw it. */
const personasDrawing = (
  answers: readonly SurfaceAnswer[],
  is: (answer: SurfaceAnswer) => boolean,
): string[] => [...new Set(answers.filter(is).map(a => a.persona))]

function settledClaimsOf(family: ProofFamily, proof: SurfaceProof): readonly SettledClaim[] {
  const { probedInput = { kind: 'unattributed' } } = proof
  if (family === 'authz')
    return [{ scope: 'object', family, subject: accessSubjectOf(proof), addressed: probedInput }]
  // A refutation rules out its own oracle's sink: the same input may still reach another.
  if (family === 'input_execution' && proof.verdict.kind !== 'confirmed') return []
  return [{ scope: 'operation', family }]
}

/**
 * Whether a verdict settles its claim in `family`: the kernel confirmed it, or its reject code is a refutation in the
 * shared reject lattice. The code decides, never the ledger outcome (most refutations are recorded `open`). A
 * `policy_sealed` round settles access control for its subject ({@link sealsAccess}): the policy review decides the sealed
 * effect, so no further access-control prove as that subject is owed there. An open policy without that seal, a defect of
 * the attempt or its script, an unarmed host and a missing or unregistered code leave the claim owed, and so does a canary
 * absence: the ledger holds no fact that the probe selected the owner's object. An uninvoked browser binding settles only
 * beside the host fact that its page rendered without the nonce.
 */
export function isSettling(proof: SurfaceProof, family: ProofFamily): boolean {
  const { verdict, reasonCode, nonceReflection } = proof
  switch (verdict.kind) {
    case 'confirmed':
      return true
    case 'policy_sealed':
      return family === 'authz' && sealsAccess(verdict.sealed)
    case 'host_unarmed':
      return false
    case 'kernel_judged':
      return (
        reasonCode !== null &&
        refutedReadingOf(reasonCode, 'unattested', nonceReflection) !== 'attempt_defect'
      )
    default:
      return assertNever(verdict, 'ProofSettlementState')
  }
}

/** What orders one persona's access beside another's on an operation. */
interface AccessOrder {
  /** A persona's host-declared rank and attested tenant. */
  readonly gradeOf: (persona: string) => PersonaGrade
  /** {@link accessRefusalsOf} of the operation. */
  readonly refusedPersonas: ReadonlySet<string>
}

const UNORDERED: AccessOrder = {
  gradeOf: () => ({ rank: null, tenant: null }),
  refusedPersonas: new Set(),
}

/** What this run drew and judged on one variant of an operation. */
interface JudgedVariant extends OperationVariant {
  readonly settled: SettledCoverage
}

/** Each variant of an operation (`operationVariantsOf`) with what the rounds that cover it settled. */
function judgedVariantsOf(
  o: SurfaceOperationRecord | null,
  declaredBy: readonly SurfaceOperationRecord[],
  observedMounts: readonly string[],
  order: AccessOrder,
): JudgedVariant[] {
  const variants = operationVariantsOf(o, declaredBy, (a, at) => hasActed(a, at, observedMounts))
  return variants.map(variant => ({
    ...variant,
    settled: settledCoverageOf(variant, o, observedMounts, order),
  }))
}

/**
 * The parameters this run's `input_execution` verdicts tested on every variant of `o`: one tested on some of them alone is
 * still owed on another. `observedMounts`: those of its origin.
 */
export function testedInputsOf(
  o: SurfaceOperationRecord,
  observedMounts: readonly string[],
): readonly ParamName[] {
  const [first = [], ...rest] = judgedVariantsOf(o, [o], observedMounts, UNORDERED).map(v =>
    v.settled.provedParams.filter(p => p.family === 'input_execution').map(p => p.param),
  )
  return first.filter(({ plane, name }) =>
    rest.every(tested => tested.some(p => p.plane === plane && p.name === name)),
  )
}

/** What this run's verdicts settled on one operation. */
interface SettledCoverage {
  /** Who was answered `2xx` there and owes an access-control verdict on a served id sent there, first-seen order. */
  readonly unjudgedPersonas: readonly string[]
  /** Who the app served or acted for there and owes an access-control verdict on a served id sent there. */
  readonly owedSubjects: readonly AccessSubject[]
  /** {@link OpenOperationRow.outstandingProofFamilies}. */
  readonly outstanding: readonly AskedProofFamily[]
  /** {@link OpenOperationRow.untriedProofFamilies}. */
  readonly untried: readonly AskedProofFamily[]
  /** {@link OpenOperationRow.accessOpen} (`[]`: left out there). */
  readonly accessOpen: readonly AccessOpenFact[]
  /** Each parameter a settling verdict tested and its oracle, once per family that verdict answers. */
  readonly provedParams: readonly ProvedParam[]
}

/** Each settling verdict answers the families its oracle's routes ask (none for an oracle no route speaks for). */
function settledCoverageOf(
  o: OperationVariant,
  record: SurfaceOperationRecord | null,
  observedMounts: readonly string[],
  order: AccessOrder,
): SettledCoverage {
  const operation = record?.identity.operation ?? null
  const settling = o.proofs.flatMap(proof =>
    answeredFamiliesOf(proof)
      .filter(family => isSettling(proof, family))
      .map(family => ({ proof, family })),
  )
  const claims = settling.flatMap(({ proof, family }) => settledClaimsOf(family, proof))
  const provedParams = settling.flatMap(({ proof: { probedInput, oracle }, family }) =>
    probedInput?.kind === 'params'
      ? probedInput.params.map(param => ({ param, family, oracle }))
      : [],
  )
  const isJudged = accessJudgeOf(
    claims.flatMap(c => (c.scope === 'object' ? [c] : [])),
    servedIdParamsOfVariant(o.key),
  )
  // A write answered by Post/Redirect/Get reached its persona too, and a redirect that issued a cookie handed it one: each
  // owes the same verdict as an answer of `2xx`.
  const acted = o.answers.filter(
    a => isServedAnswer(a) || (operation !== null && hasActed(a, operation, observedMounts)),
  )
  const { accessOpen, covered } = accessStandingsOf(o, acted, isJudged, order)
  const isOwed = (a: SurfaceAnswer): boolean => {
    const subject = accessSubjectOf(a)
    return !isJudged(subject) && !covered.has(subject.persona)
  }
  const isClosedBy = (c: SettledClaim): boolean => {
    switch (c.scope) {
      case 'operation':
        return true
      case 'object':
        return isJudged(c.subject)
      default:
        return assertNever(c, 'SettledClaim')
    }
  }
  const closed = new Set(claims.filter(isClosedBy).map(c => c.family))
  const tried = new Set(
    o.proofs.filter(p => p.verdict.kind !== 'host_unarmed').flatMap(answeredFamiliesOf),
  )
  const unjudgedPersonas = personasDrawing(o.answers, a => isServedAnswer(a) && isOwed(a))
  const actedOwed =
    operation === null
      ? []
      : acted.filter(a => hasActed(a, operation, observedMounts) && isOwed(a))
  const asked = askedProofFamiliesOf({
    ...{ answers: o.answers, operation, observedMounts },
    sources: record?.sources ?? [],
  })
  const outstanding = asked.filter(
    family => !closed.has(family) || (family === 'authz' && actedOwed.length > 0),
  )
  const untried = outstanding.filter(family => !tried.has(family))
  const owedSubjects = actedOwed.map(accessSubjectOf)
  return { unjudgedPersonas, owedSubjects, outstanding, untried, accessOpen, provedParams }
}

/**
 * Whose access is left open on a variant, and whom of them a seal covers, so that they owe no proof. `acted`: its answers the
 * app acted on. `isJudged`: whether any settling verdict speaks for a subject.
 */
function accessStandingsOf(
  { key, proofs }: OperationVariant,
  acted: readonly SurfaceAnswer[],
  isJudged: (subject: AccessSubject) => boolean,
  { gradeOf, refusedPersonas }: AccessOrder,
): { readonly accessOpen: readonly AccessOpenFact[]; readonly covered: ReadonlySet<string> } {
  const sealing = proofs.filter(
    ({ verdict }) => verdict.kind === 'policy_sealed' && sealsAccess(verdict.sealed),
  )
  const isSealed = accessJudgeOf(
    sealing.map(p => ({
      subject: accessSubjectOf(p),
      addressed: p.probedInput ?? { kind: 'unattributed' },
    })),
    servedIdParamsOfVariant(key),
  )
  const settledByPersona = new Map<string, PersonaAccessStanding>()
  const byPersona = Map.groupBy(acted, a => accessSubjectOf(a).persona)
  const anonymous = byPersona.get(ANONYMOUS_PERSONA) ?? []
  byPersona.delete(ANONYMOUS_PERSONA)
  const actedPersonas = [...byPersona].map(([persona, drawn]) => {
    const [subject, others] = [accessSubjectOf(drawn[0]!), drawn.flatMap(a => a.attestedOwners)]
    if (isSealed(subject)) settledByPersona.set(persona, 'policy_sealed')
    else if (isJudged(subject)) settledByPersona.set(persona, 'judged')
    const servedForeignCanary = others.some(owner => canonicalPersonaId(owner) !== persona)
    return { persona, ...gradeOf(drawn[0]!.persona), servedForeignCanary }
  })
  const reading = { actedPersonas, settledByPersona, refusedPersonas }
  const anonymousJudged = anonymous.every(a => isJudged(accessSubjectOf(a)))
  const facts = { ...reading, anonymousActed: anonymous.length > 0, anonymousJudged }
  const isAnyJudged = settledByPersona.size > 0 || anonymous.some(a => isJudged(accessSubjectOf(a)))
  return {
    accessOpen: isAnyJudged ? accessOpenFactsOf(facts) : [],
    covered: sealCoveredPersonasOf(reading),
  }
}

/** Whether two personas were answered `2xx` on the live target, or on forks of one `S_0`: a fork's answer never pairs with a live one. */
const isServedAcross = (answers: readonly SurfaceAnswer[]): boolean =>
  [...answersByBaseline(answers).values()].some(
    drawn => personasDrawing(drawn, isServedAnswer).length >= 2,
  )

/** The distinct routes the redirects among `answers` pointed at, first-seen order. */
const locationsOf = (answers: readonly SurfaceAnswer[]): string[] => [
  ...new Set(answers.filter(a => isRedirect(a.status)).flatMap(a => a.locationTemplate ?? [])),
]

/**
 * What an answer that bears on a credential asks of its operation. One that issued it, or whose write set a value a later
 * sign-in used, asks whether the credential's own rules hold (`protocol_state`). A cookie stored by a redirect or a write
 * also asks whether another site's page can bring that about (`cross_site`): a browser follows the one and submits the
 * other with no script of the app. A refusal, and a signed-out bounce that stored a visitor cookie, issued nothing.
 */
function credentialFamiliesOf(
  a: SurfaceAnswer,
  { method, template }: Pick<SurfaceOperation, 'method' | 'template'>,
): readonly AnswerFamily[] {
  if (!isServedAnswer(a) && !isTellingRedirect(a, template)) return []
  const { credentialBearing: bearing } = a
  switch (bearing.kind) {
    case 'none':
      return []
    case 'issuing_exchange':
      return ['protocol_state']
    case 'issued': {
      const isStored = bearing.carrier !== 'non_cookie'
      return isStored && (isRedirect(a.status) || isStateChangingMethod(method))
        ? ['cross_site', 'protocol_state']
        : ['protocol_state']
    }
    default:
      return assertNever(bearing, 'CredentialBearing')
  }
}

/**
 * What one answer asks beside the families every operation is asked: what its credential does ({@link credentialFamiliesOf}),
 * and `cross_site` where the app acted on a write that a cookie alone signed in, whatever it answered with: a browser
 * attaches that cookie to another site's request too.
 */
function answerFamiliesOf(
  a: SurfaceAnswer,
  operation: Pick<SurfaceOperation, 'method' | 'template'>,
  observedMounts: readonly string[],
): readonly AnswerFamily[] {
  const isCookieWrite =
    a.requestAuth === 'cookie_only' &&
    isStateChangingMethod(operation.method) &&
    hasActed(a, operation, observedMounts)
  return [...credentialFamiliesOf(a, operation), ...(isCookieWrite ? ['cross_site' as const] : [])]
}

/**
 * The families asked of an operation (`null`: nothing named or sent it), in one fixed order: what its `answers` ask, and
 * `protocol_state` wherever the host itself signed in or refreshed a token (`auth_custody` in `sources`), whatever it
 * answered since: a sign-in route that only bounced this run's requests still holds the credential's rules.
 */
export function askedProofFamiliesOf({
  answers,
  sources,
  operation,
  observedMounts,
}: {
  readonly answers: readonly SurfaceAnswer[]
  readonly sources: readonly SurfaceDiscoverySource[]
  readonly operation: Pick<SurfaceOperation, 'method' | 'template'> | null
  readonly observedMounts: readonly string[]
}): readonly AskedProofFamily[] {
  const asked = new Set<AnswerFamily>(
    operation === null ? [] : answers.flatMap(a => answerFamiliesOf(a, operation, observedMounts)),
  )
  if (sources.includes('auth_custody')) asked.add('protocol_state')
  const bySurface = (['cross_site', 'protocol_state'] as const).filter(f => asked.has(f))
  return [...OPEN_ON_EVERY_OPERATION, ...bySurface]
}

function personaCoverageOf(
  answers: readonly SurfaceAnswer[],
  operation: Pick<SurfaceOperation, 'method' | 'template'>,
  observedMounts: readonly string[],
): PersonaCoverage {
  if (isServedAcross(answers)) return 'cross_persona_2xx'
  if (personasDrawing(answers, isServedAnswer).length > 0) return 'single_persona_2xx'
  const isShown = (a: SurfaceAnswer): boolean =>
    isTellingRedirect(a, operation.template) || hasActed(a, operation, observedMounts)
  return answers.some(isShown) ? 'redirect_only' : 'unserved'
}

const servedOwnersOf = (
  answers: readonly SurfaceAnswer[],
  { unjudgedPersonas }: SettledCoverage,
): ServedOwner[] =>
  unjudgedPersonas.flatMap((prober): ServedOwner[] => {
    const drawn = answers.filter(a => a.persona === prober && isServedAnswer(a))
    const owners = [...new Set(drawn.flatMap(a => a.attestedOwners))]
    if (owners.length === 0) return [{ prober, owner: { kind: 'unattested' } }]
    return owners.map(persona => ({ prober, owner: { kind: 'attested', persona } }))
  })

/** `pairs`, each once, first-seen order. */
export const distinctPairs = (pairs: readonly ProberOwnerPair[]): ProberOwnerPair[] => [
  ...new Map(pairs.map(p => [JSON.stringify([p.prober, p.attestedOwner]), p])).values(),
]

function proberOwnerPairsOf(
  observed: readonly Pick<SurfaceProof | SurfaceAnswer, 'persona' | 'attestedOwners'>[],
): ProberOwnerPair[] {
  const pairs = observed.flatMap(({ persona: prober, attestedOwners }) =>
    attestedOwners.map(attestedOwner => ({ prober, attestedOwner })),
  )
  return distinctPairs(pairs)
}

/** {@link OpenOperationRow.anonymousCarriers}, first-seen order. */
const anonymousCarriersIn = (answers: readonly SurfaceAnswer[]): AnonymousCarrierFootprint[] => [
  ...new Map(
    answers
      .filter(a => canonicalPersonaId(a.persona) === ANONYMOUS_PERSONA)
      .flatMap(a => a.anonymousCarriers ?? [])
      .map(f => [JSON.stringify(carrierNamesOf(f)), f] as const),
  ).values(),
]

/** {@link OpenOperationRow.anonymousSplits}, first-seen order. */
const anonymousSplitsIn = (answers: readonly SurfaceAnswer[]): AnonymousCarrierSplit[] => [
  ...new Map(
    anonymousCarrierSplitsOf(answers).map(({ split }) => [JSON.stringify(split), split] as const),
  ).values(),
]

/** `null` once every asked family is settled. */
function openRowOf(
  origin: CanonicalOrigin,
  { key, template }: SurfaceOperation,
  { key: variant, answers, proofs, settled }: JudgedVariant,
  params: ParamKnowledge,
  observedMounts: readonly string[],
): OpenOperationRow | null {
  const outstandingProofFamilies = settled.outstanding
  if (outstandingProofFamilies.length === 0) return null
  const statuses = new Map<string, Set<number>>()
  for (const { persona, status } of answers)
    statuses.set(persona, (statuses.get(persona) ?? new Set()).add(status))
  const { method, path } = splitLeadOperationKey(key)
  const servedPersonas = personasDrawing(answers, isServedAnswer)
  const graphqlRefusedPersonas = personasDrawing(
    answers,
    a => a.graphqlErrors?.kind === 'refused',
  ).filter(persona => !servedPersonas.includes(persona))
  return {
    method,
    pathTemplate: variantPathOf(path, variant),
    origin,
    wireObservedServedIdParams: servedIdParamsOfVariant(variant),
    answeringPersonas: Object.fromEntries([...statuses].map(([p, drawn]) => [p, [...drawn]])),
    anonymousCarriers: anonymousCarriersIn(answers),
    anonymousSplits: anonymousSplitsIn(answers),
    personaCoverage: personaCoverageOf(answers, { method, template }, observedMounts),
    ...(graphqlRefusedPersonas.length > 0 ? { graphqlRefusedPersonas } : {}),
    actedBasis: rowBasisOf(answers, { method, template }, observedMounts),
    redirectLocations: locationsOf(answers),
    proveAttempts: proofs.reduce((sum, p) => sum + p.attempts, 0),
    proberOwnerPairs: proberOwnerPairsOf([...proofs, ...answers]),
    servedOwners: servedOwnersOf(answers, settled),
    outstandingProofFamilies,
    untriedProofFamilies: settled.untried,
    ...(settled.accessOpen.length > 0 ? { accessOpen: settled.accessOpen } : {}),
    params,
  }
}

/** `METHOD /template[?name=:id]` of a row: its operation and the served-id parameters it was sent with. */
const spelledRowOf = ({ op, wireObservedServedIdParams }: UnprovedOperationRow): string =>
  withServedIdParams(op, wireObservedServedIdParams)

/** The one key every list closes a row by: its origin, method, path template and served-id parameters. */
const rowKeyOf = (row: UnprovedOperationRow): string => placeOf(row.origin, spelledRowOf(row))

/**
 * Whether this run's answers alone hold the operation open, whoever named it: served, refused, or a `404` some persona of
 * `roster` has not been tried against (an app may hide from one persona what it serves another).
 */
function isAdmitted(o: SurfaceOperationRecord, roster: readonly string[]): boolean {
  if (o.answers.some(showsRoute)) return true
  const answers = o.answers.filter(a => a.phase !== 'prior_run')
  if (!answers.some(a => a.status === 404)) return false
  const answered = new Set(answers.map(a => canonicalPersonaId(a.persona)))
  return roster.some(persona => !answered.has(canonicalPersonaId(persona)))
}

/** One variant the open list asks about, before any family is read as settled or not. */
interface ListedVariant {
  readonly origin: CanonicalOrigin
  readonly at: SurfaceOperation
  readonly variant: JudgedVariant
  /** Every record that spells the operation. */
  readonly declaredBy: readonly SurfaceOperationRecord[]
  /** Those of its origin. */
  readonly observedMounts: readonly string[]
}

/** Every variant that is listed while it owes a family, first-seen order; one spelled twice comes twice. */
function listedVariantsOf(
  operations: readonly SurfaceOperationRecord[],
  mounts: readonly ObservedMountFact[],
  roster: readonly string[],
  gradeOf: AccessOrder['gradeOf'],
): readonly ListedVariant[] {
  const refusedOn = accessRefusalsOf(operations)
  const spellingsOf = mountedSpellingsOf(operations, mounts)
  const catchAlls = catchAllProjectionOf(operations)
  const mountsOn = signInMountsOf(mounts)
  const spelled = operations.map(o => ({ o, mounted: spellingsOf(o) }))
  /** Every record that spells an operation: its own, and each unmounted spelling that stands for it. */
  const declarers = new Map<string, SurfaceOperationRecord[]>()
  for (const { o, mounted } of spelled) {
    const stands = standsAsSpelled(mounted) ? [o.identity] : mounted
    for (const { operation } of stands) {
      const place = placeOf(o.identity.origin, operation.key)
      const known = declarers.get(place)
      if (known === undefined) declarers.set(place, [o])
      else known.push(o)
    }
  }
  return spelled.flatMap(({ o, mounted }): ListedVariant[] => {
    if (o.sources.length === 0 && !isAdmitted(o, roster)) return []
    if (standsAsSpelled(mounted) && catchAlls.hides(o)) return []
    const { origin, operation } = o.identity
    const observedMounts = mountsOn(origin)
    // What the spelling stands for: each mounted operation with its own variants, unless the row stands as spelled.
    const named = standsAsSpelled(mounted) ? [{ operation, record: o }] : mounted
    return named.flatMap(({ operation: at, record }) => {
      const declaredBy = declarers.get(placeOf(origin, at.key)) ?? []
      const spelledBy = [...new Set([...declaredBy, ...(record === null ? [] : [record])])]
      const order = { gradeOf, refusedPersonas: refusedOn({ origin, operation: at }) }
      return judgedVariantsOf(record, spelledBy, observedMounts, order).map(variant => ({
        ...{ origin, at, variant, declaredBy, observedMounts },
      }))
    })
  })
}

/**
 * Every operation with a proof family still open, first-seen order, without the unsent catch-all routes whose concrete paths
 * hold their work (`catchAllProjectionOf`). `roster`: every persona id of the run. `gradeOf`: {@link AccessOrder.gradeOf}; without
 * one no seal covers anybody but the persona it was witnessed as.
 */
export function openOperationsOf(
  operations: readonly SurfaceOperationRecord[],
  mounts: readonly ObservedMountFact[],
  params: ParamFrontier,
  roster: readonly string[],
  gradeOf: AccessOrder['gradeOf'] = UNORDERED.gradeOf,
): readonly OpenOperationRow[] {
  // Keyed by `rowKeyOf`: a route spelled both unmounted and mounted is one row, with the mounted one's facts.
  const open = new Map<string, OpenOperationRow>()
  for (const listed of listedVariantsOf(operations, mounts, roster, gradeOf)) {
    const { origin, at, variant, declaredBy, observedMounts } = listed
    const { provedParams } = variant.settled
    const knowledge = params.coverageOn(declaredBy, origin, at.key, provedParams)
    const row = openRowOf(origin, at, variant, knowledge, observedMounts)
    if (row !== null) open.set(rowKeyOf({ op: openOpOf(row), ...row }), row)
  }
  return [...open.values()]
}

const subjectKeyOf = ({ persona, carrierFootprint: f }: AccessSubject): string =>
  JSON.stringify([persona, f.kind, f.kind === 'presented' ? carrierNamesOf(f) : []])

/**
 * The subjects whose access-control effect the host sealed on every served id of the variant, and that its row still lists
 * `authz` for. What was sealed is read off the raw verdicts, never off {@link isSettling} or `accessJudgeOf`: a rule that no
 * real seal can meet must show here, not hide itself.
 */
function sealedStillOwedOf({ key, proofs, settled }: JudgedVariant): readonly string[] {
  if (!settled.outstanding.includes('authz')) return []
  const ids = servedIdParamsOfVariant(key)
  const seals = proofs.filter(
    p => p.verdict.kind === 'policy_sealed' && sealsAccess(p.verdict.sealed),
  )
  const bySubject = Map.groupBy(seals, p => subjectKeyOf(accessSubjectOf(p)))
  const owed = new Set(settled.owedSubjects.map(subjectKeyOf))
  return [...bySubject].flatMap(([subject, sealed]) => {
    // Each of several ids is an object of its own, sealed by a round that varied it alone.
    const alone = sealed
      .map(p => servedIdsAddressedBy(p.probedInput ?? { kind: 'unattributed' }, ids))
      .filter(varied => varied.size === 1)
    const isSealedWhole = ids.length <= 1 || new Set(alone.flatMap(v => [...v])).size === ids.length
    // A row that names nobody it is owed for is open for the sealed subject too.
    return isSealedWhole && (owed.size === 0 || owed.has(subject)) ? [subject] : []
  })
}

/**
 * `frontier.sealed_still_open`: the `(operation, subject)` pairs with a `policy_sealed` access-control verdict that the open
 * list still names `authz` for, read with the list's own `gradeOf`. Anything but `0` is open work no prove round can close.
 */
export function sealedStillOpenOf(
  { operations, mounts }: Pick<RunSurfaceSnapshot, 'operations' | 'mounts'>,
  roster: readonly string[],
  gradeOf: AccessOrder['gradeOf'],
): number {
  const listed = listedVariantsOf(operations, mounts, roster, gradeOf)
  const pairs = listed.flatMap(({ origin, at, variant }) => {
    const { method, path } = splitLeadOperationKey(at.key)
    const row = rowKeyOf({
      op: `${method} ${variantPathOf(path, variant.key)}`,
      origin,
      wireObservedServedIdParams: servedIdParamsOfVariant(variant.key),
    })
    return sealedStillOwedOf(variant).map(subject => JSON.stringify([row, subject]))
  })
  return new Set(pairs).size
}

/** An open row's operation, as {@link UnprovedOperationRow.op} spells it. */
export const openOpOf = ({ method, pathTemplate }: OpenOperationRow): string =>
  `${method} ${pathTemplate}`

/** `rows` as {@link opNamesOf} reads them. */
export const namedOpenRowsOf = <R extends OpenOperationRow>(
  rows: readonly R[],
): (R & UnprovedOperationRow)[] => rows.map(r => ({ ...r, op: openOpOf(r) }))

/** The rows of `open` answered `2xx`. */
export const openServedOf = <R extends OpenOperationRow>(open: readonly R[]): R[] =>
  open.filter(({ personaCoverage: c }) => c === 'cross_persona_2xx' || c === 'single_persona_2xx')

/** The rows of `open` answered by a telling redirect and never `2xx`. */
export const openRedirectedOf = <R extends OpenOperationRow>(open: readonly R[]): R[] =>
  open.filter(r => r.personaCoverage === 'redirect_only')

/** The rows of `open` the app acted on a request of ({@link ActedBasis}): the ones answered `2xx`, then the redirects. */
export const openActedOf = <R extends OpenOperationRow>(open: readonly R[]): R[] => [
  ...openServedOf(open),
  ...openRedirectedOf(open).filter(r => r.actedBasis.kind !== 'not_acted'),
]

/** The writes among {@link openActedOf}, whichever family is open. */
export const openActedWritesOf = <R extends OpenOperationRow>(open: readonly R[]): R[] =>
  openActedOf(open).filter(r => isStateChangingMethod(r.method))

/** The rows of `rows` with `family` still open. */
export const owingOf = (
  rows: readonly OpenOperationRow[],
  family: AskedProofFamily,
): OpenOperationRow[] => rows.filter(r => r.outstandingProofFamilies.includes(family))

/** Whether the row owes a family that only some operations are asked ({@link askedProofFamiliesOf}). */
export const owesAnswerFamily = (r: OpenOperationRow): boolean =>
  r.outstandingProofFamilies.some(f => f === 'cross_site' || f === 'protocol_state')

/** The acted writes with a family no prove round reached a verdict on. */
export const untriedWritesOf = (open: readonly OpenOperationRow[]): OpenOperationRow[] =>
  openActedWritesOf(open).filter(r => r.untriedProofFamilies.length > 0)

/**
 * Each row's operation. The origin follows it (` @<origin>`) only when the rows span several, for then the operation
 * alone does not name the row.
 */
export function opNamesOf(rows: readonly UnprovedOperationRow[]): string[] {
  const isMultiOrigin = new Set(rows.map(r => r.origin)).size > 1
  return rows.map(r => (isMultiOrigin ? `${spelledRowOf(r)} @${r.origin}` : spelledRowOf(r)))
}

/** `N [DELETE /a/:id; DELETE /b/:id]`, every row named; `''` when there is none. */
export function renderNamedRows(rows: readonly UnprovedOperationRow[]): string {
  if (rows.length === 0) return ''
  return `${rows.length} [${opNamesOf(rows).join('; ')}]`
}
