/**
 * The operations of the run's surface with a proof family still open, as one raw read of the ledger's records. Only a
 * confirmation, a refutation or, for access control, an effect sealed for the policy review settles (`isSettling`), and
 * only what its {@link SettledClaim} covers: a rejected header proof leaves access control open, and so does a round as one
 * persona while another one served `2xx` there has had none, or on one of several served ids sent together.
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
  type SurfaceAnswer,
  type SurfaceOperationRecord,
  type SurfaceProof,
  type ProbedInput,
} from '../../core/coverage/surface-ledger-types.ts'
import { ANONYMOUS_PERSONA, canonicalPersonaId } from '../../core/auth/unauthenticated-persona.ts'
import { isStateChangingMethod } from '../../core/http/method-semantics.ts'
import { authSinkPathKind } from '../../core/http/next-flight.ts'
import {
  classifyWriteRedirect,
  MountedAuthSinkMatcher,
  signInMountsOf,
} from '../../core/http/prg-write-redirect.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { splitLeadOperationKey, type SurfaceOperation } from '../../core/url/lead-operation-key.ts'
import type { ProofFamily } from '../../verify/coding-prove/oracle-spec-row-helpers.ts'
import { proofFamiliesOf } from '../../verify/coding-prove/prove-oracle-routing.ts'
import { refutedReadingOf } from '../../verify/leads/reject-lattice.ts'
import {
  type InputsLeft,
  inputsLeftOf,
  type ParamKnowledge,
  type ParamFrontier,
  type ProvedParam,
} from './param-frontier.ts'
import { type ParamName, schemaParamNameOf } from '../../protocol/param-name.ts'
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
/** The families only some answers ask ({@link answerFamiliesOf}). */
type AnswerFamily = 'cross_site' | 'protocol_state'
export type AskedProofFamily = (typeof OPEN_ON_EVERY_OPERATION)[number] | AnswerFamily

/**
 * What one settling verdict answers on its operation:
 * - `operation`: its family's question, for every request there.
 * - `input`: the inputs its round tested (`probed`). The family closes only where a spec or schema declares its parameters, once every
 *   declared or observed input was tested; verdicts that name none stand together for one the host cannot name
 *   ({@link closesInputs}).
 * - `object`: who may reach the served object its round `addressed`, for the persona the probe was sent as. A request that
 *   sent several served ids is judged for that persona once each has a verdict of its own ({@link isAccessJudged}).
 */
export type SettledClaim =
  | {
      readonly scope: 'operation'
      readonly family: Exclude<ProofFamily, 'authz' | 'input_execution'>
    }
  | { readonly scope: 'input'; readonly family: 'input_execution'; readonly probed: ProbedInput }
  | {
      readonly scope: 'object'
      readonly family: 'authz'
      readonly persona: string
      readonly addressed: ProbedInput
    }

/**
 * How far this run's personas got on an operation, strongest first: `2xx` to two or more in one state universe, `2xx` but
 * never to two in one universe, no `2xx` but a redirect that `isTellingRedirect` keeps (a signed-in persona's, or a
 * signed-out one's that hands something over), or neither (refused, failed, never sent, or only bounced signed out).
 */
type PersonaCoverage = 'cross_persona_2xx' | 'single_persona_2xx' | 'redirect_only' | 'unserved'

/**
 * What shows that the app acted on a request, off its answer alone:
 * - `served_2xx`: it served the request (`isServedAnswer`).
 * - `prg_write_3xx`: a write it carried out and answered by Post/Redirect/Get: its `Location` is no sign-in.
 * - `credential_issuing_3xx`: a redirect that stored a cookie and does not ask for a sign-in, whatever the method.
 * - `not_acted`: refused, failed, never sent, moved on, or bounced to a sign-in.
 */
export type ActedBasis =
  | { readonly kind: 'served_2xx' }
  | { readonly kind: 'prg_write_3xx' }
  | { readonly kind: 'credential_issuing_3xx' }
  | { readonly kind: 'not_acted' }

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
   * of its own on each served id.
   */
  readonly outstandingProofFamilies: readonly AskedProofFamily[]
  /** Those of them no prove round ended in a verdict on, for any persona (a round the host never armed is none). */
  readonly untriedProofFamilies: readonly AskedProofFamily[]
  /** Whether anything declares its parameters, and how far this run got on the declared ones. */
  readonly params: ParamKnowledge
}

/** Distinct personas `answers` shows drew an answer `is` admits, whatever phase saw it. */
const personasDrawing = (
  answers: readonly SurfaceAnswer[],
  is: (answer: SurfaceAnswer) => boolean,
): string[] => [...new Set(answers.filter(is).map(a => a.persona))]

function settledClaimOf(
  family: ProofFamily,
  { persona, probedInput = { kind: 'unattributed' } }: SurfaceProof,
): SettledClaim {
  if (family === 'authz') return { scope: 'object', family, persona, addressed: probedInput }
  if (family === 'input_execution') return { scope: 'input', family, probed: probedInput }
  return { scope: 'operation', family }
}

/**
 * Whether a verdict settles its claim in `family`: the kernel confirmed it, or its reject code is a refutation in the
 * shared reject lattice. The code decides, never the ledger outcome (most refutations are recorded `open`). A
 * `policy_sealed` round settles access control alone: the policy review decides its sealed effect, so no further prove is
 * owed there. An open policy without that seal, a defect of the attempt or its script, an unarmed host and a missing or
 * unregistered code leave the claim owed, and so does a canary absence: the ledger holds no fact that the probe selected the owner's object. An uninvoked browser
 * binding settles only beside the host fact that its page rendered without the nonce.
 */
function isSettling(
  { verdict, reasonCode, nonceReflection }: SurfaceProof,
  family: ProofFamily,
): boolean {
  switch (verdict.kind) {
    case 'confirmed':
      return true
    case 'policy_sealed':
      return family === 'authz'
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

/** What this run drew and judged on one variant of an operation. */
interface JudgedVariant extends OperationVariant {
  readonly settled: SettledCoverage
}

/** Each variant of an operation (`operationVariantsOf`) with what the rounds that cover it settled. */
function judgedVariantsOf(
  o: SurfaceOperationRecord | null,
  declaredBy: readonly SurfaceOperationRecord[],
  observedMounts: readonly string[],
  arityOf: (elsewhere: readonly string[], tested: readonly ParamName[]) => InputArity,
): JudgedVariant[] {
  const variants = operationVariantsOf(o, declaredBy, (a, at) => hasActed(a, at, observedMounts))
  const names = variants.flatMap(v => servedIdParamsOfVariant(v.key))
  return variants.map(variant => {
    const own = servedIdParamsOfVariant(variant.key)
    const elsewhere = names.filter(name => !own.includes(name))
    const operation = o?.identity.operation ?? null
    const settled = settledCoverageOf(variant, operation, observedMounts, tested =>
      arityOf(elsewhere, tested),
    )
    return { ...variant, settled }
  })
}

/**
 * The parameters this run's `input_execution` verdicts tested on every variant of `o`: one tested on some of them alone is
 * still owed on another. `observedMounts`: those of its origin.
 */
export function testedInputsOf(
  o: SurfaceOperationRecord,
  observedMounts: readonly string[],
): readonly ParamName[] {
  const [first = [], ...rest] = judgedVariantsOf(o, [o], observedMounts, () => ({
    kind: 'open_or_schemaless',
  })).map(v => v.settled.provedParams.filter(p => p.family === 'input_execution').map(p => p.param))
  return first.filter(({ plane, name }) =>
    rest.every(tested => tested.some(p => p.plane === plane && p.name === name)),
  )
}

/** What this run's verdicts settled on one operation. */
interface SettledCoverage {
  /** Who was answered `2xx` there and has no access-control verdict on every served id sent there, first-seen order. */
  readonly unjudgedPersonas: readonly string[]
  /** {@link OpenOperationRow.outstandingProofFamilies}. */
  readonly outstanding: readonly AskedProofFamily[]
  /** {@link OpenOperationRow.untriedProofFamilies}. */
  readonly untried: readonly AskedProofFamily[]
  /** Each parameter a settling verdict tested, once per family that verdict answers. */
  readonly provedParams: readonly ProvedParam[]
}

/**
 * What the run knows of an operation's inputs. `closed_schema`: a spec or schema declares its parameters, or that it takes
 * none (`ParamFrontier.contractOf`); `left` counts the inputs no verdict tested, and `pathIds` the ids of its path, which no
 * verdict names. `open_or_schemaless`: nothing declares any, only a page's form does, or a spec declares one the host could
 * not read, so the known names are no bound on the ones its handler reads.
 */
type InputArity =
  | { readonly kind: 'closed_schema'; readonly left: InputsLeft; readonly pathIds: number }
  | { readonly kind: 'open_or_schemaless' }

/** The arity `records` (every spelling of the operation at `template`) attest. */
function inputArityOf(
  records: readonly SurfaceOperationRecord[],
  params: ParamFrontier,
  template: string,
  elsewhere: readonly string[],
  tested: readonly ParamName[],
): InputArity {
  const contract = params.contractOf(records)
  switch (contract.kind) {
    case 'undeclared':
    case 'ui_affordance':
      return { kind: 'open_or_schemaless' }
    case 'authoritative_schema': {
      if (contract.read === 'partly_unread') return { kind: 'open_or_schemaless' }
      const left = inputsLeftOf(records, elsewhere, tested)
      return { kind: 'closed_schema', left, pathIds: idCountOf(template) }
    }
    default:
      return assertNever(contract, 'ParamContract')
  }
}

/**
 * Whether the settling verdicts behind `probes` leave no input there owed: never where nothing declares the inputs, nor
 * while a declared parameter has no verdict that names it. Rounds that name no input may all have tested the same one, so
 * however many settled, they cover a single id of the path or undeclared parameter, and only where it is the last one left.
 */
function closesInputs(probes: readonly ProbedInput[], arity: InputArity): boolean {
  if (arity.kind === 'open_or_schemaless') return false
  const { left, pathIds } = arity
  if (probes.length === 0 || left.kind === 'unread' || left.declared > 0) return false
  return left.observed + pathIds <= (probes.some(p => p.kind === 'unattributed') ? 1 : 0)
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

/** Each settling verdict answers the families its oracle's routes ask (none for an oracle no route speaks for). */
function settledCoverageOf(
  o: OperationVariant,
  operation: SurfaceOperation | null,
  observedMounts: readonly string[],
  arityOf: (tested: readonly ParamName[]) => InputArity,
): SettledCoverage {
  const settling = o.proofs.flatMap(proof =>
    proofFamiliesOf(proof.oracle)
      .filter(family => isSettling(proof, family))
      .map(family => ({ proof, family })),
  )
  const claims = settling.map(({ proof, family }) => settledClaimOf(family, proof))
  const provedParams = settling.flatMap(({ proof: { probedInput }, family }) =>
    probedInput?.kind === 'params' ? probedInput.params.map(param => ({ param, family })) : [],
  )
  const probes = claims.flatMap(c => (c.scope === 'input' ? [c.probed] : []))
  const arity = arityOf(probes.flatMap(p => (p.kind === 'params' ? p.params : [])))
  const isInputClosed = closesInputs(probes, arity)
  const accessClaims = Map.groupBy(
    claims.flatMap(c => (c.scope === 'object' ? [c] : [])),
    c => canonicalPersonaId(c.persona),
  )
  const isJudged = (persona: string): boolean =>
    isAccessJudged(
      servedIdParamsOfVariant(o.key),
      (accessClaims.get(canonicalPersonaId(persona)) ?? []).map(c => c.addressed),
    )
  const isClosedBy = (c: SettledClaim): boolean => {
    switch (c.scope) {
      case 'operation':
        return true
      case 'input':
        return isInputClosed
      case 'object':
        return isJudged(c.persona)
      default:
        return assertNever(c, 'SettledClaim')
    }
  }
  const closed = new Set(claims.filter(isClosedBy).map(c => c.family))
  const tried = new Set(
    o.proofs.filter(p => p.verdict.kind !== 'host_unarmed').flatMap(p => proofFamiliesOf(p.oracle)),
  )
  const served = o.answers.filter(isServedAnswer)
  const unjudgedPersonas = [...new Set(served.map(a => a.persona))].filter(p => !isJudged(p))
  // A write answered by Post/Redirect/Get reached its persona too, and a redirect that issued a cookie handed it one: each
  // owes the same verdict as an answer of `2xx`.
  const isAccessOwed =
    operation !== null &&
    o.answers.some(a => hasActed(a, operation, observedMounts) && !isJudged(a.persona))
  const asked = askedProofFamiliesOf({ answers: o.answers, operation, observedMounts })
  const outstanding = asked.filter(
    family => !closed.has(family) || (family === 'authz' && isAccessOwed),
  )
  const untried = outstanding.filter(family => !tried.has(family))
  return { unjudgedPersonas, outstanding, untried, provedParams }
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

const idCountOf = (template: string): number =>
  template.split('/').filter(segment => segment === ':id').length

/**
 * Whether a redirect says more than "sign in first" about the operation at `template`. A signed-in persona's always does.
 * A signed-out one does when it leaves the origin, hands over a value (a query or fragment, or an id or token segment the
 * request did not have) or stored a cookie, unless it points back at the same path or at a login challenge: many apps store
 * a visitor cookie on that bounce too, while `/auth/callback` or `/login/mfa` goes on with the sign-in. A value handed to
 * another origin always tells, an identity provider's included.
 */
function isTellingRedirect(a: SurfaceAnswer, template: string): boolean {
  if (!isRedirect(a.status)) return false
  if (a.authenticated) return true
  const to = a.locationTemplate
  if (to === null || to === template) return false
  const carriesValue = a.locationCarriesValue === true
  const target = a.redirectTarget
  if (target?.relation === 'cross_origin' && carriesValue) return true
  const handsOver = to.includes('://') || carriesValue || idCountOf(to) > idCountOf(template)
  if (target === undefined) return handsOver
  switch (target.effect) {
    case 'sign_in_bounce':
      return false
    case 'session_cookie_issued':
      return handsOver || authSinkPathKind(to) !== 'login_challenge'
    case 'none':
      return handsOver
    default:
      return assertNever(target.effect, 'RedirectEffect')
  }
}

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

/** The families `answers` ask of their operation (`null`: nothing named or sent it), in one fixed order. */
export function askedProofFamiliesOf({
  answers,
  operation,
  observedMounts,
}: {
  readonly answers: readonly SurfaceAnswer[]
  readonly operation: Pick<SurfaceOperation, 'method' | 'template'> | null
  readonly observedMounts: readonly string[]
}): readonly AskedProofFamily[] {
  const asked = new Set(
    operation === null ? [] : answers.flatMap(a => answerFamiliesOf(a, operation, observedMounts)),
  )
  const byAnswer = (['cross_site', 'protocol_state'] as const).filter(f => asked.has(f))
  return [...OPEN_ON_EVERY_OPERATION, ...byAnswer]
}

/**
 * What one answer shows the app did with its request: the one reading of it every list of acted operations shares.
 * `observedMounts`: those of the origin that answered.
 */
export function actedBasisOf(
  a: SurfaceAnswer,
  { method, template }: Pick<SurfaceOperation, 'method' | 'template'>,
  observedMounts: readonly string[],
): ActedBasis {
  if (isServedAnswer(a)) return { kind: 'served_2xx' }
  if (!isTellingRedirect(a, template)) return { kind: 'not_acted' }
  const effect = a.redirectTarget?.effect ?? 'unread'
  const target = { kind: 'template', path: a.locationTemplate, effect } as const
  const write = classifyWriteRedirect({ status: a.status, target }, observedMounts)
  if (isStateChangingMethod(method) && write.kind === 'prg_write') return { kind: 'prg_write_3xx' }
  const landing = new MountedAuthSinkMatcher(observedMounts).kindOf(a.locationTemplate ?? '')
  return effect === 'session_cookie_issued' && landing !== 'login_challenge'
    ? { kind: 'credential_issuing_3xx' }
    : { kind: 'not_acted' }
}

/** Whether the answer shows the app acted on its request, on any {@link ActedBasis}. */
export const hasActed = (
  a: SurfaceAnswer,
  operation: Pick<SurfaceOperation, 'method' | 'template'>,
  observedMounts: readonly string[],
): boolean => actedBasisOf(a, operation, observedMounts).kind !== 'not_acted'

/** The place of a basis in the order of {@link ActedBasis}. */
function basisOrderOf({ kind }: ActedBasis): number {
  switch (kind) {
    case 'served_2xx':
      return 0
    case 'prg_write_3xx':
      return 1
    case 'credential_issuing_3xx':
      return 2
    case 'not_acted':
      return 3
    default:
      return assertNever(kind, 'ActedBasis')
  }
}

/** {@link OpenOperationRow.actedBasis}. */
const rowBasisOf = (
  answers: readonly SurfaceAnswer[],
  operation: Pick<SurfaceOperation, 'method' | 'template'>,
  observedMounts: readonly string[],
): ActedBasis =>
  answers
    .map(a => actedBasisOf(a, operation, observedMounts))
    .reduce<ActedBasis>((first, b) => (basisOrderOf(b) < basisOrderOf(first) ? b : first), {
      kind: 'not_acted',
    })

function personaCoverageOf(answers: readonly SurfaceAnswer[], template: string): PersonaCoverage {
  if (isServedAcross(answers)) return 'cross_persona_2xx'
  if (personasDrawing(answers, isServedAnswer).length > 0) return 'single_persona_2xx'
  return answers.some(a => isTellingRedirect(a, template)) ? 'redirect_only' : 'unserved'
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
    personaCoverage: personaCoverageOf(answers, template),
    ...(graphqlRefusedPersonas.length > 0 ? { graphqlRefusedPersonas } : {}),
    actedBasis: rowBasisOf(answers, { method, template }, observedMounts),
    redirectLocations: locationsOf(answers),
    proveAttempts: proofs.reduce((sum, p) => sum + p.attempts, 0),
    proberOwnerPairs: proberOwnerPairsOf([...proofs, ...answers]),
    servedOwners: servedOwnersOf(answers, settled),
    outstandingProofFamilies,
    untriedProofFamilies: settled.untried,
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

/**
 * Every operation with a proof family still open, first-seen order, without the unsent catch-all routes whose concrete paths
 * hold their work (`catchAllProjectionOf`). `roster`: every persona id of the run.
 */
export function openOperationsOf(
  operations: readonly SurfaceOperationRecord[],
  mounts: readonly ObservedMountFact[],
  params: ParamFrontier,
  roster: readonly string[],
): readonly OpenOperationRow[] {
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
  // Keyed by `rowKeyOf`: a route spelled both unmounted and mounted is one row, with the mounted one's facts.
  const open = new Map<string, OpenOperationRow>()
  for (const { o, mounted } of spelled) {
    if (o.sources.length === 0 && !isAdmitted(o, roster)) continue
    if (standsAsSpelled(mounted) && catchAlls.hides(o)) continue
    const { origin, operation } = o.identity
    const onOrigin = mountsOn(origin)
    // What the spelling stands for: each mounted operation with its own variants, unless the row stands as spelled.
    const named = standsAsSpelled(mounted) ? [{ operation, record: o }] : mounted
    for (const { operation: at, record } of named) {
      const declaredBy = declarers.get(placeOf(origin, at.key)) ?? []
      const spelledBy = [...new Set([...declaredBy, ...(record === null ? [] : [record])])]
      const variants = judgedVariantsOf(record, spelledBy, onOrigin, (elsewhere, tested) =>
        inputArityOf(spelledBy, params, at.template, elsewhere, tested),
      )
      for (const variant of variants) {
        const knowledge = params.coverageOn(
          declaredBy,
          origin,
          at.key,
          variant.settled.provedParams,
        )
        const row = openRowOf(origin, at, variant, knowledge, onOrigin)
        if (row !== null) open.set(rowKeyOf({ op: openOpOf(row), ...row }), row)
      }
    }
  }
  return [...open.values()]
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

/** Whether the row owes a family that only some answers ask ({@link answerFamiliesOf}). */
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
