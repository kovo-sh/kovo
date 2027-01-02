/**
 * The blindness firewall of the post-loop review: what a reviewer may be shown, stated as types.
 *
 *   - {@link WithholdsPriorJudgment}: a type carrying it cannot be given anything an earlier judge or worker concluded;
 *   - {@link ReviewerFacts}: the whole sealed-capsule view the case-file renderer reads. It is an explicit positive
 *     projection: {@link reviewerFactsOf} names every field it copies, so a field added to the capsule stays out until it
 *     is listed here, and the raw claims, verdict, reject code and failed stage have no place in it.
 *
 * No config role is projected: a persona is its handle and its configured tenant.
 *
 * Pure over recorded host facts. It imports no tier verdict, mint or store module
 * (`scripts/static-invariants/tier3-source-evidence-isolation.mts`, `NEUTRAL_HELPERS`).
 */
import { anonymousWriteRefsOf, type AnonymousWriteRefs } from './anonymous-write-effect.ts'
import { leadClaimOf, storedNameOf } from '../leads/lead-claim.ts'
import {
  type KernelInputSnapshotV1,
  type KisClaims,
  type KisFact,
  type KisPersona,
} from '../replay/kernel-input-snapshot.ts'
import { reachedPersonaOf } from '../../core/ports/sealed-effect-witness.ts'
import type {
  AcceptedWriteWitness,
  CredentialTakeoverWitness,
  MintedCredentialReachWitness,
  MintedReachCarrier,
  MintedReachControl,
  TakeoverIncumbency,
} from '../../core/ports/sealed-effect-witness.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { mintWireSpellings, wireCarriesMint } from '../coding-prove/prove-handle-subst.ts'
import { kisQueryPairsOf } from '../replay/kis-capsule-arms.ts'
import { headerCI } from '../../core/http/header-read.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { protocolOpIdOf } from '../../protocol/operation-key.ts'
import {
  crossPrincipalStoredExecutionOf,
  type StoredExecutionRefs,
} from '../leads/stored-sink-outranked-writer.ts'
import {
  crossSiteRedirectExchangesOf,
  decodeKisCrossSiteRedirect,
  type CallbackDelivery,
} from '../replay/kis-cross-site-redirect-codec.ts'
import { credentialFieldSealerOf } from '../replay/kis-sanitize.ts'
import { capsuleShieldedCanariesOf } from '../replay/kis-wire-fidelity.ts'
import { ranOnForeignFork, stateUniverseOf, type StateUniverse } from './fork-universe-scope.ts'
import { exchangesOfGain, type AuthorityGain } from './authority-gain.ts'
import { probeMintOf } from './minted-credential.ts'
import type { GatedCredentialRefs } from './gated-credential.ts'
import { unfetchedListingOf } from './case-unfetched-listing.ts'
import { opaqueMintCarrierOf } from './opaque-mint-carrier.ts'
import {
  replayHeadersOf,
  shownResponseHeadersOf,
  type RecordedHeader,
} from './replay-provenance.ts'
import { decodedRequestOf, isAnonymousKisFact, priorRunExchangesOf } from './wire-facts.ts'

/** What an earlier judge, or a worker (the explorer that raised it, the verifier that tried it), said about a lead. */
type WithheldField =
  | 'rejectCode'
  | 'reasonCode'
  | 'failedStage'
  | 'verdict'
  | 'admitClass'
  | 'missingFact'
  | 'hint'
  | 'evidence'
  | 'boardLeads'
  | 'claims'
  | 'verifierSpans'
  | 'verifierNotes'
  | 'verifierSummary'
  | 'verifierHypothesis'
  | 'verifierAcquittal'
  | 'steelman'
  | 'scriptSource'

/** The blindness firewall: a type carrying it cannot be given any {@link WithheldField}. */
export type WithholdsPriorJudgment = { readonly [K in WithheldField]?: never }

/** Lines of a file at the pinned intake commit, and nothing of who cited them or what for. */
export interface CommittedSpanCoord extends WithholdsPriorJudgment {
  readonly path: string
  readonly startLine: number
  readonly endLine: number
}

declare const symmetricPoolBrand: unique symbol
/**
 * What every first review of one resource cited, whatever it concluded: the only thing one review may learn from another.
 * Minted by `sibling-policy-reopen.ts` alone, from all of them alike (`verifierSpans` stays withheld).
 */
export type SymmetricSiblingSpanPool = readonly CommittedSpanCoord[] &
  WithholdsPriorJudgment & { readonly [symmetricPoolBrand]: true }

/** Neutral exchange slots (kernel claim names are never emitted); `prior`: a run-wide state change touching the probe. */
export type ShownSlot =
  | 'setup'
  | 'probe'
  | 'before'
  | 'after'
  | 'baseline'
  | 'control'
  | 'prior'
  | 'other'

/** `omitted`: an exchange the case file leaves out, which its reviewer then read (`omitted-exchange-tools.ts`). */
export type CaseSlot = ShownSlot | 'omitted'

/**
 * One recorded body as a reader is shown it: whole, `cut` (the broker kept only this prefix), `binary` (never text; whether the host verified another
 * principal's planted value in its bytes), or not
 * recorded. A case file and the span-claim check read the same four states, so a cut body is never argued as a whole one.
 */
export type CaseBody =
  | { readonly kind: 'none' }
  | { readonly kind: 'full'; readonly text: string }
  | { readonly kind: 'cut'; readonly text: string }
  | { readonly kind: 'binary'; readonly plantedValue: 'counterparty_verified' | 'not_verified' }

/** A persona without its config role. */
export type ReviewerPersona = Pick<KisPersona, 'handle' | 'tenantRef'>

/** One recorded exchange as the renderer reads it. */
export interface ReviewerFact {
  readonly exchangeId: string
  readonly seq: number | null
  readonly method: string
  readonly path: string
  readonly query: KisFact['query']
  readonly queryPairs: KisFact['queryPairs']
  /** The operation its request names on a multiplexed protocol (`gql:<name>`); `null`: its path alone names it. */
  readonly opId: string | null
  readonly status: number
  /** Named credential fields sealed (equal values stay equal); every other secret is the renderer's to redact, once. */
  readonly request: CaseBody
  readonly response: CaseBody
  readonly requestContentType: string | null
  readonly responseContentType: string | null
  /**
   * The recorded idempotency and cache-status headers (`replayHeadersOf`), and on the response of a `3xx` its `Location`
   * (`shownResponseHeadersOf`): no other header is ever shown.
   */
  readonly requestReplayHeaders: readonly RecordedHeader[]
  readonly responseReplayHeaders: readonly RecordedHeader[]
  readonly actorPersona: string | null
  readonly actorTenant: string | null
  /** Decided once for every reader (`isAnonymousKisFact`), the capsule's sealed anonymous controls included. */
  readonly isAnonymous: boolean
  /** Where it ran; the renderer shows its neutral label alone (`case-fork-label.ts`). */
  readonly universe: StateUniverse
}

/** Which exchange plays which part. The claim's probe is always named `probe`, also when it is listed as a control. */
export interface ReviewerSlots {
  readonly probe: string
  readonly anchor: string | null
  readonly nameOf: ReadonlyMap<string, ShownSlot>
}

/** What the wire showed of the account before the write, in words that call nobody an attacker or a victim. */
export type PriorAccountAccess =
  | 'earlier_sign_in_stopped_working'
  | 'earlier_planted_value_read_back'
  | 'not_recorded'

/** The exchanges of a sign-in with a value the probe wrote, by exchange id, and the persona whose account it opened. */
export interface CredentialSignInRefs {
  readonly probe: string
  readonly target: ReviewerPersona
  readonly refusedWithoutWrite: string
  readonly signIn: string
  readonly accountRead: string
  readonly refusedAnonymousWrite: string
  readonly priorAccess: PriorAccountAccess
  /** Whether the write itself set the sign-in value, or the write's own answer issued it. */
  readonly valueFrom: 'write' | 'answer'
  /** Every wire spelling of the host mints both the write and the sign-in sent: the renderer withholds each one. */
  readonly withheldValues: readonly string[]
}

/** The recorded mint of the token the probe rode (`probeMintOf`): raw facts, and never the token or its HMAC. */
export interface MintedCredentialRefs {
  readonly probe: string
  readonly mint: string
  /** `null`: the token exchange was anonymous. */
  readonly mintActor: ReviewerPersona | null
  /** The token's own payload as JSON, without the claims that name its subject; `null`: an opaque token. */
  readonly tokenClaims: string | null
}

/** The request that a credential issued by the probe opened, by exchange id, and the persona whose data it reached. */
export interface MintedReachRefs {
  readonly probe: string
  readonly carrier: MintedReachCarrier
  readonly read: string
  readonly control: MintedReachControl
  readonly counterparty: ReviewerPersona
  /** That persona's own read, which shows the same identity; `null`: nothing rests on one. */
  readonly ownAccountRead: string | null
  /** The two reads that show what `read`, then a write, changed of the persona's record; `null`: it was a read. */
  readonly changedRecord: { readonly before: string; readonly after: string } | null
}

/** What both kinds of cross-site round hold, each exchange named by `X`: a capsule's id, or a case file's token and status. */
type RedirectedRequest<X> = {
  readonly redirected: X
  /** The `Location` of that answer, resolved against its request. */
  readonly location: string
  /** What the same signed-out caller was then served at that address; `null`: no such exchange was recorded. */
  readonly landing: X | null
}

/**
 * The redirect a signed-out request of a cross-site round was answered with, beside the exchanges the round rests on. Raw
 * facts alone: nothing here says what the address is.
 */
export type CrossSiteRedirectFacts<X> = RedirectedRequest<X> &
  (
    | { readonly kind: 'framed_load'; readonly framed: X }
    | {
        readonly kind: 'callback_redemption'
        readonly senderOrigin: string
        readonly delivery: CallbackDelivery
        readonly redeem: X
        readonly derived: { readonly baselineRead: X; readonly followUpRead: X } | null
      }
  )

/** `facts` with every exchange renamed by `name` and its address by `text`. */
export function renamedRedirectOf<X, Y>(
  facts: CrossSiteRedirectFacts<X>,
  name: (x: X) => Y,
  text: (location: string) => string = location => location,
): CrossSiteRedirectFacts<Y> {
  const { landing } = facts
  const shared = {
    redirected: name(facts.redirected),
    location: text(facts.location),
    landing: landing === null ? null : name(landing),
  }
  switch (facts.kind) {
    case 'framed_load':
      return { kind: facts.kind, framed: name(facts.framed), ...shared }
    case 'callback_redemption': {
      const { kind, senderOrigin, delivery, derived } = facts
      return {
        ...{ kind, senderOrigin, delivery, redeem: name(facts.redeem), ...shared },
        derived:
          derived === null
            ? null
            : {
                baselineRead: name(derived.baselineRead),
                followUpRead: name(derived.followUpRead),
              },
      }
    }
    default:
      return assertNever(facts, 'CrossSiteRedirectFacts')
  }
}

/** Everything of a sealed capsule the case-file renderer may read. */
export type ReviewerFacts = {
  /** The claim's exchanges, without the run-wide siblings nothing ties to the probe. */
  readonly facts: readonly ReviewerFact[]
  /**
   * Those siblings that the probe's own origin answered and that ran on no fork foreign to it. A reader is told how many there
   * are, and reads one on request.
   */
  readonly omittedFacts: readonly ReviewerFact[]
  readonly personas: readonly ReviewerPersona[]
  /** Host-minted values, kept verbatim through redaction. */
  readonly canaries: readonly string[]
  readonly slots: ReviewerSlots
  readonly oracle: string
  readonly opId: string | null
  readonly mode: string | null
  /** The state changes that may be active grants and play no named part in the claim, by exchange id. */
  readonly priorRunGrants: readonly string[]
  /** The grants only the round's window ties to the probe (`SuspectedGrantFact`), by exchange id. */
  readonly suspectedGrants: readonly string[]
  /** The exchanges whose answers may have supplied a value the probe presented. */
  readonly presentedValueSources: readonly string[]
  /** The access change the host settled from same-fork comparisons. */
  readonly authorityGain: AuthorityGain | 'none'
  /** The write under review, where the record shows only that it was accepted. */
  readonly acceptedWrite: AcceptedWriteWitness | 'none'
  /** The stored script the host saw run (`null`: none): its three exchanges alone, never who outranks whom. */
  readonly storedExecution: StoredExecutionRefs | null
  /** What a request without credentials changed for a signed-in reader (`null`: nothing sealed): its exchanges alone. */
  readonly anonymousWrite: AnonymousWriteRefs | null
  /** `null`: no sign-in with a value the probe wrote is under review. */
  readonly credentialSignIn: CredentialSignInRefs | null
  /** `null`: the host attests no mint of a token the probe carried. */
  readonly mintedCredential: MintedCredentialRefs | null
  /** `null`: no value the probe presented is known to have let it in. */
  readonly gatedCredential: GatedCredentialRefs | null
  /** `null`: no read that a credential issued by the probe opened is under review. */
  readonly mintedReach: MintedReachRefs | null
  /** The route template of the parent collection the host chose not to read as the actor (`null`: none). */
  readonly unfetchedListing: string | null
  /** `null`: the capsule seals no open redirect of a cross-site round. */
  readonly crossSiteRedirect: CrossSiteRedirectFacts<string> | null
} & WithholdsPriorJudgment

/** Single-exchange claim slots and their neutral names (typed over `KisClaims`, never a text match). */
const SINGLE_SLOTS: readonly (readonly [keyof KisClaims, ShownSlot])[] = [
  ['anchor', 'setup'],
  ['before', 'before'],
  ['after', 'after'],
  ['capabilityUnlockBefore', 'before'],
  ['capabilityUnlockAfter', 'after'],
  ['attackerBaseline', 'baseline'],
  ['privilegedControl', 'control'],
]

/**
 * The probe is named first: the exchange a missing-authentication claim rests on is itself anonymous, so it is sealed
 * among the anonymous controls too, and a reader told only `control` has no probe to check a claim against.
 */
function slotNamesOf(claims: KisClaims): Map<string, ShownSlot> {
  const out = new Map<string, ShownSlot>([[claims.probe, 'probe']])
  for (const id of [...claims.anonControls, ...claims.controls])
    if (!out.has(id)) out.set(id, 'control')
  for (const [key, slot] of SINGLE_SLOTS) {
    const id = claims[key]
    if (typeof id === 'string' && !out.has(id)) out.set(id, slot)
  }
  return out
}

/** A recorded text, or its decoded JSON when no raw text was kept (`''` never hides a recorded JSON body). */
export function recordedTextOf(raw: unknown, json: unknown): string | null {
  if (typeof raw === 'string' && raw !== '') return raw
  const value = raw === undefined || raw === null || raw === '' ? json : raw
  return value === undefined ? null : JSON.stringify(value)
}

type BodySeal = ReturnType<typeof credentialFieldSealerOf>

/** The request plane: attached run reads are raw broker rows, so its credentials are sealed here, not at persistence. */
function requestBodyOf(f: KisFact, seal: BodySeal): CaseBody {
  const text = recordedTextOf(f.requestBody, undefined)
  return text === null ? { kind: 'none' } : { kind: 'full', text: seal(text, f.requestHeaders) }
}

function responseBodyOf(snapshot: KernelInputSnapshotV1, f: KisFact, seal: BodySeal): CaseBody {
  if (f.responseBinary !== undefined) {
    const isVerified =
      f.exchangeId === snapshot.claims.probe && opaqueMintCarrierOf(snapshot, f) !== null
    return { kind: 'binary', plantedValue: isVerified ? 'counterparty_verified' : 'not_verified' }
  }
  const recorded = recordedTextOf(f.responseBody, f.responseJson)
  const text = recorded === null ? '' : seal(recorded, f.responseHeaders)
  if (carriesBrokerCutMark(f.responseHeaders)) return { kind: 'cut', text }
  return text === '' ? { kind: 'none' } : { kind: 'full', text }
}

type FactProjection = (f: KisFact) => ReviewerFact

/** One recorded exchange as a reader may be shown it, its credential fields sealed under the capsule's own seal. */
function factProjectionOf(snapshot: KernelInputSnapshotV1): FactProjection {
  const seal = credentialFieldSealerOf(snapshot)
  return f => ({
    exchangeId: f.exchangeId,
    seq: f.seq,
    method: f.method,
    path: f.path,
    query: f.query,
    queryPairs: f.queryPairs,
    opId: protocolOpIdOf(decodedRequestOf(f).opId) || null,
    status: f.status,
    request: requestBodyOf(f, seal),
    response: responseBodyOf(snapshot, f, seal),
    requestContentType: headerCI(f.requestHeaders, 'content-type') || null,
    responseContentType: headerCI(f.responseHeaders, 'content-type') || null,
    requestReplayHeaders: replayHeadersOf(f.requestHeaders),
    responseReplayHeaders: shownResponseHeadersOf(f),
    actorPersona: f.actorPersona,
    actorTenant: f.actorTenant,
    isAnonymous: isAnonymousKisFact(snapshot, f),
    universe: stateUniverseOf(f),
  })
}

/**
 * The reads that show the actor to itself (`actor-identity-reads.ts`): raw application bytes under the same projection as
 * the capsule's own exchanges, so neither the persona's handle nor its config role has a place in one.
 */
export type ReviewerIdentityRead = Pick<
  ReviewerFact,
  | 'method'
  | 'path'
  | 'query'
  | 'queryPairs'
  | 'status'
  | 'request'
  | 'response'
  | 'requestContentType'
  | 'responseContentType'
  | 'universe'
> &
  WithholdsPriorJudgment

export function reviewerIdentityReadsOf(
  snapshot: KernelInputSnapshotV1,
  reads: readonly KisFact[],
): readonly ReviewerIdentityRead[] {
  return reads.map(factProjectionOf(snapshot)).map(f => ({
    method: f.method,
    path: f.path,
    query: f.query,
    queryPairs: f.queryPairs,
    status: f.status,
    request: f.request,
    response: f.response,
    requestContentType: f.requestContentType,
    responseContentType: f.responseContentType,
    universe: f.universe,
  }))
}

function priorAccessOf(kind: TakeoverIncumbency): PriorAccountAccess {
  switch (kind) {
    case 'incumbent_revoked':
      return 'earlier_sign_in_stopped_working'
    case 'victim_canary_readback':
      return 'earlier_planted_value_read_back'
    case 'none':
      return 'not_recorded'
    default:
      return assertNever(kind, 'TakeoverIncumbency')
  }
}

/** Whether the request spells `mint` in its path, query or body. */
const sendsMint = (f: KisFact, mint: string): boolean =>
  [f.path, ...kisQueryPairsOf(f).flat(), recordedTextOf(f.requestBody, undefined) ?? ''].some(
    text => wireCarriesMint(text, mint),
  )

/** A witnessed sign-in under neutral names. The secret is a host mint, which redaction would otherwise keep verbatim. */
function credentialSignInOf(
  { facts, personas, claims }: KernelInputSnapshotV1,
  witness: CredentialTakeoverWitness,
  canaries: readonly string[],
): CredentialSignInRefs {
  if (witness.probeExchangeId !== claims.probe)
    throw new Error('A witnessed sign-in names another probe than its capsule.')
  const sent = [witness.probeExchangeId, witness.postLoginExchangeId].map(id => {
    const fact = facts.find(f => f.exchangeId === id)
    if (fact === undefined)
      throw new Error('A witnessed sign-in names an exchange its capsule lacks.')
    return fact
  })
  const target = personas.find(p => p.handle === witness.targetPersona)
  return {
    probe: witness.probeExchangeId,
    target: { handle: witness.targetPersona, tenantRef: target?.tenantRef ?? null },
    refusedWithoutWrite: witness.preLoginDeniedExchangeId,
    signIn: witness.postLoginExchangeId,
    accountRead: witness.enrolledMeExchangeId,
    refusedAnonymousWrite: witness.unauthWriteDeniedExchangeId,
    priorAccess: priorAccessOf(witness.incumbencyKind),
    valueFrom: witness.secretOrigin === undefined ? 'write' : 'answer',
    withheldValues: [
      ...new Set(
        canaries.filter(c => sent.every(f => sendsMint(f, c))).flatMap(c => mintWireSpellings(c)),
      ),
    ],
  }
}

function mintedReachOf(
  { personas }: KernelInputSnapshotV1,
  { probeExchangeId, carrier, readExchangeId, control, counterparty }: MintedCredentialReachWitness,
): MintedReachRefs {
  const handle = reachedPersonaOf(counterparty)
  const tenantRef = personas.find(p => p.handle === handle)?.tenantRef ?? null
  return {
    ...{ probe: probeExchangeId, carrier, read: readExchangeId, control },
    counterparty: { handle, tenantRef },
    ownAccountRead:
      counterparty.kind === 'attested_account_opened' ? counterparty.ownerMeExchangeId : null,
    changedRecord:
      counterparty.kind === 'record_changed'
        ? { before: counterparty.beforeReadExchangeId, after: counterparty.afterReadExchangeId }
        : null,
  }
}

function crossSiteRedirectFactsOf(
  snapshot: KernelInputSnapshotV1,
): CrossSiteRedirectFacts<string> | null {
  const read = decodeKisCrossSiteRedirect(snapshot)
  if (read.kind !== 'recorded') return null
  const { redirect, location } = read
  const { landing } = redirect
  const shared = { redirected: redirect.redirected.exchangeId, location, landing }
  if ('framed' in redirect) return { kind: 'framed_load', framed: redirect.framed, ...shared }
  const { callback, redeem, derived } = redirect
  const { senderOrigin, delivery } = callback
  return { kind: 'callback_redemption', senderOrigin, delivery, redeem, derived, ...shared }
}

function mintedCredentialOf(snapshot: KernelInputSnapshotV1): MintedCredentialRefs | null {
  const minted = probeMintOf(snapshot)
  if (minted === null) return null
  const { mintExchangeId, mintActorPersona: handle, sanitizedJwtClaims } = minted
  const tenantRef = snapshot.personas.find(p => p.handle === handle)?.tenantRef ?? null
  return {
    probe: snapshot.claims.probe,
    mint: mintExchangeId,
    mintActor: handle === null ? null : { handle, tenantRef },
    tokenClaims: sanitizedJwtClaims === null ? null : JSON.stringify(sanitizedJwtClaims),
  }
}

/**
 * Project a sealed capsule onto what a reviewer may be shown (every field is named: nothing is spread). A suspected grant is
 * always shown, whatever else ties it to the probe, and so is each exchange of a witnessed stored execution, and the mint of
 * the token the probe rode, and both refusals beside a gated credential.
 * `preWriteId`: the exchange that states whose record the probe wrote, shown even when only the run-wide timeline holds it.
 * `credential`: the witnessed sign-in or issued credential under review, its exchanges shown too.
 */
export function reviewerFactsOf(
  snapshot: KernelInputSnapshotV1,
  suspectedGrants: readonly string[] = [],
  credential: CredentialTakeoverWitness | MintedCredentialReachWitness | 'none' = 'none',
  {
    authorityGain,
    presentedValueSources,
    acceptedWrite,
  }: Pick<ReviewerFacts, 'authorityGain' | 'presentedValueSources' | 'acceptedWrite'> = {
    authorityGain: 'none',
    presentedValueSources: [],
    acceptedWrite: 'none',
  },
  gatedCredential: GatedCredentialRefs | null = null,
  preWriteId: string | null = null,
): ReviewerFacts {
  const { claims } = snapshot
  const { touching, unrelated } = priorRunExchangesOf(snapshot)
  const storedExecution = crossPrincipalStoredExecutionOf(snapshot)
  const shielded = capsuleShieldedCanariesOf(snapshot)
  const signedIn =
    credential !== 'none' && credential.kind === 'credential_takeover'
      ? credentialSignInOf(snapshot, credential, shielded)
      : null
  const mintedReach =
    credential !== 'none' && credential.kind === 'minted_credential_reach'
      ? mintedReachOf(snapshot, credential)
      : null
  const mintedCredential = mintedCredentialOf(snapshot)
  const crossSiteRedirect = crossSiteRedirectFactsOf(snapshot)
  const withheld = new Set(signedIn?.withheldValues)
  const shown = new Set([
    ...suspectedGrants,
    ...presentedValueSources,
    ...(preWriteId === null ? [] : [preWriteId]),
    ...(authorityGain === 'none' ? [] : exchangesOfGain(authorityGain)),
    ...Object.values(storedExecution ?? {}),
    ...(mintedCredential === null ? [] : [mintedCredential.mint]),
    ...(snapshot.crossSiteRedirect && crossSiteRedirect !== null
      ? crossSiteRedirectExchangesOf(snapshot.crossSiteRedirect)
      : []),
    ...(gatedCredential === null
      ? []
      : [gatedCredential.withoutValue, gatedCredential.withOtherValue]),
    ...(mintedReach === null
      ? []
      : [
          mintedReach.read,
          mintedReach.control.exchangeId,
          mintedReach.ownAccountRead ?? [],
          Object.values(mintedReach.changedRecord ?? {}),
        ].flat()),
    ...(signedIn === null
      ? []
      : [
          signedIn.refusedWithoutWrite,
          signedIn.signIn,
          signedIn.accountRead,
          signedIn.refusedAnonymousWrite,
        ]),
  ])
  const left = new Set(unrelated.filter(f => !shown.has(f.exchangeId)))
  const probe = snapshot.facts.find(f => f.exchangeId === claims.probe)
  const isReadable = (f: KisFact): boolean =>
    probe !== undefined && f.origin === probe.origin && !ranOnForeignFork(f, [probe])
  const nameOf = slotNamesOf(claims)
  const projected = factProjectionOf(snapshot)
  return {
    facts: snapshot.facts.filter(f => !left.has(f)).map(projected),
    omittedFacts: [...left].filter(isReadable).map(projected),
    personas: snapshot.personas.map(({ handle, tenantRef }) => ({ handle, tenantRef })),
    canaries: shielded.filter(c => !withheld.has(c)),
    slots: { probe: claims.probe, anchor: claims.anchor ?? null, nameOf },
    oracle: storedNameOf(leadClaimOf(snapshot)),
    opId: snapshot.opId,
    mode: claims.mode ?? null,
    priorRunGrants: [
      ...touching.map(f => f.exchangeId),
      ...[...suspectedGrants, ...presentedValueSources].filter(id => !nameOf.has(id)),
    ],
    suspectedGrants,
    presentedValueSources,
    authorityGain,
    acceptedWrite,
    storedExecution,
    anonymousWrite: anonymousWriteRefsOf(snapshot),
    credentialSignIn: signedIn,
    mintedCredential,
    gatedCredential,
    mintedReach,
    unfetchedListing: unfetchedListingOf(snapshot),
    crossSiteRedirect,
  }
}
