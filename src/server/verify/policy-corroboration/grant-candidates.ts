/**
 * The sealed exchanges of a round that may have granted the probe's actor something before the probe
 * (`state-pollution.ts` scopes them to the state the round read, and weighs them).
 */
import { isDeepStrictEqual } from 'node:util'
import { REDACTED } from '../../../secret-redaction.ts'
import { hasShareOrGrantInput, isTransportHeaderKey } from '../../kernel/fact-graph/predicates.ts'
import type { FactExchange } from '../../kernel/fact-graph/types.ts'
import { isEffectiveGrant } from '../../kernel/support/share-grant-visibility.ts'
import {
  credentialHeaderEntries,
  hasNoCredential,
} from '../../kernel/support/request-credentials.ts'
import { inertSuccess, isGrantRouteWord } from '../../kernel/support/tenancy-third-party-reach.ts'
import {
  BOOLEAN_LIKE_FALSE,
  BOOLEAN_LIKE_TRUE,
  isMethodOverridden,
  isOpenGrantSegment,
  publicishScalar,
  safeReadGrantVerb,
  splitKeyTokens,
  visibilityKeyPolarity,
} from '../../kernel/support/tenancy-visibility-helpers.ts'
import { headerCI } from '../../core/http/header-read.ts'
import { mayTargetAction } from '../../core/http/action-method.ts'
import { isSafeMethod } from '../../core/http/method-semantics.ts'
import { canonicalLeadOperationKey } from '../../core/url/lead-operation-key.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { parseJsonSafe } from '../../protocol/json-path-helpers.ts'
import {
  exchangeIsPostRedirectGet,
  foldOutcome,
  foldStatus,
  outcomeIsOk,
  returnToRedirectResidue,
} from '../../protocol/wire-outcome.ts'
import type { ScalarLeaf } from '../coding-prove/support/json-leaves.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { isKisCredentialKey } from '../replay/kis-credential-slot-seal.ts'
import { isActorlessKisFact, kisQueryPairsOf } from '../replay/kis-capsule-arms.ts'
import { authorityGrantReaderOf } from './authority-grant.ts'
import type { DeclaredRouteReader } from './declared-route-words.ts'
import { argumentReadingsOf } from './exact-object-args.ts'
import { beneficiaryReaderOf } from './grant-beneficiary.ts'
import {
  handedNothingTo,
  handedValuesOf,
  isIncomparable,
  NO_OWN_STATE,
  ownStateReaderOf,
  ranOnForeignFork,
  type OwnStateReader,
} from './fork-universe-scope.ts'
import { readsAsIssued } from './issued-capability.ts'
import { probeMintOf } from './minted-credential.ts'
import { perFact } from './per-fact-memo.ts'
import { surelyBefore } from './recorded-window.ts'
import {
  isGrantKey,
  isHostFlagged,
  isRecordAddressing,
  isRecordIdLeaf,
  isRevocationReceipt,
  madeRecord,
  mayRedeemBy,
  sealedFactOf,
  segmentsNamedBy,
  sentLeavesOf,
} from './record-id-handover.ts'
import {
  handsOverCapability,
  safeReadHandoverOf,
  type SafeReadHandover,
} from './safe-read-handover.ts'
import {
  claimReferencedIds,
  isAnonymousKisFact,
  isSameOperation,
  decodedRequestOf,
  namesProbedObject,
  objectArgsOf,
  principalOf,
  responseLeavesOf,
  probeReachOf,
} from './wire-facts.ts'

/** `f` is a share or an effective grant, or the host cannot tell (fail closed). */
export function isGrantOnWire(f: KisFact): boolean {
  if (isHostFlagged(f)) return true
  const sealed = sealedFactOf(f)
  return sealed === undefined || isEffectiveGrant(sealed, f.isShareOrGrantMutation)
}

/** The route of `read` spells a grant verb: a word, which alone shows no change. */
const namesGrantRoute = (read: KisFact, sealed: FactExchange): boolean =>
  safeReadGrantVerb(sealed, read.path.split('?', 1)[0] ?? '')

/** What `read` carries of a grant: nothing, a grant name beside plain words (`?share=true`), or one beside an issued value. */
type GrantInput = 'none' | 'named' | 'names_issued_value'

/** Every query pair recorded for `f`, on its path or beside it. */
const queriedPairsOf = (f: KisFact): (readonly [string, string])[] => [
  ...new URLSearchParams(f.path.split('?', 2)[1] ?? ''),
  ...kisQueryPairsOf(f),
]

/**
 * A share input in the query, or a grant name on a query parameter or on a header the probe did not send alike. An id, a
 * cursor or a request id is none, whatever its value looks like. A share input counts by every value of its query, and a
 * credential on a grant route (`/invite/accept?token=`) is an issued value, sealed or not, unless the probe's query carries
 * the same one (`?access_token=`): the read then conferred nothing by it. A redacted value equals none (fail closed).
 */
function grantInputOf(read: KisFact, sealed: FactExchange, probe: KisFact): GrantInput {
  const sharesByQuery = hasShareOrGrantInput({ pathAndQuery: sealed.pathAndQuery })
  const [route = ''] = read.path.split('?', 1)
  const sent = new Set(
    Object.entries(probe.requestHeaders ?? {}).map(([k, v]) => `${k.toLowerCase()}: ${v}`),
  )
  const headers = Object.entries(read.requestHeaders ?? {}).filter(
    ([k, v]) => !isTransportHeaderKey(k) && !sent.has(`${k.toLowerCase()}: ${v}`),
  )
  const queried = queriedPairsOf(read)
  const named = [
    ...queried.filter(([name]) => sharesByQuery || isOpenGrantSegment(name)),
    ...headers.filter(([name]) => isOpenGrantSegment(name)),
  ]
  const probed = queriedPairsOf(probe)
  const isSentByProbe = (name: string, value: string): boolean =>
    !isIncomparable(value) && probed.some(([k, v]) => k === name && v === value)
  const credentials = isOpenGrantSegment(route)
    ? queried.filter(([name, value]) => isKisCredentialKey(name) && !isSentByProbe(name, value))
    : []
  const isIssued = (value: string): boolean =>
    value.includes(REDACTED) || readsAsIssued(value.toLowerCase())
  if ([...named, ...credentials].some(([, value]) => isIssued(String(value))))
    return 'names_issued_value'
  return sharesByQuery || named.length > 0 ? 'named' : 'none'
}

/** One persona sent both, or nobody signed in sent either: an anonymous fact is sealed under no persona or a reserved one. */
const sharesSender = (snapshot: KernelInputSnapshotV1, a: KisFact, b: KisFact): boolean =>
  a.actorPersona === b.actorPersona ||
  (isAnonymousKisFact(snapshot, a) && isAnonymousKisFact(snapshot, b))

/** The round a safe read is judged in. */
interface ReadRound {
  readonly snapshot: KernelInputSnapshotV1
  readonly probe: KisFact
  readonly facts: readonly KisFact[]
  readonly routes: DeclaredRouteReader
  /** `a` provably completed before `b` was sent. */
  readonly isBefore: (a: KisFact, b: KisFact) => boolean
}

/** The round of `probe`, and which exchanges are its own: a run-wide sibling no claim cites has no place in its order. */
function readRoundOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  routes: DeclaredRouteReader,
): ReadRound & { readonly inRound: (f: KisFact) => boolean } {
  const { claims, facts } = snapshot
  const cited = claimReferencedIds(snapshot)
  const runWide = new Set((claims.priorRunGrants ?? []).filter(id => !cited.has(id)))
  const inRound = (f: KisFact): boolean => !runWide.has(f.exchangeId)
  const isBefore = (a: KisFact, b: KisFact): boolean => surelyBefore(a, b, inRound(a) && inRound(b))
  return { snapshot, probe, facts, routes, isBefore, inRound }
}

/**
 * What an answer says of whether its sender was let in. `turned_away`: refused, or the wire does not rule it out (fail closed).
 * `let_in`: served, or a write that answered with a redirect to a page of the app (Post-Redirect-Get), never to a sign-in.
 * `bad_request`: the request itself was at fault. `throttled`: too many were sent.
 */
type Admission = 'let_in' | 'bad_request' | 'throttled' | 'turned_away'

const admissionOf = perFact((f): Admission => {
  if (outcomeIsOk(foldStatus(f.status))) return 'let_in'
  const sealed = sealedFactOf(f)
  if (sealed === undefined) return 'turned_away'
  const outcome = foldOutcome(sealed)
  switch (outcome.kind) {
    case 'ok':
      return 'let_in'
    case 'redirect': {
      const isAccepted =
        !isSafeMethod(f.method) &&
        exchangeIsPostRedirectGet(sealed) &&
        returnToRedirectResidue(sealed) === null
      return isAccepted ? 'let_in' : 'turned_away'
    }
    case 'refused':
      return outcome.refusal === 'validation' ? 'bad_request' : 'turned_away'
    case 'throttled':
      return 'throttled'
    case 'unauthenticated':
    case 'forbidden':
    case 'not_found':
    case 'error':
    case 'ambiguous':
      return 'turned_away'
    default:
      return assertNever(outcome, 'TypedOutcome')
  }
})

/** `f` was not served, and a grant may be why the probe was. A bad request explains itself, unless the probe sent the same. */
const mayAwaitGrant = (snapshot: KernelInputSnapshotV1, f: KisFact, probe: KisFact): boolean => {
  const admission = admissionOf(f)
  switch (admission) {
    case 'let_in':
    case 'throttled':
      return false
    case 'bad_request':
      return isSameRequest(snapshot, f, probe)
    case 'turned_away':
      return true
    default:
      return assertNever(admission, 'Admission')
  }
}

/** The actor's tries of the probed route that were not served for want of authority, as far as the wire tells. */
const unservedTriesOf = ({ snapshot, probe, facts }: ReadRound): readonly KisFact[] =>
  facts.filter(
    f =>
      f !== probe &&
      sharesSender(snapshot, f, probe) &&
      f.origin === probe.origin &&
      f.method.toUpperCase() === probe.method.toUpperCase() &&
      f.path === probe.path &&
      mayAwaitGrant(snapshot, f, probe),
  )

/** The actor was not let in to the probed route (`mayAwaitGrant`), and not provably after `read`: its authority may have moved. */
const mayHaveUnlocked = (read: KisFact, round: ReadRound): boolean =>
  unservedTriesOf(round).some(f => !round.isBefore(read, f))

/** What makes an effective grant (`isGrantOnWire`) one. */
export type GrantSignalKind =
  /** The host flagged it, its answer set a cookie, or it cannot be read. */
  | 'host_or_wire_attested'
  /** Its route, an argument name or an argument value speaks of sharing, of a role or of a public audience. */
  | 'explicit_share_or_public_audience'
  /**
   * Nothing but a visibility stem inside an argument name, beside a plain value (`{"discoveryType":"local"}`). The prose of a
   * record it made (`{"title":"Public roadmap"}`) is no audience.
   */
  | 'lexical_visibility_stem_only'

/** The signal of a write `isGrantOnWire` holds for. Subtractive: whatever the host cannot place is an explicit share. */
const grantSignalOf = perFact((f): GrantSignalKind => {
  const sealed = sealedFactOf(f)
  if (isHostFlagged(f) || sealed === undefined || headerCI(f.responseHeaders, 'set-cookie') !== '')
    return 'host_or_wire_attested'
  const leaves = sentLeavesOf(f)
  if (
    leaves === null ||
    sealed.transport !== 'rest' ||
    isMethodOverridden(sealed) ||
    isGrantRouteWord(sealed, sealed.pathAndQuery.split('?', 1)[0] ?? '') ||
    hasShareOrGrantInput(sealed)
  )
    return 'explicit_share_or_public_audience'
  const isStem = (key: string): boolean => visibilityKeyPolarity(key, undefined) !== null
  const isSwitch = (value: string): boolean =>
    BOOLEAN_LIKE_TRUE.has(value) || BOOLEAN_LIKE_FALSE.has(value)
  const isMade = madeRecord(f)
  // One audience word (`everyone`) is an audience under any name; several words are prose, but not under a stem.
  const isProse = ([keys, value]: ScalarLeaf): boolean =>
    isMade && !keys.some(isStem) && splitKeyTokens(String(value)).length > 1
  const isExplicit = (leaf: ScalarLeaf): boolean => {
    const [keys, value] = leaf
    return (
      keys.some(isGrantKey) ||
      (publicishScalar(value) && !isProse(leaf)) ||
      (keys.some(isStem) && isSwitch(String(value).trim().toLowerCase()))
    )
  }
  // No stem to blame: the kernel read a grant this reading does not see.
  const isByStem = leaves.some(([keys]) => keys.some(isStem)) && !leaves.some(isExplicit)
  return isByStem ? 'lexical_visibility_stem_only' : 'explicit_share_or_public_audience'
})

/** A safe read (RFC 9110 §9.2.1) the host did not flag, with no body and no method override. */
const isPlainSafeRead = (read: KisFact, sealed: FactExchange): boolean =>
  isSafeMethod(read.method) &&
  !isHostFlagged(read) &&
  sealed.isReadOperation &&
  !isMethodOverridden(sealed) &&
  (read.requestBody === undefined || read.requestBody === null || read.requestBody === '')

/** What joins a grant to the probe. Only `tied` may explain the probe by itself; the reviewer weighs a grant any other one holds. */
export type GrantEvidenceTie =
  /** It names the actor or the object, it handed the probe a value, or the wire does not say whom it helped. */
  | 'tied'
  /** Nothing but its place in the round's window. */
  | 'window_position'
  /**
   * The actor's own bare safe read, whose answer handed the probe no capability (`SafeReadHandover`), set it no session and
   * sent the client nowhere.
   */
  | 'inert_safe_read'
  /** The actor's own earlier try of the probed write on another object: it may have changed the actor's own role. */
  | 'earlier_try'
  /** Its words alone make it a grant, and all it shares with the probe is a scope both ran under (`wordTieReaderOf`). */
  | 'shared_scope'
  /** A visibility stem alone makes it a grant, and all it gave the actor is the id of a record it made (`withoutMadeIds`). */
  | 'lexical_word_only'
  /** The actor had read each value of its answer that it sent off the app itself, and no refusal says it opened anything. */
  | 'actor_read_from_wire'
  /** A `DELETE` that only took something away, as far as the wire shows (`isRevocationReceipt`), and lifted no refusal. */
  | 'revocation_receipt'
  /**
   * An earlier step of the actor's own chain: a write of the actor that names the probed object and helped nobody but its
   * target, as far as the wire shows (`GrantBeneficiary`), or, whoever sent it, the mint of the very token the probe rode
   * (`probeMintOf`). Whether that step was allowed is the question.
   */
  | 'same_actor_chain_write'
  /** Somebody else's edit of what the probed user may do, which gave the actor nothing (`GrantBeneficiary`). */
  | 'target_principal_write'
  /** A write to a role that may have given the actor what it probed with, or not: the wire shows neither (`AuthorityReading`). */
  | 'undecided_authority'
  /** A foreign fork's answer showed a hidden value nobody presented (`windowGrantsOf`). */
  | 'unpresented_hidden_value'

/** `window_only`: no recorded fact says the grant helped the probe's actor. */
export function evidenceOfTie(tie: GrantEvidenceTie): 'tied' | 'window_only' {
  switch (tie) {
    case 'tied':
      return 'tied'
    case 'window_position':
    case 'inert_safe_read':
    case 'earlier_try':
    case 'shared_scope':
    case 'lexical_word_only':
    case 'actor_read_from_wire':
    case 'revocation_receipt':
    case 'same_actor_chain_write':
    case 'target_principal_write':
    case 'undecided_authority':
    case 'unpresented_hidden_value':
      return 'window_only'
    default:
      return assertNever(tie, 'GrantEvidenceTie')
  }
}

/** An effective grant the probe may have run under. */
export interface GrantCandidate {
  readonly grant: KisFact
  readonly tie: GrantEvidenceTie
  /** `route_word`: the actor's own safe read, a grant by a verb in its route alone (`namesGrantRoute`). */
  readonly basis: 'wire' | 'route_word'
}

/** The actor sent the probe's own operation before, on whichever object. */
const isSameActorOperation = (snapshot: KernelInputSnapshotV1, f: KisFact, probe: KisFact) =>
  f !== probe &&
  sharesSender(snapshot, f, probe) &&
  f.method.toUpperCase() === probe.method.toUpperCase() &&
  isSameOperation(f, probe, snapshot.opId)

/** `f` is the very request of the probe, sent by the probe's own actor: every argument is the same, host mints aside. */
const isSameRequest = (snapshot: KernelInputSnapshotV1, f: KisFact, probe: KisFact): boolean =>
  isSameActorOperation(snapshot, f, probe) &&
  namesProbedObject(snapshot, f, probe) &&
  namesProbedObject(snapshot, probe, f)

/** The broker recorded the whole credential plane of `probe`, and it carried none: no session reached it. */
function isAttestedBare(probe: KisFact): boolean {
  if (probe.wireAuthCustody?.kind !== 'projected') return false
  const sealed = sealedFactOf(probe)
  return sealed !== undefined && hasNoCredential(sealed)
}

/**
 * The probe may have run under a session `f` set: not on another fork, whose jar is its own, nor when both requests carry
 * the same recorded credential. A credential no header records may have changed (fail closed).
 */
function mayHaveSetCredentialOf(f: KisFact, probe: KisFact): boolean {
  if (headerCI(f.responseHeaders, 'set-cookie') === '' || ranOnForeignFork(f, [probe])) return false
  const [before, after] = [f, probe].map(x => {
    const sealed = sealedFactOf(x)
    return sealed === undefined ? [] : credentialHeaderEntries(sealed)
  })
  const isRecorded = before!.length > 0 && before!.every(([, v]) => !v.includes(REDACTED))
  return !isRecorded || !isDeepStrictEqual(before, after)
}

/**
 * The answer of `read` conferred nothing on the wire: inert (`inertSuccess`), a cookie it set aside when the probe provably
 * ran under the credentials `read` itself sent (a rolling session). A redirect is never inert, nor a cookie of another fork.
 */
function isInertAnswer(read: KisFact, sealed: FactExchange, probe: KisFact): boolean {
  if (inertSuccess(sealed)) return true
  if (ranOnForeignFork(read, [probe]) || mayHaveSetCredentialOf(read, probe)) return false
  const kept = Object.entries(sealed.responseHeaders).filter(
    ([name]) => name.toLowerCase() !== 'set-cookie',
  )
  return inertSuccess({ ...sealed, responseHeaders: Object.fromEntries(kept) })
}

/** What a bare read carried of a grant leaves it inert. A listing that handed the probe an id must have carried nothing. */
function isInertInput(handover: SafeReadHandover, input: GrantInput): boolean {
  switch (handover.kind) {
    case 'none':
    case 'form_or_non_capability':
      return input !== 'names_issued_value'
    case 'inert_listing_record_ids':
      return input === 'none'
    case 'issued_capability_handover':
      return false
    default:
      return assertNever(handover, 'SafeReadHandover')
  }
}

/**
 * The sealed exchanges behind `SEALED_GRANT_BEFORE_PROBE`: each is an effective grant (the kernel's own `isEffectiveGrant`) that is
 * not provably sent after the probe and either names the probe actor, names the probed object, or landed inside the
 * round's window (not provably before its anchor). The claim's own arms are no grant to the actor, and a control replays
 * the probed operation, so it counts only when it names the actor. A run-wide sibling has no window: it must touch. A
 * safe-method read (RFC 9110 §9.2.1) changes nothing for anyone but its own sender (a redeemed link): another
 * principal's `GET` / `HEAD` is no grant, whatever its route or body names, unless the host flagged it as one.
 * The actor's own is one only on wire evidence that it conferred something, or by a grant verb in its route. A bare one
 * whose answer is inert (`inert_safe_read`), a form page the probe submits included, is tied to the probe only when it
 * presented an issued value under a grant name, or when the probed request was refused before it (`mayHaveUnlocked`); else
 * the reviewer weighs it.
 *
 * An earlier try of the probe's own request (`isSameRequest`) is the claimed act itself, never a grant that explains it,
 * unless somebody else's grant may have come before that try. An earlier try on another object may have changed the
 * actor's own role, so the reviewer weighs it (`earlier_try`), unless it handed the probe a value or a session, or the
 * probed request was refused before it: then it is tied.
 * A write that names the probed object by nothing but a scope both ran under (`shared_scope`) is weighed by the reviewer too,
 * as are `lexical_word_only`, `actor_read_from_wire` and `revocation_receipt` (`wordTieReaderOf` decides all four).
 * Whatever universe each one ran on: `windowGrantsOf` scopes them to the round's own reads.
 */
export function grantCandidatesOf(
  snapshot: KernelInputSnapshotV1,
  routes: DeclaredRouteReader,
  /** `a` is on the run's own record before `b` (`RunAuthority.recordedBefore`). */
  recordedBefore: (a: KisFact, b: KisFact) => boolean,
  /** What the state of a read had itself shown before it (`ownStateReaderOf`). */
  isKnown: OwnStateReader,
): GrantCandidate[] {
  const { claims, facts } = snapshot
  const probe = facts.find(f => f.exchangeId === claims.probe)
  // An actorless round's writes are its own arms: with no probe actor recorded, none is a grant to it.
  if (probe === undefined || isActorlessKisFact(probe)) return []
  const arms = new Set([claims.probe, claims.anchor, claims.before, claims.after])
  const controls = new Set([claims.privilegedControl, ...claims.controls])
  const openId = claims.anchor ?? claims.before ?? claims.privilegedControl
  const open = facts.find(f => f.exchangeId === openId)
  const reach = probeReachOf(snapshot, probe)
  const round = readRoundOf(snapshot, probe, routes)
  const { inRound, isBefore } = round
  const wordTieOf = wordTieReaderOf(snapshot, routes)
  const authorityOf = authorityGrantReaderOf(snapshot, probe, round)
  const candidateOf = (f: KisFact): GrantCandidate | null => {
    if (arms.has(f.exchangeId)) return null
    if (isBefore(probe, f)) return null
    const mayGrant = !isSafeMethod(f.method) || f.isShareOrGrantMutation === true
    if (!mayGrant && f.actorPersona !== probe.actorPersona) return null
    const sealed = sealedFactOf(f)
    if (sealed === undefined || !isEffectiveGrant(sealed, f.isShareOrGrantMutation)) return null
    const handover = isPlainSafeRead(f, sealed)
      ? safeReadHandoverOf(f, probe, routes, isKnown)
      : null
    const isBare = handover !== null && !handsOverCapability(handover)
    const grantInput = isBare ? grantInputOf(f, sealed, probe) : 'none'
    // A form page that handed the probe a value is never dropped as mere navigation: the reviewer is shown it.
    const isNavigation = handover?.kind === 'none' && grantInput === 'none'
    const isInertRead = isBare && isInertAnswer(f, sealed, probe)
    const isInert = isInertRead && isInertInput(handover, grantInput)
    const isUnlocking = mayHaveUnlocked(f, round)
    const isOnWire = mayGrant || isHostFlagged(f) || !isNavigation || !isInertRead
    if (!isOnWire && !isUnlocking && !namesGrantRoute(f, sealed)) return null
    const basis = isOnWire || isUnlocking ? 'wire' : 'route_word'
    const tie = isInert && !isUnlocking ? 'inert_safe_read' : 'tied'
    if (reach.actor(f)) {
      const own = tie === 'tied' ? wordTieOf(f) : tie
      const isWeighed = own === 'revocation_receipt' || own === 'same_actor_chain_write'
      return { grant: f, tie: isWeighed ? own : tie, basis }
    }
    // It changed what the actor's role allows wherever it stands: neither the round's anchor nor its place as a control clears it.
    const authority = authorityOf(f)
    if (authority === 'explains_probe') return { grant: f, tie: 'tied', basis }
    // What no other rule holds against the probe is dropped, but for a write nobody can tell the meaning of.
    const unheld: GrantCandidate | null =
      authority === 'undecided' ? { grant: f, tie: 'undecided_authority', basis } : null
    if (controls.has(f.exchangeId)) return unheld
    if (reach.object(f)) return { grant: f, tie: tie === 'tied' ? wordTieOf(f) : tie, basis }
    if (!inRound(f) || (open !== undefined && isBefore(f, open))) return unheld
    // Whatever opened the request to an anonymous caller opened it to everybody, so it need not name the caller.
    const isUntied =
      !sharesSender(snapshot, f, probe) &&
      !(isUnlocking && isAnonymousKisFact(snapshot, probe)) &&
      handedNothingTo(f, probe, routes, NO_OWN_STATE)
    if (isUntied) return { grant: f, tie: 'window_position', basis }
    return { grant: f, tie: tie === 'tied' ? wordTieOf(f) : tie, basis }
  }
  const candidates = facts.flatMap(f => candidateOf(f) ?? [])
  const isEarlier = (f: KisFact): boolean => isBefore(f, probe) || recordedBefore(f, probe)
  const isEarlierTry = (f: KisFact): boolean => isSameRequest(snapshot, f, probe) && isEarlier(f)
  // An undecided write is weighed by itself: it never makes the actor's own tries count against it.
  const others = candidates.flatMap(({ grant, tie }) =>
    tie === 'undecided_authority' || isEarlierTry(grant) ? [] : [grant],
  )
  const mayFollowGrant = (f: KisFact): boolean =>
    others.some(
      g =>
        g.actorPersona !== probe.actorPersona &&
        !isBefore(f, g) &&
        !recordedBefore(f, g) &&
        !ranOnForeignFork(g, [f]),
    )
  // A safe read is judged by what it carried and answered alone (`inert_safe_read`).
  const isEarlierTryElsewhere = (f: KisFact): boolean =>
    !isSafeMethod(f.method) &&
    isSameActorOperation(snapshot, f, probe) &&
    isEarlier(f) &&
    !mayHaveUnlocked(f, round) &&
    handedNothingTo(f, probe, routes, NO_OWN_STATE) &&
    !mayHaveSetCredentialOf(f, probe) &&
    !mayFollowGrant(f)
  return candidates.flatMap(candidate => {
    const { grant, tie } = candidate
    if (isEarlierTry(grant)) return mayFollowGrant(grant) ? [candidate] : []
    if (tie !== 'tied' || !isEarlierTryElsewhere(grant)) return [candidate]
    return [{ ...candidate, tie: 'earlier_try' }]
  })
}

/**
 * The path of the REST write `f` addresses the probed resource, one beneath it, or (`PUT`, `PATCH`, `DELETE`: a write to the
 * record its path names) one that holds it.
 */
function writesOnProbedPath(f: KisFact, probe: KisFact): boolean {
  if (f.origin !== probe.origin || decodedRequestOf(f).transport !== 'rest') return false
  const [written, probed] = [segmentsNamedBy(f), segmentsNamedBy(probe)]
  const holds = (outer: readonly string[], inner: readonly string[]): boolean =>
    outer.every((seg, i) => seg === inner[i])
  return holds(probed, written) || (!mayTargetAction(f.method) && holds(written, probed))
}

/**
 * `f` names a path segment of the probe that the host cannot tell from a route word (a slug, a short id), which `probeReachOf`
 * therefore never reads: past the words both paths open with, or as a value it sent or was answered.
 */
function namesProbedSegment(f: KisFact, probe: KisFact): boolean {
  const [written, probed] = [segmentsNamedBy(f), segmentsNamedBy(probe)]
  const folded = canonicalLeadOperationKey(probe.method, probe.path).split('/').filter(Boolean)
  const words = probed.filter((_, i) => folded.at(i - probed.length) !== ':id')
  const parting = written.findIndex((seg, i) => seg !== probed[i])
  const answer = responseLeavesOf(f)
  const answered = answer.kind === 'json' || answer.kind === 'markup' ? answer.leaves.values() : []
  const args = objectArgsOf(f, decodedRequestOf(f))
  const readings = args === null ? null : argumentReadingsOf(args)
  // A request that cannot be read whole may name it (fail closed).
  if (readings === null) return true
  const sent = [...readings.values()].flat().map(v => v.trim().toLowerCase())
  const named = new Set([...(parting < 0 ? [] : written.slice(parting)), ...sent, ...answered])
  return words.some(word => named.has(word))
}

/**
 * `f` as if its answer never gave the id of a record it made, when `f` is a grant by a visibility stem alone
 * (`POST /selectors {"discoveryType":"local"}` answers `sel-1`). To address a record by its id redeems nothing. An answer under
 * a grant name, and an id one of `requests` sent in a header, on a grant route or under a grant or credential name, stay.
 */
function withoutMadeIds(f: KisFact, requests: readonly KisFact[]): KisFact {
  const signal = grantSignalOf(f)
  switch (signal) {
    case 'host_or_wire_attested':
    case 'explicit_share_or_public_audience':
      return f
    case 'lexical_visibility_stem_only':
      break
    default:
      return assertNever(signal, 'GrantSignalKind')
  }
  const { responseBody, responseJson, ...rest } = f
  const parsed =
    responseJson === undefined
      ? parseJsonSafe(responseBody)
      : { ok: true as const, value: responseJson }
  if (!parsed.ok) return f
  const isMadeId = (keys: readonly string[], value: unknown): boolean => {
    if (typeof value !== 'string' && typeof value !== 'number') return false
    if (!isRecordIdLeaf(keys)) return false
    const id = String(value).trim().toLowerCase()
    return !requests.some(r => mayRedeemBy(r, id))
  }
  const top: unknown[] = [parsed.value]
  // Iterative: each container is copied without its made ids, then its kept children are.
  const stack: { holder: object; at: string; node: unknown; keys: readonly string[] }[] = [
    { holder: top, at: '0', node: parsed.value, keys: [] },
  ]
  for (let next = stack.pop(); next !== undefined; next = stack.pop()) {
    const { holder, at, node, keys } = next
    if (node === null || typeof node !== 'object') continue
    const isList = Array.isArray(node)
    const kept = Object.entries(node).filter(([k, v]) => !isMadeId([...keys, k], v))
    const copy: object = isList ? kept.map(([, v]) => v) : Object.fromEntries(kept)
    Reflect.set(holder, at, copy)
    for (const [i, [k, v]] of kept.entries())
      stack.push({ holder: copy, at: isList ? String(i) : k, node: v, keys: [...keys, k] })
  }
  return { ...rest, responseJson: top[0] }
}

/** How a write that reads as a grant by its words is tied to the probe. */
export type WordTie = Extract<
  GrantEvidenceTie,
  | 'tied'
  | 'earlier_try'
  | 'shared_scope'
  | 'lexical_word_only'
  | 'actor_read_from_wire'
  | 'revocation_receipt'
  | 'same_actor_chain_write'
  | 'target_principal_write'
>

/**
 * Writes that read as grants by their words alone (`{"discoveryType":"local"}`), whether the kernel's run-wide scan stopped at
 * them or the capsule's own scan found them, and no recorded fact ties one to the probe. Tied: the host flagged it; nobody
 * recorded sent it, or the actor's account did (but for a record of its own that a visibility stem alone makes a grant, a
 * revocation, and a step of its own chain); it names an attested identity of that account, or the probed object; it
 * handed any request of the actor a value (an invite the actor redeemed), or cannot be read whole; or the actor was refused
 * the probed request before it. The id of a scope both ran under (`ProbeReach.onlyScope`) names no object, unless the route
 * of the write is itself a grant (`POST /shares`), which may open the whole scope. A verdict cites one write alone, so a
 * tied grant somebody else sent beside it counts as well.
 *
 * Three ties are weighed by the reviewer instead, none of them for a write the actor was refused the probed request before.
 * `lexical_word_only`: a visibility stem alone makes it a grant, and nothing but the id of a record it made ties it
 * (`withoutMadeIds`), whoever sent it. `actor_read_from_wire`: somebody else sent it, and every value of its answer that the
 * actor sent, the actor had first read off a recorded safe read of its own. A value no such read showed came out of band, so
 * it stays `tied`. `revocation_receipt`: a `DELETE` that issued nothing (`isRevocationReceipt`), and whose receipt handed the
 * actor nothing but ids of records. It taints no other write either.
 *
 * Two more are weighed because of whom they helped (`GrantBeneficiary`). `same_actor_chain_write`: the actor's own write
 * whose request names the probed object off the probed path and opens it to no audience, and the one exchange that minted
 * the token the probe rode, by the token's own HMAC, whoever sent it. `target_principal_write`: somebody else's edit of the
 * account of the user the probe addresses. Either stays `tied` when it names the actor, handed it more than the id of a
 * record, may have set its session, or may have lifted its refusal. A tied grant beside one still counts, and so does the mint of any other token.
 *
 * An anonymous probe has no account a write could belong to: that nobody signed in sent either says nothing. So an
 * anonymous write before it is tied only by what the wire shows (`anonymousTieOf`).
 */
export function wordTieReaderOf(
  snapshot: KernelInputSnapshotV1,
  routes: DeclaredRouteReader,
): (f: KisFact) => WordTie {
  const { claims, facts } = snapshot
  const probe = facts.find(f => f.exchangeId === claims.probe)
  if (probe === undefined || isActorlessKisFact(probe)) return () => 'tied'
  const { account } = principalOf(snapshot, probe)
  const mayBeActor = ({ actorPersona }: KisFact): boolean =>
    actorPersona === null || account.has(actorPersona)
  const identities = (snapshot.runGrantCustody?.personaIdentities ?? []).flatMap(p =>
    p.kind === 'attested' && account.has(p.persona) ? p.identities : [],
  )
  const probeIdentifiers = [...(claims.probeIdentifiers ?? []), ...account, ...identities]
  const reach = probeReachOf({ ...snapshot, claims: { ...claims, probeIdentifiers } }, probe)
  const round = readRoundOf(snapshot, probe, routes)
  const ofActor = facts.filter(mayBeActor)
  const isGrantRoute = (f: KisFact): boolean => {
    const sealed = sealedFactOf(f)
    return sealed === undefined || isGrantRouteWord(sealed, f.path.split('?', 1)[0] ?? '')
  }
  // The answer of a write, or to a sender nobody recorded, is no read of the actor; what either sent still counts as sent.
  const wasReadBefore = ownStateReaderOf(
    ofActor.map(f => {
      if (isSafeMethod(f.method) && f.actorPersona !== null) return f
      const { responseBody: _body, responseJson: _json, ...sent } = f
      return sent
    }),
    round.isBefore,
  )
  const isReadFromWire = (f: KisFact): boolean => {
    if (grantSignalOf(f) === 'host_or_wire_attested') return false
    if (reach.actor(f) || mayBeActor(f) || mayHaveUnlocked(f, round)) return false
    const handed = ofActor.map(r => ({ r, values: handedValuesOf(f, r, routes) }))
    return (
      handed.some(({ values }) => values !== null && values.length > 0) &&
      handed.every(({ r, values }) => values?.every(v => wasReadBefore(r, v)) === true)
    )
  }
  const namesTarget = (f: KisFact): boolean =>
    writesOnProbedPath(f, probe) ||
    namesProbedSegment(f, probe) ||
    (reach.object(f) && (isGrantRoute(f) || !reach.onlyScope(f)))
  const isTied = (f: KisFact): boolean =>
    namesTarget(f) ||
    reach.actor(f) ||
    mayHaveUnlocked(f, round) ||
    !ofActor.every(r => handedNothingTo(f, r, routes, NO_OWN_STATE))
  const isAnonymousPeer = (f: KisFact): boolean =>
    isAnonymousKisFact(snapshot, probe) && isAnonymousKisFact(snapshot, f)
  /**
   * An anonymous write before an anonymous probe is tied when it may have set the credential the probe sent, handed it a
   * value or opened the request to it, or when it names the probed object. An earlier try of the probed operation names
   * that object by design.
   */
  const anonymousTieOf = (f: KisFact): WordTie => {
    const isLinked =
      reach.actor(f) ||
      (!isAttestedBare(probe) && mayHaveSetCredentialOf(f, probe)) ||
      mayHaveUnlocked(f, round) ||
      !handedNothingTo(f, probe, routes, NO_OWN_STATE)
    if (isLinked) return 'tied'
    if (isSameActorOperation(snapshot, f, probe)) return 'earlier_try'
    return namesTarget(f) ? 'tied' : 'shared_scope'
  }
  const handedOnlyRecordIds = (f: KisFact, r: KisFact): boolean => {
    if (handedNothingTo(f, r, routes, NO_OWN_STATE)) return true
    const values = handedValuesOf(f, r, routes)
    return values !== null && isRecordAddressing(f, r, values)
  }
  const isInertRevocation = (f: KisFact): boolean =>
    isRevocationReceipt(f) &&
    !mayHaveUnlocked(f, round) &&
    ofActor.every(r => handedOnlyRecordIds(f, r))
  const beneficiaryOf = beneficiaryReaderOf(snapshot, probe, {
    helpsActor: f =>
      reach.actor(f) ||
      mayHaveUnlocked(f, round) ||
      mayHaveSetCredentialOf(f, probe) ||
      !ofActor.every(r => r === f || round.isBefore(r, f) || handedOnlyRecordIds(f, r)),
    // The record a write made is no earlier target: only its request says what it was aimed at.
    namesTarget: ({ responseBody: _body, responseJson: _json, ...sent }) => namesTarget(sent),
  })
  /** The tie of a write that helped nobody but its target, or `null`. A try of the probed operation is weighed as one alone. */
  const beneficiaryTieOf = (f: KisFact): WordTie | null => {
    if (isSameActorOperation(snapshot, f, probe)) return null
    const isOfActor = f.actorPersona !== null && account.has(f.actorPersona)
    const beneficiary = beneficiaryOf(f)
    switch (beneficiary) {
      case 'actor':
      case 'object_audience':
      case 'unknown':
        return null
      case 'target_object':
        return isOfActor ? 'same_actor_chain_write' : null
      case 'target_principal':
        return isOfActor ? 'same_actor_chain_write' : 'target_principal_write'
      default:
        return assertNever(beneficiary, 'GrantBeneficiary')
    }
  }
  const mintId = probeMintOf(snapshot)?.mintExchangeId
  const ownTieOf = (f: KisFact): WordTie => {
    if (f.exchangeId === mintId) return 'same_actor_chain_write'
    if (isInertRevocation(f)) return 'revocation_receipt'
    if (isAnonymousPeer(f)) return anonymousTieOf(f)
    if (!isTied(f)) return 'shared_scope'
    const unmade = withoutMadeIds(f, ofActor)
    if (unmade !== f && !isTied(unmade)) return 'lexical_word_only'
    if (isReadFromWire(f)) return 'actor_read_from_wire'
    return isLexicalWrite(f) ? (beneficiaryTieOf(f) ?? 'tied') : 'tied'
  }
  const isLexicalWrite = (f: KisFact): boolean =>
    !isActorlessKisFact(f) &&
    !isSafeMethod(f.method) &&
    !isHostFlagged(f) &&
    sealedFactOf(f) !== undefined &&
    isGrantOnWire(f)
  // The round's own arms are about the probed object by design, and `windowGrantsOf` scopes a write on another fork.
  const isTiedBeside = (): boolean => {
    const arms = claimReferencedIds({ ...snapshot, claims: { ...claims, transcript: null } })
    return facts.some(
      f =>
        !arms.has(f.exchangeId) &&
        (!mayBeActor(f) || isAnonymousPeer(f)) &&
        (!isSafeMethod(f.method) || isHostFlagged(f)) &&
        isGrantOnWire(f) &&
        !ranOnForeignFork(f, [probe]) &&
        !round.isBefore(probe, f) &&
        ownTieOf(f) === 'tied',
    )
  }
  // The same for every write asked about: none is tied itself by the time it is read.
  let tiedBeside: boolean | null = null
  // The actor is on record as having made a record of its own: a visibility stem alone gave it nothing.
  const isOwnRecord = (f: KisFact): boolean =>
    f.actorPersona !== null &&
    madeRecord(f) &&
    grantSignalOf(f) === 'lexical_visibility_stem_only' &&
    !mayHaveUnlocked(f, round)
  const isJudged = (f: KisFact): boolean =>
    !mayBeActor(f) ||
    isAnonymousPeer(f) ||
    isInertRevocation(f) ||
    isOwnRecord(f) ||
    beneficiaryTieOf(f) !== null
  const authorityOf = authorityGrantReaderOf(snapshot, probe, round)
  return f => {
    if (authorityOf(f) === 'explains_probe') return 'tied'
    if (f.exchangeId !== mintId && (!isLexicalWrite(f) || !isJudged(f))) return 'tied'
    const tie = ownTieOf(f)
    return tie !== 'tied' && (tiedBeside ??= isTiedBeside()) ? 'tied' : tie
  }
}
