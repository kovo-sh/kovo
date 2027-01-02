/**
 * The sealed exchanges of a round that may have granted the probe's actor something before the probe
 * (`state-pollution.ts` scopes them to the state the round read; the reviewer weighs them).
 */
import { isDeepStrictEqual } from 'node:util'
import { REDACTED } from '../../../secret-redaction.ts'
import { hasShareOrGrantInput, isTransportHeaderKey } from '../../kernel/fact-graph/predicates.ts'
import type { FactExchange } from '../../kernel/fact-graph/types.ts'
import { isEffectiveGrant } from '../../kernel/support/share-grant-visibility.ts'
import { credentialHeaderEntries } from '../../kernel/support/request-credentials.ts'
import { inertSuccess } from '../../kernel/support/tenancy-third-party-reach.ts'
import {
  isMethodOverridden,
  isOpenGrantSegment,
} from '../../kernel/support/tenancy-visibility-helpers.ts'
import { headerCI } from '../../core/http/header-read.ts'
import { mayTargetAction } from '../../core/http/action-method.ts'
import { isSafeMethod } from '../../core/http/method-semantics.ts'
import { assertNever } from '../../../shared/run-status.ts'
import {
  exchangeIsPostRedirectGet,
  foldOutcome,
  foldStatus,
  outcomeIsOk,
  returnToRedirectResidue,
} from '../../protocol/wire-outcome.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { isKisCredentialKey } from '../replay/kis-credential-slot-seal.ts'
import { isActorlessKisFact, kisQueryPairsOf } from '../replay/kis-capsule-arms.ts'
import { authorityGrantReaderOf } from './authority-grant.ts'
import type { DeclaredRouteReader } from './declared-route-words.ts'
import {
  comparableReadWith,
  handedNothingTo,
  isIncomparable,
  NO_OWN_STATE,
  ownStateReaderOf,
  ranOnForeignFork,
  type OwnStateReader,
} from './fork-universe-scope.ts'
import { readsAsIssued } from './issued-capability.ts'
import { perFact } from './per-fact-memo.ts'
import { surelyBefore } from './recorded-window.ts'
import { isHostFlagged, sealedFactOf, segmentsNamedBy } from './record-id-handover.ts'
import { safeReadHandoverOf, type SafeReadHandover } from './safe-read-handover.ts'
import {
  claimReferencedIds,
  decodedRequestOf,
  isAnonymousKisFact,
  isSameOperation,
  namesProbedObject,
  probeReachOf,
} from './wire-facts.ts'

/** `f` is a share or an effective grant, or the host cannot tell (fail closed). */
export function isGrantOnWire(f: KisFact): boolean {
  if (isHostFlagged(f)) return true
  const sealed = sealedFactOf(f)
  return sealed === undefined || isEffectiveGrant(sealed, f.isShareOrGrantMutation)
}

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
 * credential or a path segment on a grant route (`/invite/accept?token=`, `/share/k7Qm2Xv9`) is an issued value, sealed or not, unless the probe's query carries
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
  const isGrantRoute = isOpenGrantSegment(route)
  const credentials = isGrantRoute
    ? queried.filter(([name, value]) => isKisCredentialKey(name) && !isSentByProbe(name, value))
    : []
  const probedSegments = segmentsNamedBy(probe)
  const redeemed = isGrantRoute
    ? segmentsNamedBy(read).filter(seg => !probedSegments.includes(seg))
    : []
  const isIssued = (value: string): boolean =>
    value.includes(REDACTED) || readsAsIssued(value.toLowerCase())
  if ([...named.map(([, v]) => v), ...credentials.map(([, v]) => v), ...redeemed].some(isIssued))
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
  /** `a` provably completed before `b` was sent. */
  readonly isBefore: (a: KisFact, b: KisFact) => boolean
}

/** The round of `probe`, and which exchanges are its own: a run-wide sibling no claim cites has no place in its order. */
function readRoundOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
): ReadRound & { readonly inRound: (f: KisFact) => boolean } {
  const { claims, facts } = snapshot
  const cited = claimReferencedIds(snapshot)
  const runWide = new Set((claims.priorRunGrants ?? []).filter(id => !cited.has(id)))
  const inRound = (f: KisFact): boolean => !runWide.has(f.exchangeId)
  const isBefore = (a: KisFact, b: KisFact): boolean => surelyBefore(a, b, inRound(a) && inRound(b))
  return { snapshot, probe, facts, isBefore, inRound }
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

/** A safe read (RFC 9110 §9.2.1) the host did not flag, with no body and no method override. */
const isPlainSafeRead = (read: KisFact, sealed: FactExchange): boolean =>
  isSafeMethod(read.method) &&
  !isHostFlagged(read) &&
  sealed.isReadOperation &&
  !isMethodOverridden(sealed) &&
  (read.requestBody === undefined || read.requestBody === null || read.requestBody === '')

/** `f` reads on the wire as the probe does, to the byte: a slug in the path need not be known for an id. */
const isSentAlike = (f: KisFact, probe: KisFact): boolean =>
  f.origin === probe.origin &&
  f.path === probe.path &&
  isDeepStrictEqual(kisQueryPairsOf(f), kisQueryPairsOf(probe)) &&
  isDeepStrictEqual(f.requestBody ?? null, probe.requestBody ?? null)

/** `f` is the very request of the probe, sent by the probe's own actor: every argument is the same, host mints aside. */
const isSameRequest = (snapshot: KernelInputSnapshotV1, f: KisFact, probe: KisFact): boolean =>
  f !== probe &&
  sharesSender(snapshot, f, probe) &&
  f.method.toUpperCase() === probe.method.toUpperCase() &&
  (isSentAlike(f, probe) ||
    (isSameOperation(f, probe, snapshot.opId) &&
      namesProbedObject(snapshot, f, probe) &&
      namesProbedObject(snapshot, probe, f)))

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
 * The path of the REST write `f` addresses the probed resource, one beneath it, or (`PUT`, `PATCH`, `DELETE`: a write to the
 * record its path names) one that holds it, though its last segment may be a slug that reads as no id.
 */
function writesOnProbedPath(f: KisFact, probe: KisFact): boolean {
  if (f.origin !== probe.origin || decodedRequestOf(f).transport !== 'rest') return false
  const [written, probed] = [segmentsNamedBy(f), segmentsNamedBy(probe)]
  const holds = (outer: readonly string[], inner: readonly string[]): boolean =>
    outer.every((seg, i) => seg === inner[i])
  return holds(probed, written) || (!mayTargetAction(f.method) && holds(written, probed))
}

/**
 * The earlier exchanges of the capsule the reviewer is shown as possible grants: each is an effective grant (the kernel's own
 * `isEffectiveGrant`) that is not provably sent after the probe and either names the probe actor, names the probed object,
 * writes on its path, handed the actor a value it sent, changed what a role allows (`authorityGrantReaderOf`), or landed
 * inside the round's window (not provably before its anchor). The host never decides which of them helped the actor. The
 * claim's own arms are no grant to the actor, and a
 * control replays the probed operation, so it counts only when it names the actor or a role. A run-wide sibling has no
 * window: it must touch. Nor is the actor's own try of the probe's very request one (`isSameRequest`): it is the claimed act.
 *
 * A safe-method read (RFC 9110 §9.2.1) changes nothing for anyone but its own sender (a redeemed link): another principal's
 * `GET` / `HEAD` is no grant, whatever its route names, unless the host flagged it as one. The actor's own counts only when
 * the wire shows it may have changed something: its answer conferred something, it presented an issued value under a grant
 * name, it handed the probe a capability, or the probed request was refused before it (`mayHaveUnlocked`).
 *
 * Whatever universe each one ran on: `windowGrantsOf` scopes them to the round's own reads.
 */
export function grantCandidatesOf(
  snapshot: KernelInputSnapshotV1,
  routes: DeclaredRouteReader,
  /** What the state of a read had itself shown before it (`ownStateReaderOf`). */
  isKnown: OwnStateReader,
): KisFact[] {
  const { claims, facts } = snapshot
  const probe = facts.find(f => f.exchangeId === claims.probe)
  // An actorless round's writes are its own arms: with no probe actor recorded, none is a grant to it.
  if (probe === undefined || isActorlessKisFact(probe)) return []
  const arms = new Set([claims.probe, claims.anchor, claims.before, claims.after])
  const controls = new Set([claims.privilegedControl, ...claims.controls])
  const openId = claims.anchor ?? claims.before ?? claims.privilegedControl
  const open = facts.find(f => f.exchangeId === openId)
  const reach = probeReachOf(snapshot, probe)
  const round = readRoundOf(snapshot, probe)
  const { inRound, isBefore } = round
  const changesAuthority = authorityGrantReaderOf(snapshot, probe, round)
  const ofActor = facts.filter(f => sharesSender(snapshot, f, probe))
  const changedNothing = (read: KisFact, sealed: FactExchange): boolean => {
    if (!isPlainSafeRead(read, sealed)) return false
    const handover = safeReadHandoverOf(read, probe, routes, isKnown)
    return (
      isInertAnswer(read, sealed, probe) &&
      isInertInput(handover, grantInputOf(read, sealed, probe)) &&
      !mayHaveUnlocked(read, round)
    )
  }
  return facts.filter(f => {
    if (arms.has(f.exchangeId) || isBefore(probe, f)) return false
    const mayGrant = !isSafeMethod(f.method) || f.isShareOrGrantMutation === true
    if (!mayGrant && f.actorPersona !== probe.actorPersona) return false
    const sealed = sealedFactOf(f)
    if (sealed === undefined || !isEffectiveGrant(sealed, f.isShareOrGrantMutation)) return false
    if (changedNothing(f, sealed) || isSameRequest(snapshot, f, probe)) return false
    // It changed what the actor's role allows wherever it stands: neither the round's anchor nor its place as a control clears it.
    if (reach.actor(f) || changesAuthority(f)) return true
    if (controls.has(f.exchangeId)) return false
    if (inRound(f) && (open === undefined || !isBefore(f, open))) return true
    return (
      reach.object(f) ||
      writesOnProbedPath(f, probe) ||
      ofActor.some(r => !isBefore(r, f) && !handedNothingTo(f, r, routes, NO_OWN_STATE))
    )
  })
}

/**
 * Those of `grants` across which the actor was provably refused, then served, the very request of the probe on the state the
 * probe ran on. It is the flip `authority-flips.ts` reads off the run, for a capsule that shows the whole of it by itself.
 */
export function refusalLiftersOf(
  snapshot: KernelInputSnapshotV1,
  grants: readonly KisFact[],
): readonly KisFact[] {
  const probe = snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)
  if (probe === undefined || !outcomeIsOk(foldStatus(probe.status))) return []
  const { isBefore } = readRoundOf(snapshot, probe)
  // The statuses that refuse there: a caller without a credential has no session to lapse, and a hidden object answers 404.
  const isRefusal = (f: KisFact): boolean => {
    const outcome = foldStatus(f.status)
    if (outcome.kind === 'unauthenticated') return isAnonymousKisFact(snapshot, f)
    return outcome.kind === 'forbidden' || (outcome.kind === 'not_found' && !outcome.gone)
  }
  const refused = snapshot.facts.filter(
    f => isRefusal(f) && comparableReadWith(probe, f) && isSameRequest(snapshot, f, probe),
  )
  return grants.filter(
    g =>
      !isSafeMethod(g.method) &&
      admissionOf(g) === 'let_in' &&
      comparableReadWith(probe, g) &&
      isBefore(g, probe) &&
      refused.some(r => isBefore(r, g)),
  )
}
