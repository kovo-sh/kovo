/**
 * The sealed exchanges of a round that may have granted the probe's actor something before the probe
 * (`state-pollution.ts` scopes them to the state the round read, and weighs them).
 */
import { isDeepStrictEqual } from 'node:util'
import { REDACTED } from '../../../secret-redaction.ts'
import { hasShareOrGrantInput, isTransportHeaderKey } from '../../kernel/fact-graph/predicates.ts'
import type { FactExchange } from '../../kernel/fact-graph/types.ts'
import { oracleFactId } from '../../kernel/fact-graph/oracle-fact-adapter.ts'
import {
  buildOracleFactGraph,
  isEffectiveGrant,
} from '../../kernel/support/share-grant-visibility.ts'
import { credentialHeaderEntries } from '../../kernel/support/request-credentials.ts'
import { inertSuccess } from '../../kernel/support/tenancy-third-party-reach.ts'
import {
  isMethodOverridden,
  isOpenGrantSegment,
  safeReadGrantVerb,
} from '../../kernel/support/tenancy-visibility-helpers.ts'
import { headerCI } from '../../core/http/header-read.ts'
import { isSafeMethod } from '../../core/http/method-semantics.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { foldStatus, outcomeIsOk } from '../../protocol/wire-outcome.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { toOracleExchange } from '../replay/kernel-input-snapshot-hydrator.ts'
import { isActorlessKisFact, kisQueryPairsOf } from '../replay/kis-capsule-arms.ts'
import type { DeclaredRouteReader } from './declared-route-words.ts'
import { handedNothingTo, NO_OWN_STATE, ranOnForeignFork } from './fork-universe-scope.ts'
import { readsAsIssued } from './issued-capability.ts'
import { perFact } from './per-fact-memo.ts'
import {
  claimReferencedIds,
  isSameOperation,
  namesProbedObject,
  probeReachOf,
} from './wire-facts.ts'

/** `a` provably completed before `b` was sent: host stamps, else the sealed round order (never across scopes). */
export function surelyBefore(a: KisFact, b: KisFact, sameRound: boolean): boolean {
  if (typeof a.doneOrder === 'number' && typeof b.sentOrder === 'number')
    return a.doneOrder < b.sentOrder
  return sameRound && a.seq !== null && b.seq !== null && a.seq < b.seq
}

/** The kernel's own reading of `f` alone. Every later capsule of a run carries its earlier writes, so each is read once. */
const sealedFactOf = perFact(f => {
  const exchange = toOracleExchange(f)
  return buildOracleFactGraph([exchange]).exchangesById.get(oracleFactId(exchange))
})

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

/**
 * A share input in the query, or a grant name on a query parameter or on a header the probe did not send alike. An id, a
 * cursor or a request id is none, whatever its value looks like. A share input counts by every value of its query.
 */
function grantInputOf(read: KisFact, sealed: FactExchange, probe: KisFact): GrantInput {
  const sharesByQuery = hasShareOrGrantInput({ pathAndQuery: sealed.pathAndQuery })
  const [, query = ''] = read.path.split('?', 2)
  const sent = new Set(
    Object.entries(probe.requestHeaders ?? {}).map(([k, v]) => `${k.toLowerCase()}: ${v}`),
  )
  const headers = Object.entries(read.requestHeaders ?? {}).filter(
    ([k, v]) => !isTransportHeaderKey(k) && !sent.has(`${k.toLowerCase()}: ${v}`),
  )
  const queried = [...new URLSearchParams(query), ...kisQueryPairsOf(read)]
  const named = [
    ...queried.filter(([name]) => sharesByQuery || isOpenGrantSegment(name)),
    ...headers.filter(([name]) => isOpenGrantSegment(name)),
  ]
  if (named.some(([, value]) => readsAsIssued(String(value).toLowerCase())))
    return 'names_issued_value'
  return sharesByQuery || named.length > 0 ? 'named' : 'none'
}

/** The round a safe read is judged in. */
interface ReadRound {
  readonly probe: KisFact
  readonly facts: readonly KisFact[]
  readonly routes: DeclaredRouteReader
  /** `a` provably completed before `b` was sent. */
  readonly isBefore: (a: KisFact, b: KisFact) => boolean
}

/** The actor's same request as the probe was not served, and not provably after `read`: its authority may have moved. */
const mayHaveUnlocked = (read: KisFact, { probe, facts, isBefore }: ReadRound): boolean =>
  facts.some(
    f =>
      f !== probe &&
      f.actorPersona === probe.actorPersona &&
      f.origin === probe.origin &&
      f.method.toUpperCase() === probe.method.toUpperCase() &&
      f.path === probe.path &&
      !outcomeIsOk(foldStatus(f.status)) &&
      !isBefore(read, f),
  )

/** The host itself flagged `f` as a share or a grant. */
const isHostFlagged = (f: KisFact): boolean =>
  f.isShareOrGrantMutation === true || f.shareGrant !== undefined

/** A safe read (RFC 9110 §9.2.1) the host did not flag, with no body and no method override, that handed the probe no value. */
const isBareSafeRead = (read: KisFact, sealed: FactExchange, round: ReadRound): boolean =>
  isSafeMethod(read.method) &&
  !isHostFlagged(read) &&
  sealed.isReadOperation &&
  !isMethodOverridden(sealed) &&
  (read.requestBody === undefined || read.requestBody === null || read.requestBody === '') &&
  handedNothingTo(read, round.probe, round.routes, NO_OWN_STATE)

/** What joins a grant to the probe. Only `tied` is a recorded fact; the reviewer weighs a grant any other one holds. */
export type GrantEvidenceTie =
  /** It names the actor or the object, the actor sent it, it handed the probe a value, or it cannot be read whole. */
  | 'tied'
  /** Nothing but its place in the round's window. */
  | 'window_position'
  /** The actor's own bare safe read, whose answer set the probe no session and sent the client nowhere. */
  | 'inert_safe_read'
  /** The actor's own earlier try of the probed write on another object: it may have changed the actor's own role. */
  | 'earlier_try'
  /** A foreign fork's answer showed a hidden value nobody presented (`windowGrantsOf`). */
  | 'unpresented_hidden_value'

/** `window_only`: no recorded fact joins the grant to the probe. */
export function evidenceOfTie(tie: GrantEvidenceTie): 'tied' | 'window_only' {
  switch (tie) {
    case 'tied':
      return 'tied'
    case 'window_position':
    case 'inert_safe_read':
    case 'earlier_try':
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
  f.actorPersona === probe.actorPersona &&
  f.method.toUpperCase() === probe.method.toUpperCase() &&
  isSameOperation(f, probe, snapshot.opId)

/** `f` is the very request of the probe, sent by the probe's own actor: every argument is the same, host mints aside. */
const isSameRequest = (snapshot: KernelInputSnapshotV1, f: KisFact, probe: KisFact): boolean =>
  isSameActorOperation(snapshot, f, probe) &&
  namesProbedObject(snapshot, f, probe) &&
  namesProbedObject(snapshot, probe, f)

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

/**
 * The sealed exchanges behind `SEALED_GRANT_BEFORE_PROBE`: each is an effective grant (the kernel's own `isEffectiveGrant`) that is
 * not provably sent after the probe and either names the probe actor, names the probed object, or landed inside the
 * round's window (not provably before its anchor). The claim's own arms are no grant to the actor, and a control replays
 * the probed operation, so it counts only when it names the actor. A run-wide sibling has no window: it must touch. A
 * safe-method read (RFC 9110 §9.2.1) changes nothing for anyone but its own sender (a redeemed link): another
 * principal's `GET` / `HEAD` is no grant, whatever its route or body names, unless the host flagged it as one.
 * The actor's own is one only on wire evidence that it conferred something, or by a grant verb in its route. A bare one
 * whose answer is inert (`inert_safe_read`) is tied to the probe only when it presented an issued value under a grant name,
 * or when the probed request was refused before it (`mayHaveUnlocked`); else the reviewer weighs it.
 *
 * An earlier try of the probe's own request (`isSameRequest`) is the claimed act itself, never a grant that explains it,
 * unless somebody else's grant may have come before that try. An earlier try on another object may have changed the
 * actor's own role, so the reviewer weighs it (`earlier_try`), unless it handed the probe a value or a session, or the
 * probed request was refused before it: then it is tied.
 * Whatever universe each one ran on: `windowGrantsOf` scopes them to the round's own reads.
 */
export function grantCandidatesOf(
  snapshot: KernelInputSnapshotV1,
  routes: DeclaredRouteReader,
  /** `a` is on the run's own record before `b` (`RunAuthority.recordedBefore`). */
  recordedBefore: (a: KisFact, b: KisFact) => boolean,
): GrantCandidate[] {
  const { claims, facts } = snapshot
  const probe = facts.find(f => f.exchangeId === claims.probe)
  // An actorless round's writes are its own arms: with no probe actor recorded, none is a grant to it.
  if (probe === undefined || isActorlessKisFact(probe)) return []
  const arms = new Set([claims.probe, claims.anchor, claims.before, claims.after])
  const controls = new Set([claims.privilegedControl, ...claims.controls])
  const openId = claims.anchor ?? claims.before ?? claims.privilegedControl
  const open = facts.find(f => f.exchangeId === openId)
  const cited = claimReferencedIds(snapshot)
  const runWide = new Set((claims.priorRunGrants ?? []).filter(id => !cited.has(id)))
  const reach = probeReachOf(snapshot, probe)
  const inRound = (f: KisFact): boolean => !runWide.has(f.exchangeId)
  const isBefore = (a: KisFact, b: KisFact): boolean => surelyBefore(a, b, inRound(a) && inRound(b))
  const round = { probe, facts, routes, isBefore }
  const candidateOf = (f: KisFact): GrantCandidate | null => {
    if (arms.has(f.exchangeId)) return null
    if (isBefore(probe, f)) return null
    const mayGrant = !isSafeMethod(f.method) || f.isShareOrGrantMutation === true
    if (!mayGrant && f.actorPersona !== probe.actorPersona) return null
    const sealed = sealedFactOf(f)
    if (sealed === undefined || !isEffectiveGrant(sealed, f.isShareOrGrantMutation)) return null
    const isBare = isBareSafeRead(f, sealed, round)
    const grantInput = isBare ? grantInputOf(f, sealed, probe) : 'none'
    const isNavigation = isBare && grantInput === 'none'
    const isInertRead = isBare && isInertAnswer(f, sealed, probe)
    const isInert = isInertRead && grantInput !== 'names_issued_value'
    const isUnlocking = mayHaveUnlocked(f, round)
    const isOnWire = mayGrant || isHostFlagged(f) || !isNavigation || !isInertRead
    if (!isOnWire && !isUnlocking && !namesGrantRoute(f, sealed)) return null
    const basis = isOnWire || isUnlocking ? 'wire' : 'route_word'
    const tie = isInert && !isUnlocking ? 'inert_safe_read' : 'tied'
    if (reach.actor(f)) return { grant: f, tie, basis }
    if (controls.has(f.exchangeId)) return null
    if (reach.object(f)) return { grant: f, tie, basis }
    if (!inRound(f) || (open !== undefined && isBefore(f, open))) return null
    const isUntied =
      f.actorPersona !== probe.actorPersona && handedNothingTo(f, probe, routes, NO_OWN_STATE)
    return { grant: f, tie: isUntied ? 'window_position' : tie, basis }
  }
  const candidates = facts.flatMap(f => candidateOf(f) ?? [])
  const isEarlier = (f: KisFact): boolean => isBefore(f, probe) || recordedBefore(f, probe)
  const isEarlierTry = (f: KisFact): boolean => isSameRequest(snapshot, f, probe) && isEarlier(f)
  const others = candidates.map(c => c.grant).filter(g => !isEarlierTry(g))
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
