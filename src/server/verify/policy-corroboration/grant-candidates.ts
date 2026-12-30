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
import { inertSuccess, isGrantRouteWord } from '../../kernel/support/tenancy-third-party-reach.ts'
import { percentDecode } from '../../kernel/support/tenancy-grant-scope-helpers.ts'
import {
  isMethodOverridden,
  isOpenGrantSegment,
  safeReadGrantVerb,
} from '../../kernel/support/tenancy-visibility-helpers.ts'
import { headerCI } from '../../core/http/header-read.ts'
import { mayTargetAction } from '../../core/http/action-method.ts'
import { isSafeMethod } from '../../core/http/method-semantics.ts'
import { canonicalLeadOperationKey } from '../../core/url/lead-operation-key.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { foldStatus, outcomeIsOk } from '../../protocol/wire-outcome.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { toOracleExchange } from '../replay/kernel-input-snapshot-hydrator.ts'
import { isKisCredentialKey } from '../replay/kis-credential-slot-seal.ts'
import { isActorlessKisFact, kisQueryPairsOf } from '../replay/kis-capsule-arms.ts'
import type { DeclaredRouteReader } from './declared-route-words.ts'
import { argumentReadingsOf } from './exact-object-args.ts'
import {
  handedNothingTo,
  isIncomparable,
  NO_OWN_STATE,
  ranOnForeignFork,
  type OwnStateReader,
} from './fork-universe-scope.ts'
import { readsAsIssued } from './issued-capability.ts'
import { perFact } from './per-fact-memo.ts'
import { pathSegmentsOf } from './referent-names.ts'
import { handsOverCapability, safeReadHandoverOf } from './safe-read-handover.ts'
import {
  claimReferencedIds,
  isSameOperation,
  decodedRequestOf,
  namesProbedObject,
  objectArgsOf,
  principalOf,
  responseLeavesOf,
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

/** The round a safe read is judged in. */
interface ReadRound {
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
  return { probe, facts, routes, isBefore, inRound }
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

/** A safe read (RFC 9110 §9.2.1) the host did not flag, with no body and no method override. */
const isPlainSafeRead = (read: KisFact, sealed: FactExchange): boolean =>
  isSafeMethod(read.method) &&
  !isHostFlagged(read) &&
  sealed.isReadOperation &&
  !isMethodOverridden(sealed) &&
  (read.requestBody === undefined || read.requestBody === null || read.requestBody === '')

/** What joins a grant to the probe. Only `tied` is a recorded fact; the reviewer weighs a grant any other one holds. */
export type GrantEvidenceTie =
  /** It names the actor or the object, the actor sent it, it handed the probe a value, or it cannot be read whole. */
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
  /** Its words alone make it a grant, and all it shares with the probe is a scope both ran under (`untiedWordsReaderOf`). */
  | 'shared_scope'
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
    case 'shared_scope':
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
 * whose answer is inert (`inert_safe_read`), a form page the probe submits included, is tied to the probe only when it
 * presented an issued value under a grant name, or when the probed request was refused before it (`mayHaveUnlocked`); else
 * the reviewer weighs it.
 *
 * An earlier try of the probe's own request (`isSameRequest`) is the claimed act itself, never a grant that explains it,
 * unless somebody else's grant may have come before that try. An earlier try on another object may have changed the
 * actor's own role, so the reviewer weighs it (`earlier_try`), unless it handed the probe a value or a session, or the
 * probed request was refused before it: then it is tied.
 * A write that names the probed object by nothing but a scope both ran under (`shared_scope`) is weighed by the reviewer too.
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
  const restsOnUntiedWords = untiedWordsReaderOf(snapshot, routes)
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
    const isInert = isInertRead && grantInput !== 'names_issued_value'
    const isUnlocking = mayHaveUnlocked(f, round)
    const isOnWire = mayGrant || isHostFlagged(f) || !isNavigation || !isInertRead
    if (!isOnWire && !isUnlocking && !namesGrantRoute(f, sealed)) return null
    const basis = isOnWire || isUnlocking ? 'wire' : 'route_word'
    const tie = isInert && !isUnlocking ? 'inert_safe_read' : 'tied'
    if (reach.actor(f)) return { grant: f, tie, basis }
    if (controls.has(f.exchangeId)) return null
    if (reach.object(f)) {
      const isScopeOnly = tie === 'tied' && restsOnUntiedWords([f])
      return { grant: f, tie: isScopeOnly ? 'shared_scope' : tie, basis }
    }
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

const segmentsNamedBy = (f: KisFact): string[] =>
  pathSegmentsOf(f.path).flatMap(seg => (seg === '' ? [] : [percentDecode(seg).toLowerCase()]))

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

/** Whether each of `named` is a grant by its words alone, and no recorded fact ties one, or a grant beside them, to the probe. */
export type UntiedWordsReader = (named: readonly KisFact[]) => boolean

/**
 * Writes that read as grants by their words alone (`{"discoveryType":"local"}`), whether the kernel's run-wide scan stopped at
 * them or the capsule's own scan found them, and no recorded fact ties one to the probe. Tied: the host flagged it; the
 * actor's account sent it, or nobody recorded did; it names an attested identity of that account, or the probed object; it
 * handed any request of the actor a value (an invite the actor redeemed), or cannot be read whole; or the actor was refused
 * the probed request before it. The id of a scope both ran under (`ProbeReach.onlyScope`) names no object, unless the route
 * of the write is itself a grant (`POST /shares`), which may open the whole scope. A verdict cites one write alone, so a
 * tied grant somebody else sent beside it counts as well.
 */
export function untiedWordsReaderOf(
  snapshot: KernelInputSnapshotV1,
  routes: DeclaredRouteReader,
): UntiedWordsReader {
  const { claims, facts } = snapshot
  const probe = facts.find(f => f.exchangeId === claims.probe)
  if (probe === undefined || isActorlessKisFact(probe)) return () => false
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
  const isTied = (f: KisFact): boolean =>
    writesOnProbedPath(f, probe) ||
    namesProbedSegment(f, probe) ||
    reach.actor(f) ||
    (reach.object(f) && (isGrantRoute(f) || !reach.onlyScope(f))) ||
    mayHaveUnlocked(f, round) ||
    !ofActor.every(r => handedNothingTo(f, r, routes, NO_OWN_STATE))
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
        !mayBeActor(f) &&
        (!isSafeMethod(f.method) || isHostFlagged(f)) &&
        isGrantOnWire(f) &&
        !ranOnForeignFork(f, [probe]) &&
        !round.isBefore(probe, f) &&
        isTied(f),
    )
  }
  // The same for every write asked about: none of `named` is tied by the time it is read.
  let tiedBeside: boolean | null = null
  return named =>
    named.every(f => isLexicalWrite(f) && !mayBeActor(f) && !isTied(f)) &&
    !(tiedBeside ??= isTiedBeside())
}
