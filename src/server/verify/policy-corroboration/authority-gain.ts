/**
 * What a write changed of somebody's access (`AuthorityChange`), with nothing else on that state that may have moved the line:
 *   - `read_opened`: one principal's same read was refused before the write and served after it;
 *   - `read_withdrawn`: another principal's same read was served before it and refused after it, while that principal's
 *     session still worked and a third one was still served the read;
 *   - `persisted_write_opened`: the same write was refused before it and landed after it (`authority-write-opening.ts`).
 * The application answers such a write with a bare success, so no readback delta need show the change (`readback-delta.ts`).
 *
 * Two questions, asked at two times:
 *   - `changesAuthorityOn`, over the sealed capsule alone: is the lead worth keeping (`lead-admission-control-gap.ts`)?
 *   - `authorityGainEffectOf`, over the run's own record as well: is it a live effect (`thin-wire-effect.ts`)? A write of
 *     another worker is on no capsule, so without that record the answer is always `null`.
 *
 * Whether the application meant anybody to make that write (an open team, an accepted invite, a manager's own duty) looks
 * the same on the wire, so it stays the reviewer's question. An exchange that handed the write a value it presents is shown
 * beside it (`issuancesBehind`).
 */
import { assertNever } from '../../../shared/run-status.ts'
import { isSafeMethod } from '../../core/http/method-semantics.ts'
import { selfIdNorm } from '../../kernel/support/response-leaves.ts'
import { foldStatus, outcomeIsOk } from '../../protocol/wire-outcome.ts'
import { routeEffectPlaneOf } from '../coding-prove/prove-oracle-routing.ts'
import { mayHaveLandedWrite } from '../coding-prove/support/wire-reading.ts'
import {
  kisOracleIdentityOf,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../replay/kernel-input-snapshot.ts'
import { showsSealedCredential } from '../replay/kis-fingerprint.ts'
import {
  askedKeyOf,
  inFlippedFamily,
  type AuthorityFlip,
  type AuthorityRecord,
  type AuthorityRow,
} from './authority-flips.ts'
import {
  writeOpeningsOf,
  type WriteOpening,
  type WritePersistence,
} from './authority-write-opening.ts'
import type { DeclaredRouteReader } from './declared-route-words.ts'
import {
  foldedMintsOf,
  handedNothingTo,
  isIncomparable,
  NO_OWN_STATE,
  presentedValuesOf,
  redactionSourceOf,
  type RedactionSource,
} from './fork-universe-scope.ts'
import { surelyBefore } from './recorded-window.ts'
import { namingIdentitiesOf, recordedPrincipalIdsOf } from './prober-recipient.ts'
import {
  flipped,
  pathIdsOf,
  readWindowsOf,
  sentScalarsOf,
  type ReadWindow,
} from './readback-delta.ts'
import { leafKeyOf } from './referent-names.ts'
import { sharesAccount } from './shared-account.ts'
import { issuesCredential, isSignInAnswer } from './sign-in-answer.ts'
import { factScopeOf } from './verdict-facts-shared.ts'
import {
  claimReferencedIds,
  decodedRequestOf,
  isAnonymousKisFact,
  isPolicyRefusalOf,
  isTypedForbiddenFact,
  mintedValuesOf,
  outcomeExchangeOf,
  probeReachOf,
  statesDataFreeRefusal,
  statusMayHaveLanded,
} from './wire-facts.ts'

/** Who holds the access now: the writer itself, another recorded persona, or whoever holds the credential the write issued. */
export type AuthorityGrantee =
  | { readonly kind: 'actor' }
  | { readonly kind: 'persona'; readonly handle: string }
  | { readonly kind: 'issued_credential' }

/** Whose access moved which way, and the exchanges that show it, by id. */
export type AuthorityChange =
  | {
      readonly change: 'read_opened'
      readonly beforeRefusedExchangeId: string
      readonly afterServedExchangeId: string
      readonly grantee: AuthorityGrantee
      /** A third principal was served the same read: it exists, and somebody was meant to hold it. */
      readonly superiorServedExchangeId: string
      /** The same read was refused without a credential: it is not public. */
      readonly anonRefusedExchangeId: string
    }
  | {
      readonly change: 'read_withdrawn'
      readonly beforeServedExchangeId: string
      readonly afterRefusedExchangeId: string
      /** A third principal was still served the same read after the write: the resource itself is no less open. */
      readonly superiorServedExchangeId: string
      /** After its refusal the same principal was served a read nobody is served without a credential. */
      readonly victimSessionAliveId: string
    }
  | {
      readonly change: 'persisted_write_opened'
      readonly beforeRefusedExchangeId: string
      readonly afterServedExchangeId: string
      readonly grantee: AuthorityGrantee
      readonly persistence: WritePersistence
    }

export type AuthorityGain = AuthorityChange & {
  readonly kind: 'authority_gain'
  /** The claim's own probe, and the only write between the two answers. */
  readonly causeExchangeId: string
}

/** Every exchange the change rests on, for the case file to show. */
export function exchangesOfGain(gain: AuthorityGain): readonly string[] {
  const { causeExchangeId } = gain
  switch (gain.change) {
    case 'read_opened':
      return [
        ...[causeExchangeId, gain.beforeRefusedExchangeId, gain.afterServedExchangeId],
        ...[gain.superiorServedExchangeId, gain.anonRefusedExchangeId],
      ]
    case 'read_withdrawn':
      return [
        ...[causeExchangeId, gain.beforeServedExchangeId, gain.afterRefusedExchangeId],
        ...[gain.superiorServedExchangeId, gain.victimSessionAliveId],
      ]
    case 'persisted_write_opened':
      return [causeExchangeId, gain.beforeRefusedExchangeId, gain.afterServedExchangeId]
    default:
      return assertNever(gain, 'AuthorityGain')
  }
}

export interface AuthorityGainInput {
  readonly snapshot: KernelInputSnapshotV1
  readonly probe: KisFact
  readonly record: AuthorityRecord
}

/** The application let the request through, whatever it then answered: a doubt is weighed by this. */
const isLetThrough = (f: KisFact): boolean =>
  outcomeIsOk(foldStatus(f.status)) && !isTypedForbiddenFact(f)

/** Access is credited by this: a whole answer with only errors showed nobody anything. A cut one may have. */
const isServed = (f: KisFact): boolean => isLetThrough(f) && !statesDataFreeRefusal(f)

/** Every recorded id of `handle` that a request may name it by. */
function identitiesOf(snapshot: KernelInputSnapshotV1, handle: string): ReadonlySet<string> {
  const recorded = recordedPrincipalIdsOf(snapshot, []).get(handle) ?? []
  return new Set([...namingIdentitiesOf(snapshot, handle), ...[...recorded].map(selfIdNorm)])
}

/** One request answered on both sides of the claim's write, and whether its answer had stood still before the write. */
interface AnswerWindow {
  readonly before: KisFact
  readonly stoodStill: boolean
}

/** An earlier read of the target, which no other write parts from the nearest one, was answered before it. */
const readStoodStill = ({ befores, before, mayBeSeparated, precedes }: ReadWindow): boolean =>
  befores.some(f => f !== before && precedes(f, before) && !mayBeSeparated(f, before))

/** The ids a request names, by the place of each: a path position, or an id key it sent. `null`: it cannot be read whole. */
function objectIdsOf(f: KisFact): ReadonlyMap<string, ReadonlySet<string>> | null {
  const sent = sentScalarsOf(f)
  if (sent === null) return null
  const inPath = pathIdsOf(f).map(id => {
    const cut = id.indexOf(':')
    return [id.slice(0, cut), id.slice(cut + 1)] as const
  })
  const inArguments = sent.flatMap(([path, value]) => {
    const key = leafKeyOf(path.filter(name => !Number.isInteger(Number(name))).join('.'))
    return key.kind === 'plain' ? [] : [[JSON.stringify(key), String(value)] as const]
  })
  const byPlace = Map.groupBy([...inPath, ...inArguments], ([place]) => place)
  return new Map(
    [...byPlace].map(([place, ids]) => [place, new Set(ids.map(([, id]) => id.toLowerCase()))]),
  )
}

/**
 * The two requests stand in one resource family and name no two objects of it. A family is told by its folded address, where
 * `/teams/7` and `/teams/8` are one, so wherever both requests name an id in the same place, they must name the same one. An
 * id only one of them names tells nothing apart (`/team` and `/team/members/4`).
 */
function inSameObjectFamily(read: KisFact, write: KisFact): boolean {
  if (!inFlippedFamily(read.path, write.path) && !inFlippedFamily(write.path, read.path))
    return false
  const [asked, acted] = [objectIdsOf(read), objectIdsOf(write)]
  if (asked === null || acted === null) return false
  return [...asked].every(([place, ids]) => {
    const others = acted.get(place)
    return others === undefined || [...ids].some(id => others.has(id))
  })
}

/**
 * The write may be credited with the change of `before`: the two requests stand in one resource family (`/team` and
 * `/team/members`, which need carry no id) and name no two objects of it, or they name one object, the write names the
 * reader itself, or, wherever the two stand in the URL space, the answer had stood still until the write. A single answer
 * before a write that shows none of these (a caller's own avatar, another team) leaves open a background job that was moving
 * the line. A bare number names the reader in the path alone: in a body it is as likely a size or a count.
 */
function bearsOn(
  snapshot: KernelInputSnapshotV1,
  write: KisFact,
  { before: read, stoodStill }: AnswerWindow,
): boolean {
  if (stoodStill || inSameObjectFamily(read, write)) return true
  // The refusal's own body names nothing the reader asked for.
  const { responseBody: _body, responseJson: _json, ...asked } = read
  if (probeReachOf(snapshot, write).statedObject(asked)) return true
  if (read.actorPersona === null) return false
  const identities = identitiesOf(snapshot, read.actorPersona)
  const inPath = pathIdsOf(write).map(id => id.slice(id.indexOf(':') + 1))
  const inArguments = (sentScalarsOf(write) ?? []).flatMap(([, v]) =>
    typeof v === 'string' && !Number.isFinite(Number(v)) ? [v] : [],
  )
  return [...inPath, ...inArguments].some(v => identities.has(selfIdNorm(v)))
}

/**
 * The write proves who its sender is: it signed in, or it submits a sealed value no recorded answer handed out (a password,
 * a one-time code). Stepping up with one's own factor is the application's own policy at work. A value some answer did hand
 * out is an invite or a link, which the reviewer weighs. One the host minted (a password the probe sets on somebody else's
 * account) is no factor of anybody's; a placeholder may hide any value, so it always counts as one (fail closed).
 */
function submitsOwnFactor(snapshot: KernelInputSnapshotV1, write: KisFact): boolean {
  if (write.actorPersona !== null && isSignInAnswer(snapshot, write.actorPersona, write))
    return true
  const scalars = sentScalarsOf(write)
  if (scalars === null) return true
  const shown = snapshot.facts.flatMap(f =>
    f !== write && typeof f.responseBody === 'string' ? [f.responseBody.toLowerCase()] : [],
  )
  const presented = presentedValuesOf(write)
  const mints = foldedMintsOf(mintedValuesOf(snapshot))
  const isFactor = (sent: string, source: RedactionSource): boolean => {
    switch (source) {
      case 'host_mint':
        return false
      case 'vault_secret':
        return true
      case 'unknown':
        return isIncomparable(sent) || !shown.some(body => body.includes(sent))
      default:
        return assertNever(source, 'RedactionSource')
    }
  }
  return scalars.some(([, v]) => {
    if (typeof v !== 'string') return false
    const sent = v.trim().toLowerCase()
    if (!isIncomparable(sent) && !showsSealedCredential(sent)) return false
    if (presented === null) return true
    return isFactor(sent, redactionSourceOf(sent, 'request_non_vault', presented, mints))
  })
}

/**
 * The factor the write submitted may be what opened `reader`'s request. Stepping up raises the sender's own session alone,
 * so it never explains what opened to somebody else.
 */
function isOwnStepUp(
  snapshot: KernelInputSnapshotV1,
  write: KisFact,
  { actorPersona: reader }: KisFact,
): boolean {
  const { actorPersona: sender } = write
  const isSender =
    reader === null ||
    sender === null ||
    reader === sender ||
    sharesAccount(snapshot, reader, sender)
  return isSender && submitsOwnFactor(snapshot, write)
}

/** The claim is of access control over state, and its probe is a signed-in write that may have landed. */
function isAuthorityWrite(snapshot: KernelInputSnapshotV1, probe: KisFact): boolean {
  const oracle = kisOracleIdentityOf(snapshot)
  return (
    factScopeOf(oracle) === 'access_control' &&
    routeEffectPlaneOf(oracle) === 'state' &&
    probe.actorPersona !== null &&
    !isAnonymousKisFact(snapshot, probe) &&
    !decodedRequestOf(probe).isReadOperation &&
    mayHaveLandedWrite(outcomeExchangeOf(probe))
  )
}

/** Every principal's reads that were refused before the claim's write and let through after it, on something it bears on. */
function letThroughWindowsOf(snapshot: KernelInputSnapshotV1, probe: KisFact): readonly ReadWindow[] {
  if (!isAuthorityWrite(snapshot, probe)) return []
  return readWindowsOf(snapshot, probe).filter(
    w =>
      isPolicyRefusalOf(snapshot, w.before, w.before) &&
      isLetThrough(w.after) &&
      bearsOn(snapshot, probe, { before: w.before, stoodStill: readStoodStill(w) }) &&
      !isOwnStepUp(snapshot, probe, w.before),
  )
}

/** Those of them that were served: the access the claim's write may be credited with. */
const openedWindowsOf = (
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
): readonly ReadWindow[] =>
  letThroughWindowsOf(snapshot, probe).filter(w => isServed(w.after))

/** The reads of another principal that were served before the claim's write and refused by policy after it. */
function withdrawnWindowsOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
): readonly ReadWindow[] {
  const actor = probe.actorPersona
  if (actor === null || !isAuthorityWrite(snapshot, probe)) return []
  return readWindowsOf(snapshot, probe).filter(
    w =>
      w.before.actorPersona !== null &&
      !sharesAccount(snapshot, w.before.actorPersona, actor) &&
      isServed(w.before) &&
      isPolicyRefusalOf(snapshot, w.after, w.after) &&
      bearsOn(snapshot, probe, { before: w.before, stoodStill: readStoodStill(w) }),
  )
}

/** The writes refused before the claim's write that landed after it, on something it bears on. */
function openedWritesOf(snapshot: KernelInputSnapshotV1, probe: KisFact): readonly WriteOpening[] {
  if (!isAuthorityWrite(snapshot, probe)) return []
  const runWide = runWideIdsOf(snapshot)
  return writeOpeningsOf(snapshot, probe, f => !runWide.has(f.exchangeId)).filter(
    w => bearsOn(snapshot, probe, w) && !isOwnStepUp(snapshot, probe, w.before),
  )
}

/** The run-wide siblings no claim field cites: they share no clock with the round. */
function runWideIdsOf(snapshot: KernelInputSnapshotV1): ReadonlySet<string> {
  const cited = claimReferencedIds(snapshot)
  return new Set((snapshot.claims.priorRunGrants ?? []).filter(id => !cited.has(id)))
}

/**
 * Nothing else the capsule recorded separates the two answers, and no other read of it disagrees. The capsule cannot place a
 * run-wide write against its round, so `isApart` says which of those ran elsewhere in the run. The window's own two answers
 * were read already (`isServed`); another one with only errors, a service that timed out, takes nothing back.
 */
function isAloneInCapsule(
  snapshot: KernelInputSnapshotV1,
  window: ReadWindow,
  isApart: (runWide: KisFact) => boolean,
): boolean {
  const runWide = runWideIdsOf(snapshot)
  const between = window.between.filter(w => !runWide.has(w.exchangeId) || !isApart(w))
  const isRefused = (f: KisFact): boolean => isPolicyRefusalOf(snapshot, f, f)
  return isLetThrough(window.after)
    ? flipped({ ...window, between }, isRefused, isLetThrough)
    : flipped({ ...window, between }, isLetThrough, isRefused)
}

/**
 * The round alone shows the claim's write move somebody's access (`AuthorityChange`). Where run-wide writes fell, and
 * whether a principal that lost a read still had its session, is left to the record.
 */
export function changesAuthorityOn(snapshot: KernelInputSnapshotV1, probe: KisFact): boolean {
  const windows = [...openedWindowsOf(snapshot, probe), ...withdrawnWindowsOf(snapshot, probe)]
  return (
    windows.some(w => isAloneInCapsule(snapshot, w, () => true)) ||
    openedWritesOf(snapshot, probe).length > 0
  )
}

/** The run's flip between exactly these two answers, whichever of them refused. */
const isFlipOf =
  ({ before, after }: ReadWindow) =>
  ({ refusedExchangeId, servedExchangeId, direction }: AuthorityFlip): boolean => {
    const [first, last] =
      direction === 'granted'
        ? [refusedExchangeId, servedExchangeId]
        : [servedExchangeId, refusedExchangeId]
    return first === before.exchangeId && last === after.exchangeId
  }

function granteeOf(probe: KisFact, reader: string): AuthorityGrantee {
  if (reader !== probe.actorPersona) return { kind: 'persona', handle: reader }
  return issuesCredential(probe) ? { kind: 'issued_credential' } : { kind: 'actor' }
}

/** The two answers and the claim's write as the run recorded them, on one attested universe and in that order. */
interface RecordedChange {
  readonly forkId: string
  readonly cause: AuthorityRow
  readonly first: AuthorityRow
  readonly last: AuthorityRow
  readonly placeOf: (id: string) => number
}

function recordedChangeOf(
  { probe, record }: AuthorityGainInput,
  { before, after }: Pick<ReadWindow, 'before' | 'after'>,
): RecordedChange | null {
  const placeOf = (id: string): number => record.rows.findIndex(r => r.id === id)
  const places = [before, probe, after].map(f => placeOf(f.exchangeId))
  const [first, cause, last] = places.map(at => record.rows[at])
  if (first === undefined || cause === undefined || last === undefined) return null
  const { forkId } = cause
  if (forkId === null || first.forkId !== forkId || last.forkId !== forkId) return null
  return { forkId, cause, first, last, placeOf }
}

/** The recorded writes that may have landed on the universe; one of no attested universe may be of any, so it counts too. */
const landedWritesOf = ({ rows }: AuthorityRecord, forkId: string): readonly AuthorityRow[] =>
  rows.filter(
    r =>
      (r.forkId === forkId || r.forkId === null) &&
      !isSafeMethod(r.method) &&
      statusMayHaveLanded(r.status),
  )

/** The recorded answers to the question `row` asked, on its own universe. */
function sameReadsOf({ rows }: AuthorityRecord, row: AuthorityRow): readonly AuthorityRow[] {
  const asked = askedKeyOf(row)
  return rows.filter(r => r.forkId === row.forkId && askedKeyOf(r) === asked)
}

/** The row shows that its caller holds the access: a cut answer does, one with no data for its call does not. */
function isServedRow({ reading }: AuthorityRow): boolean {
  switch (reading) {
    case 'served':
    case 'served_unread':
      return true
    case 'unanswered':
    case 'refused':
    case 'refused_document':
    case 'login':
    case 'other':
      return false
    default:
      return assertNever(reading, 'WireReading')
  }
}

/** The row turned its caller away: one with no data for its call, or that failed, leaves open whether the read is public. */
function isWithheldRow({ reading }: AuthorityRow): boolean {
  switch (reading) {
    case 'refused':
    case 'refused_document':
    case 'login':
      return true
    case 'served':
    case 'served_unread':
    case 'unanswered':
    case 'other':
      return false
    default:
      return assertNever(reading, 'WireReading')
  }
}

/** The recorded refusal of the read `row` asked to a caller without a credential, if none was ever served it. */
function anonRefusalOf(record: AuthorityRecord, row: AuthorityRow): AuthorityRow | null {
  const anonymous = sameReadsOf(record, row).filter(r => r.isAnonymous)
  return anonymous.every(isWithheldRow) ? (anonymous[0] ?? null) : null
}

/** The recorded flip across the claim's write alone, its served side a real serve (`isServedRow`), and the persona whose access it moved. */
function soleFlipOf(
  input: AuthorityGainInput,
  window: ReadWindow,
): (RecordedChange & { readonly persona: string }) | null {
  const { snapshot, record } = input
  const placed = recordedChangeOf(input, window)
  if (placed === null) return null
  const { forkId, cause, first, last, placeOf } = placed
  const isEarlier = (w: KisFact): boolean => {
    const at = placeOf(w.exchangeId)
    return at >= 0 && at < placeOf(first.id)
  }
  if (!isAloneInCapsule(snapshot, window, isEarlier)) return null
  const flip = record.flips.find(f => f.forkId === forkId && isFlipOf(window)(f))
  if (flip === undefined || flip.persona === null) return null
  if (!isServedRow(flip.direction === 'granted' ? last : first)) return null
  if (flip.writesBetween.some(id => id !== cause.id)) return null
  return flip.writesBetween.includes(cause.id) ? { ...placed, persona: flip.persona } : null
}

/** The row was sent by neither the actor nor `persona`, under any handle of their accounts: an API token is its owner too. */
const isThirdTo =
  ({ snapshot, probe }: AuthorityGainInput, persona: string) =>
  ({ personaHandle: handle }: AuthorityRow): boolean =>
    handle !== null &&
    [persona, probe.actorPersona].every(p => p === null || !sharesAccount(snapshot, handle, p))

/** The same read was served to a third principal, and never to a caller without a credential. */
function readOpenedOf(input: AuthorityGainInput, window: ReadWindow): AuthorityGain | null {
  const { probe, record } = input
  const flip = soleFlipOf(input, window)
  if (flip === null) return null
  const anon = anonRefusalOf(record, flip.first)
  const isThird = isThirdTo(input, flip.persona)
  const superior = sameReadsOf(record, flip.first).find(
    r => !r.isAnonymous && isServedRow(r) && isThird(r),
  )
  if (anon === null || superior === undefined) return null
  return {
    ...{ kind: 'authority_gain', change: 'read_opened', causeExchangeId: flip.cause.id },
    beforeRefusedExchangeId: flip.first.id,
    afterServedExchangeId: flip.last.id,
    grantee: granteeOf(probe, flip.persona),
    superiorServedExchangeId: superior.id,
    anonRefusedExchangeId: anon.id,
  }
}

/**
 * The claim's write, and no other, took a read from another principal. Before any further write landed, a third principal was
 * still served that read (it was not closed for everybody), and the one that lost it was served some other read that is
 * refused without a credential (its session had not lapsed; a public page would answer a dead one too).
 */
function readWithdrawnOf(input: AuthorityGainInput, window: ReadWindow): AuthorityGain | null {
  const { record } = input
  const flip = soleFlipOf(input, window)
  if (flip === null) return null
  const { forkId, cause, first, last, placeOf, persona } = flip
  const next = landedWritesOf(record, forkId).find(w => placeOf(w.id) > placeOf(cause.id))
  const quiet = record.rows
    .slice(placeOf(cause.id) + 1, next === undefined ? undefined : placeOf(next.id))
    .filter(r => r.forkId === forkId && !r.isAnonymous && isServedRow(r))
  const asked = askedKeyOf(first)
  const isThird = isThirdTo(input, persona)
  const superior = quiet.find(r => askedKeyOf(r) === asked && isThird(r))
  const alive = quiet.find(
    r =>
      r.personaHandle === persona &&
      placeOf(r.id) > placeOf(last.id) &&
      anonRefusalOf(record, r) !== null,
  )
  if (superior === undefined || alive === undefined) return null
  return {
    ...{ kind: 'authority_gain', change: 'read_withdrawn', causeExchangeId: cause.id },
    beforeServedExchangeId: first.id,
    afterRefusedExchangeId: last.id,
    superiorServedExchangeId: superior.id,
    victimSessionAliveId: alive.id,
  }
}

/** The claim's write is the only one the run recorded between the refused write and the same one that landed. */
function writeOpenedOf(input: AuthorityGainInput, opening: WriteOpening): AuthorityGain | null {
  const { snapshot, probe, record } = input
  const { before, after, persistence } = opening
  const placed = recordedChangeOf(input, opening)
  if (placed === null || before.actorPersona === null) return null
  const { forkId, cause, first, last, placeOf } = placed
  const [from, at, to] = [first, cause, last].map(r => placeOf(r.id)) as [number, number, number]
  if (from >= at || at >= to) return null
  const isBetween = (id: string): boolean => placeOf(id) > from && placeOf(id) < to
  if (landedWritesOf(record, forkId).some(w => w.id !== cause.id && isBetween(w.id))) return null
  // A run-wide write the record never placed may have run anywhere.
  const runWide = runWideIdsOf(snapshot)
  const isUnplaced = (f: KisFact): boolean =>
    runWide.has(f.exchangeId) &&
    statusMayHaveLanded(f.status) &&
    !decodedRequestOf(f).isReadOperation &&
    placeOf(f.exchangeId) < 0
  if (snapshot.facts.some(isUnplaced)) return null
  return {
    ...{ kind: 'authority_gain', change: 'persisted_write_opened', causeExchangeId: cause.id },
    beforeRefusedExchangeId: before.exchangeId,
    afterServedExchangeId: after.exchangeId,
    grantee: granteeOf(probe, before.actorPersona),
    persistence,
  }
}

/**
 * The access the claim's write moved, or `null` on any doubt: a gain first, then a loss. The run recorded the two answers,
 * the write and the controls on one attested universe, and no other landed write between the answers (one of no attested
 * universe may be of any, so it counts as another).
 */
export function authorityGainEffectOf(input: AuthorityGainInput): AuthorityGain | null {
  const { snapshot, probe } = input
  for (const window of openedWindowsOf(snapshot, probe)) {
    const gain = readOpenedOf(input, window)
    if (gain !== null) return gain
  }
  for (const opening of openedWritesOf(snapshot, probe)) {
    const gain = writeOpenedOf(input, opening)
    if (gain !== null) return gain
  }
  for (const lost of withdrawnWindowsOf(snapshot, probe)) {
    const loss = readWithdrawnOf(input, lost)
    if (loss !== null) return loss
  }
  return null
}

/**
 * What another landed write leaves open about a read that opened across the claim's write: nobody can tell which did it.
 *   - `may_authorise_probe`: the read opened to the actor, and the other write ran before the probe, so it may be what let the
 *     probe through. No other change the probe made may be credited beside it;
 *   - `cause_in_doubt`: the read opened to somebody else, or the other write ran after the probe. Only that gain is in doubt.
 */
export type ContestedGain =
  | { readonly kind: 'uncontested' }
  | {
      readonly kind: 'may_authorise_probe' | 'cause_in_doubt'
      readonly flip: AuthorityFlip
      /** The landed writes between the two answers, the claim's own left out. */
      readonly otherWrites: readonly string[]
    }

function contestOf(
  { snapshot, probe, record }: AuthorityGainInput,
  window: ReadWindow,
): ContestedGain {
  const flip = record.flips.find(isFlipOf(window))
  const otherWrites = flip?.writesBetween.filter(id => id !== probe.exchangeId) ?? []
  if (flip === undefined || otherWrites.length === 0) return { kind: 'uncontested' }
  const [actor, reader] = [probe.actorPersona, window.before.actorPersona]
  // An API token of the actor's is the actor as well.
  const isOwn = actor !== null && reader !== null && sharesAccount(snapshot, reader, actor)
  const placeOf = (id: string): number => record.rows.findIndex(r => r.id === id)
  const isEarlier = otherWrites.some(id => placeOf(id) < placeOf(probe.exchangeId))
  return { kind: isOwn && isEarlier ? 'may_authorise_probe' : 'cause_in_doubt', flip, otherWrites }
}

/**
 * Of every read that opened, one that may have authorised the probe speaks first, wherever it stands: no other principal's
 * read hides it. Else the first one speaks. A contested loss of another principal explains nothing. Here a read let through
 * with only errors counts: it credits nobody, but the other write may still have authorised the probe.
 */
export function contestedGainOf(input: AuthorityGainInput): ContestedGain {
  const contests = letThroughWindowsOf(input.snapshot, input.probe).map(w =>
    contestOf(input, w))
  return (
    contests.find(c => c.kind === 'may_authorise_probe') ?? contests[0] ?? { kind: 'uncontested' }
  )
}

/**
 * The exchanges whose answer may have handed the write a value it presents (an invite, the mail that carried it), by id. The
 * claim cites none of them, and none was provably sent after the write.
 */
export function issuancesBehind(
  snapshot: KernelInputSnapshotV1,
  causeExchangeId: string,
  routes: DeclaredRouteReader,
): readonly KisFact[] {
  const cause = snapshot.facts.find(f => f.exchangeId === causeExchangeId)
  if (cause === undefined) return []
  const cited = claimReferencedIds(snapshot)
  const runWide = runWideIdsOf(snapshot)
  return snapshot.facts.filter(
    f =>
      !cited.has(f.exchangeId) &&
      outcomeIsOk(foldStatus(f.status)) &&
      !surelyBefore(cause, f, !runWide.has(f.exchangeId)) &&
      !handedNothingTo(f, cause, routes, NO_OWN_STATE),
  )
}
