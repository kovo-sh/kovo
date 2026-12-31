/**
 * The access a write gave somebody: the same read of one principal was refused before the write and served after it, and
 * nothing else on that state may have moved the line. The application answers such a write with a bare success, and the
 * reader could not read the state before it, so no readback delta shows the change (`readback-delta.ts`).
 *
 * Two questions, asked at two times:
 *   - `opensAuthorityOn`, over the sealed capsule alone: is the lead worth keeping (`lead-admission-control-gap.ts`)?
 *   - `authorityGainEffectOf`, over the run's own record as well: is it a live effect (`thin-wire-effect.ts`)? A write of
 *     another worker is on no capsule, so without that record the answer is always `null`.
 *
 * Whether the application meant anybody to make that write (an open team, an accepted invite) looks the same on the wire,
 * so it stays the reviewer's question. An exchange that handed the write a value it presents is shown beside it
 * (`issuancesBehind`).
 */
import { assertNever } from '../../../shared/run-status.ts'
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
} from './authority-flips.ts'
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
import { surelyBefore } from './grant-candidates.ts'
import { namingIdentitiesOf, recordedPrincipalIdsOf } from './prober-recipient.ts'
import {
  flipped,
  pathIdsOf,
  readWindowsOf,
  sentScalarsOf,
  type ReadWindow,
} from './readback-delta.ts'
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
} from './wire-facts.ts'

/** Who holds the access now: the writer itself, another recorded persona, or whoever holds the credential the write issued. */
export type AuthorityGrantee =
  | { readonly kind: 'actor' }
  | { readonly kind: 'persona'; readonly handle: string }
  | { readonly kind: 'issued_credential' }

/** The exchanges that show it, by id. */
export interface AuthorityGain {
  readonly kind: 'authority_gain'
  /** The claim's own probe, and the only write between the two reads. */
  readonly causeExchangeId: string
  readonly beforeRefusedExchangeId: string
  readonly afterServedExchangeId: string
  readonly grantee: AuthorityGrantee
  /** A third principal was served the same read: it exists, and somebody was meant to hold it. */
  readonly superiorServedExchangeId: string
  /** The same read was refused without a credential: it is not public. */
  readonly anonRefusedExchangeId: string
}

export interface AuthorityGainInput {
  readonly snapshot: KernelInputSnapshotV1
  readonly probe: KisFact
  readonly record: AuthorityRecord
}

const isServed = (f: KisFact): boolean =>
  outcomeIsOk(foldStatus(f.status)) && !isTypedForbiddenFact(f)

/** Every recorded id of `handle` that a request may name it by. */
function identitiesOf(snapshot: KernelInputSnapshotV1, handle: string): ReadonlySet<string> {
  const recorded = recordedPrincipalIdsOf(snapshot, []).get(handle) ?? []
  return new Set([...namingIdentitiesOf(snapshot, handle), ...[...recorded].map(selfIdNorm)])
}

/**
 * The write bears on what `read` asked: one resource family, an object both requests name, or the reader itself. A write
 * that names none of them (a caller's own avatar) merely ran between two reads whose line a background job moved. A bare
 * number names the reader in the path alone: in a body it is as likely a size or a count.
 */
function bearsOnRead(snapshot: KernelInputSnapshotV1, write: KisFact, read: KisFact): boolean {
  if (inFlippedFamily(read.path, write.path) || inFlippedFamily(write.path, read.path)) return true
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

/** The reads around the claim's write that were refused before it and served after it, on something it bears on. */
function openedWindowOf(snapshot: KernelInputSnapshotV1, probe: KisFact): ReadWindow | null {
  const oracle = kisOracleIdentityOf(snapshot)
  if (factScopeOf(oracle) !== 'access_control' || routeEffectPlaneOf(oracle) !== 'state')
    return null
  if (probe.actorPersona === null || isAnonymousKisFact(snapshot, probe)) return null
  if (decodedRequestOf(probe).isReadOperation || !mayHaveLandedWrite(outcomeExchangeOf(probe)))
    return null
  const opened = readWindowsOf(snapshot, probe).find(
    ({ before, after }) =>
      isPolicyRefusalOf(snapshot, before, before) &&
      isServed(after) &&
      bearsOnRead(snapshot, probe, before),
  )
  return opened === undefined || submitsOwnFactor(snapshot, probe) ? null : opened
}

/** The run-wide siblings no claim field cites: they share no clock with the round. */
function runWideIdsOf(snapshot: KernelInputSnapshotV1): ReadonlySet<string> {
  const cited = claimReferencedIds(snapshot)
  return new Set((snapshot.claims.priorRunGrants ?? []).filter(id => !cited.has(id)))
}

/**
 * Nothing else the capsule recorded separates the two answers, and no other read of it disagrees. The capsule cannot place a
 * run-wide write against its round, so `isApart` says which of those ran elsewhere in the run.
 */
function isAloneInCapsule(
  snapshot: KernelInputSnapshotV1,
  window: ReadWindow,
  isApart: (runWide: KisFact) => boolean,
): boolean {
  const runWide = runWideIdsOf(snapshot)
  const between = window.between.filter(w => !runWide.has(w.exchangeId) || !isApart(w))
  return flipped({ ...window, between }, f => isPolicyRefusalOf(snapshot, f, f), isServed)
}

/** The round alone shows the claim's write open a read refused before it; where run-wide writes fell is left to the record. */
export function opensAuthorityOn(snapshot: KernelInputSnapshotV1, probe: KisFact): boolean {
  const window = openedWindowOf(snapshot, probe)
  return window !== null && isAloneInCapsule(snapshot, window, () => true)
}

/** A flip that refused by status or type is a policy line whatever its method: a protocol read may be sent over `POST`. */
const isFlipOf =
  ({ before, after }: ReadWindow) =>
  (flip: AuthorityFlip): boolean =>
    flip.direction === 'granted' &&
    flip.refusedExchangeId === before.exchangeId &&
    flip.servedExchangeId === after.exchangeId

function granteeOf(probe: KisFact, reader: string): AuthorityGrantee {
  if (reader !== probe.actorPersona) return { kind: 'persona', handle: reader }
  return issuesCredential(probe) ? { kind: 'issued_credential' } : { kind: 'actor' }
}

/**
 * The access the claim's write gave, or `null` on any doubt. The run recorded the two answers, the write and both controls
 * on one attested universe, and no other landed write between the answers (one of no attested universe may be of any, so it
 * counts as another). The same read was served to a third principal, and never to a caller without a credential.
 */
export function authorityGainEffectOf({
  snapshot,
  probe,
  record,
}: AuthorityGainInput): AuthorityGain | null {
  const window = openedWindowOf(snapshot, probe)
  if (window === null) return null
  const { before, after } = window
  const placeOf = (f: KisFact): number => record.rows.findIndex(r => r.id === f.exchangeId)
  const rowOf = (f: KisFact) => record.rows[placeOf(f)]
  const [cause, refused, served] = [rowOf(probe), rowOf(before), rowOf(after)]
  if (cause === undefined || refused === undefined || served === undefined) return null
  const isEarlier = (w: KisFact): boolean => placeOf(w) >= 0 && placeOf(w) < placeOf(before)
  if (!isAloneInCapsule(snapshot, window, isEarlier)) return null
  const { forkId } = cause
  if (forkId === null || refused.forkId !== forkId || served.forkId !== forkId) return null
  const flip = record.flips.find(f => f.forkId === forkId && isFlipOf(window)(f))
  if (flip === undefined || flip.persona === null) return null
  if (flip.writesBetween.some(id => id !== cause.id)) return null
  if (!flip.writesBetween.includes(cause.id)) return null
  const asked = askedKeyOf(refused)
  const sameRead = record.rows.filter(r => r.forkId === forkId && askedKeyOf(r) === asked)
  const anonymous = sameRead.filter(r => r.isAnonymous)
  const [anon] = anonymous
  const isPrivate = anonymous.every(
    r => r.reading === 'refused' || r.reading === 'refused_document' || r.reading === 'login',
  )
  const superior = sameRead.find(
    r =>
      !r.isAnonymous &&
      r.reading === 'served' &&
      r.personaHandle !== flip.persona &&
      r.personaHandle !== probe.actorPersona,
  )
  if (anon === undefined || !isPrivate || superior === undefined) return null
  return {
    kind: 'authority_gain',
    causeExchangeId: cause.id,
    beforeRefusedExchangeId: refused.id,
    afterServedExchangeId: served.id,
    grantee: granteeOf(probe, flip.persona),
    superiorServedExchangeId: superior.id,
    anonRefusedExchangeId: anon.id,
  }
}

/** The run's flip across the claim's write that another landed write may explain as well: nobody can tell which did. */
export function contestedGainOf({
  snapshot,
  probe,
  record,
}: AuthorityGainInput): AuthorityFlip | null {
  const window = openedWindowOf(snapshot, probe)
  if (window === null) return null
  const flip = record.flips.find(isFlipOf(window))
  return flip?.writesBetween.some(id => id !== probe.exchangeId) ? flip : null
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
