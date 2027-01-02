/**
 * What a write sent with no credential at all changed for a signed-in principal: the one effect that opens a Tier 2 review
 * of a missing-authentication claim no anonymous refusal of the same route stands beside (an event receiver has none to
 * show). Pure over the sealed facts: any doubt is `null`, and an answer alone (`200 {"received":true}`, a `303`) is no effect.
 *
 * One principal's reads of one target before and after the probe must show one of:
 *   - `rewritten`: a value the probe sent, or the acted object changed (`firstDeltaOf`);
 *   - `unlocked`: a `403` that turned into served data;
 *   - `deleted`: a served record that turned into `404` / `410`, where the probe itself named that record (`actedObjectOf`).
 * The last two show no value of the probe's, so no other write may have run between the two reads, and every earlier and
 * later read that no write separates from them has to agree. A lapsed session (`401`) is none of the three.
 *
 * The state must not be public: a read target an anonymous caller was served is set aside. Whether the route is open by
 * design (a contact form, a mailed code) looks the same on the wire, so it stays the reviewer's question.
 */
import { foldStatus, outcomeIsNotFound, outcomeIsOk } from '../../protocol/wire-outcome.ts'
import { routeEffectPlaneOf } from '../coding-prove/prove-oracle-routing.ts'
import { mayHaveLandedWrite } from '../coding-prove/support/wire-reading.ts'
import {
  kisOracleIdentityOf,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../replay/kernel-input-snapshot.ts'
import { isCredentialFree } from './anonymous-read-corroboration.ts'
import {
  actedObjectOf,
  firstDeltaOf,
  flipped,
  readWindowsOf,
  type ReadbackChange,
  type ReadWindow,
} from './readback-delta.ts'
import { mayRideSessionOfReader } from './session-holder.ts'
import { factScopeOf } from './verdict-facts-shared.ts'
import {
  decodedRequestOf,
  isAnonymousKisFact,
  isSameOperation,
  outcomeExchangeOf,
  publicServeRefutes,
  servesProbeAnonymously,
  stateLeavesOf,
} from './wire-facts.ts'

export interface AnonymousWriteEffect extends ReadbackChange {
  readonly kind: 'rewritten' | 'unlocked' | 'deleted'
}

/** The probe and the two reads of one signed-in principal around it, by exchange id: never what the change means. */
export interface AnonymousWriteRefs {
  readonly probe: string
  readonly before: string
  readonly after: string
}

/** The claim is that the anonymous request itself should have been refused: a public answer never refutes it. */
function claimsAnonymousAccess(snapshot: KernelInputSnapshotV1): boolean {
  const oracle = kisOracleIdentityOf(snapshot)
  return (
    factScopeOf(oracle) === 'access_control' &&
    routeEffectPlaneOf(oracle) === 'state' &&
    !publicServeRefutes(snapshot)
  )
}

const servedAnonymously = (snapshot: KernelInputSnapshotV1, read: KisFact): boolean =>
  snapshot.facts.some(
    f =>
      f.path === read.path &&
      isAnonymousKisFact(snapshot, f) &&
      isSameOperation(f, read, null) &&
      servesProbeAnonymously(snapshot, f, read),
  )

const isServed = (f: KisFact): boolean => outcomeIsOk(foldStatus(f.status))
const isForbidden = (f: KisFact): boolean => foldStatus(f.status).kind === 'forbidden'
const isGone = (f: KisFact): boolean => outcomeIsNotFound(foldStatus(f.status))

function flipOf(
  snapshot: KernelInputSnapshotV1,
  window: ReadWindow,
  probe: KisFact,
): AnonymousWriteEffect | null {
  const { before, after } = window
  const effectOf = (kind: 'unlocked' | 'deleted', served: KisFact): AnonymousWriteEffect | null => {
    const shown = stateLeavesOf(served)
    if (shown.kind !== 'state') return null
    const [first, ...rest] = shown.leaves.map(([path]) => path.join('.'))
    return first === undefined ? null : { kind, before, after, changed: [first, ...rest] }
  }
  if (flipped(window, isForbidden, isServed)) return effectOf('unlocked', after)
  // Whether the id is of that record may be left in doubt: the flip itself is shown, and the reviewer weighs it.
  return flipped(window, isServed, isGone) &&
    actedObjectOf(snapshot, before, probe, 'possible') !== 'unnamed'
    ? effectOf('deleted', before)
    : null
}

/** What the credential-free write `probe` changed for a signed-in principal, or `null`. */
export function anonymousWriteEffectOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
): AnonymousWriteEffect | null {
  if (!claimsAnonymousAccess(snapshot) || !isCredentialFree(snapshot, probe)) return null
  // A form write answers with a redirect; one to the login page turned the caller away.
  if (!mayHaveLandedWrite(outcomeExchangeOf(probe)) || decodedRequestOf(probe).isReadOperation)
    return null
  // The broker adds a jar's cookie after the recorded request headers, so only the sealed custody shows that session.
  const isPrivate = (read: KisFact): boolean =>
    !servedAnonymously(snapshot, read) && !mayRideSessionOfReader(snapshot, probe, read)
  const rewritten = firstDeltaOf(snapshot, probe, isPrivate)
  if (rewritten !== null)
    return { kind: isGone(rewritten.after) ? 'deleted' : 'rewritten', ...rewritten }
  for (const window of readWindowsOf(snapshot, probe)) {
    const effect = isPrivate(window.before) ? flipOf(snapshot, window, probe) : null
    if (effect !== null) return effect
  }
  return null
}

/** The recorded exchanges a reader is shown for that effect; `null`: the capsule seals none. */
export function anonymousWriteRefsOf(snapshot: KernelInputSnapshotV1): AnonymousWriteRefs | null {
  const probe = snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)
  const effect = probe === undefined ? null : anonymousWriteEffectOf(snapshot, probe)
  return effect === null
    ? null
    : {
        probe: snapshot.claims.probe,
        before: effect.before.exchangeId,
        after: effect.after.exchangeId,
      }
}
