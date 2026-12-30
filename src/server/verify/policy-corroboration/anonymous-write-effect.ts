/**
 * What a write sent with no credential at all changed for a signed-in principal: the one effect that opens a Tier 2 review
 * of a missing-authentication claim no anonymous refusal of the same route stands beside (an event receiver has none to
 * show). Pure over the sealed facts: any doubt is `null`, and an answer alone (`200 {"received":true}`) is no effect.
 *
 * One principal's reads of one target before and after the probe must show one of:
 *   - `rewritten`: a value the probe sent, or the acted object changed (`firstDeltaOf`, unchanged);
 *   - `unlocked`: a `403` that turned into served data;
 *   - `deleted`: a served record that turned into `404` / `410`, where the probe itself named the id its path carries.
 * The last two show no value of the probe's, so no other write may have run between the two reads, and every earlier and
 * later read that no write separates from them has to agree. A lapsed session (`401`) is none of the three.
 *
 * The state must not be public: a read target an anonymous caller was served is set aside. Whether the route is open by
 * design (a contact form, a mailed code) looks the same on the wire, so it stays the reviewer's question.
 */
import { CREDENTIAL_HEADERS } from '../../core/http/credential-headers.ts'
import { headerCI } from '../../core/http/header-read.ts'
import { foldStatus, outcomeIsNotFound, outcomeIsOk } from '../../protocol/wire-outcome.ts'
import { routeEffectPlaneOf } from '../coding-prove/prove-oracle-routing.ts'
import {
  kisOracleIdentityOf,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../replay/kernel-input-snapshot.ts'
import {
  firstDeltaOf,
  pathIdsOf,
  readWindowsOf,
  sentScalarsOf,
  stateLeavesOf,
  type ReadbackChange,
  type ReadWindow,
} from './readback-delta.ts'
import { factScopeOf } from './verdict-facts-shared.ts'
import {
  decodedRequestOf,
  isAnonymousKisFact,
  isSameOperation,
  publicServeRefutes,
  servesProbeAnonymously,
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

/** The request is recorded with its headers, and none of them carries a credential. */
const isCredentialFree = (snapshot: KernelInputSnapshotV1, f: KisFact): boolean =>
  isAnonymousKisFact(snapshot, f) &&
  f.requestHeaders !== undefined &&
  [...CREDENTIAL_HEADERS].every(name => headerCI(f.requestHeaders, name) === '')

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

/** The answer flipped from `was` to `is` across the probe, with nothing else to blame and no read that disagrees. */
function flipped(
  { befores, afters, before, after, between, mayBeSeparated }: ReadWindow,
  was: (f: KisFact) => boolean,
  is: (f: KisFact) => boolean,
): boolean {
  const all = (reads: readonly KisFact[], near: KisFact, holds: (f: KisFact) => boolean) =>
    holds(near) && reads.every(f => f === near || holds(f) || mayBeSeparated(f, near))
  return between.length === 0 && all(befores, before, was) && all(afters, after, is)
}

/** `read` addresses, by an id in its path, a record the probe named in its own arguments. */
function namesSentRecord(read: KisFact, probe: KisFact): boolean {
  const sent = new Set((sentScalarsOf(probe) ?? []).map(([, value]) => String(value)))
  return pathIdsOf(read).some(id => sent.has(id.slice(id.indexOf(':') + 1)))
}

function flipOf(window: ReadWindow, probe: KisFact): AnonymousWriteEffect | null {
  const { before, after } = window
  const effectOf = (kind: 'unlocked' | 'deleted', served: KisFact): AnonymousWriteEffect | null => {
    const [first, ...rest] = (stateLeavesOf(served) ?? []).map(([path]) => path.join('.'))
    return first === undefined ? null : { kind, before, after, changed: [first, ...rest] }
  }
  if (flipped(window, isForbidden, isServed)) return effectOf('unlocked', after)
  return flipped(window, isServed, isGone) && namesSentRecord(before, probe)
    ? effectOf('deleted', before)
    : null
}

/** What the credential-free write `probe` changed for a signed-in principal, or `null`. */
export function anonymousWriteEffectOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
): AnonymousWriteEffect | null {
  if (!claimsAnonymousAccess(snapshot) || !isCredentialFree(snapshot, probe)) return null
  if (!isServed(probe) || decodedRequestOf(probe).isReadOperation) return null
  const isPrivate = (read: KisFact): boolean => !servedAnonymously(snapshot, read)
  const rewritten = firstDeltaOf(snapshot, probe, isPrivate)
  if (rewritten !== null) return { kind: 'rewritten', ...rewritten }
  for (const window of readWindowsOf(snapshot, probe)) {
    const effect = isPrivate(window.before) ? flipOf(window, probe) : null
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
