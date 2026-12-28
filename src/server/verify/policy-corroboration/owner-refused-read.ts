/**
 * Whether the application refused the owner of a record its own read of that record: then the read guard draws a role line
 * its owner is on the wrong side of, and no owner scope explains it. Pure over recorded host facts.
 */
import { foldStatus, outcomeIsOk } from '../../protocol/wire-outcome.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { kisQueryPairsOf } from '../replay/kis-capsule-arms.ts'
import type { RequestObject } from './denial-object-binding.ts'
import { answersObject, pathObjectOf, stateBeforeProbeOf } from './pre-write-owner.ts'
import { decodedRequestOf, isAnonymousKisFact } from './wire-facts.ts'

const segmentsOf = (f: KisFact): readonly string[] => f.path.split('/').filter(Boolean)

/** The recorded path can be the whole request line: a query on it hides no read of the record. */
const withoutQuery = (f: KisFact): KisFact =>
  f.path.includes('?') ? { ...f, path: f.path.split('?', 1)[0]! } : f

/** `f` asks for the very record on the probe's own path, or on the path the probe's action hangs under. */
const isOnProbePath = (f: KisFact, probe: KisFact): boolean => {
  const wanted = segmentsOf(probe)
  return segmentsOf(f).every((segment, i) => segment === wanted[i])
}

/**
 * The actor owned the record (`stated` says so) and was still answered `403` on a plain read of it, while another persona
 * was served the identical read. Fails closed, so the ownership stands as the whole answer, when:
 *   - the refusal may predate the ownership, or another write on the record may fall between either read and the probe;
 *   - the read carried a query, which may be what was refused, or named the record under another container;
 *   - any recorded read served the actor this record.
 */
export function isOwnerRefusedRead(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact & { readonly actorPersona: string },
  probed: RequestObject,
  /** The exchange that stated the owner. */
  stated: KisFact,
): boolean {
  const object = pathObjectOf(probed)
  if (object === null) return false
  const { near, precedes, holdsUntilProbe } = stateBeforeProbeOf(snapshot, probe, object)
  const reads = near.filter(
    f =>
      decodedRequestOf(f).isReadOperation &&
      !isAnonymousKisFact(snapshot, f) &&
      answersObject(withoutQuery(f), object),
  )
  const isServed = (f: KisFact): boolean => outcomeIsOk(foldStatus(f.status))
  const isOwn = (f: KisFact): boolean => f.actorPersona === probe.actorPersona
  if (reads.some(f => isOwn(f) && isServed(f))) return false
  const ownedAt = (f: KisFact): boolean =>
    decodedRequestOf(stated).isReadOperation || precedes(stated, f)
  const plain = reads.filter(
    f =>
      kisQueryPairsOf(f).length === 0 &&
      !f.path.includes('?') &&
      isOnProbePath(f, probe) &&
      ownedAt(f) &&
      holdsUntilProbe(f),
  )
  return plain.some(
    refused =>
      isOwn(refused) &&
      foldStatus(refused.status).kind === 'forbidden' &&
      plain.some(f => !isOwn(f) && isServed(f) && f.path === refused.path),
  )
}
