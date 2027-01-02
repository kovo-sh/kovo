/**
 * Whom the host attests as the other side of the probed object, apart from the prober: read off claims, mint custody and
 * recorded creates alone, never off a role, a route word or a field name. Pure over the sealed facts.
 */
import { isDeepStrictEqual } from 'node:util'
import { foldStatus, outcomeIsOk } from '../../protocol/wire-outcome.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { kisQueryPairsOf } from '../replay/kis-capsule-arms.ts'
import type { RequestObject } from './denial-object-binding.ts'
import { createsObject, stateBeforeProbeOf, targetObjectOf } from './pre-write-owner.ts'
import { standaloneRecordsOf } from './prober-recipient.ts'
import { sharesAccount } from './shared-account.ts'
import {
  decodedRequestOf,
  isAnonymousKisFact,
  leafCarries,
  mintsOf,
  probeReachOf,
  responseLeavesOf,
  statusMayHaveLanded,
} from './wire-facts.ts'

/**
 * `f` reads the very URL a REST write `probe` was sent to, and the record it serves states `marker` itself: that record is
 * the probed object, however the path spells it (a slug is no id the host can tell from a route word). A record inside an
 * array is one of a listing, which a write to the same URL may only add to; another query may select another object, and one
 * path of a multiplexed endpoint names many: none of these counts.
 */
function statedByProbedUrl(f: KisFact, probe: KisFact, marker: string): boolean {
  const [read, write] = [decodedRequestOf(f), decodedRequestOf(probe)]
  const wanted = marker.toLowerCase()
  return (
    !write.isReadOperation &&
    write.transport === 'rest' &&
    read.transport === 'rest' &&
    read.isReadOperation &&
    f.origin === probe.origin &&
    f.path === probe.path &&
    isDeepStrictEqual(kisQueryPairsOf(f), kisQueryPairsOf(probe)) &&
    [...standaloneRecordsOf(f).values()].some(record =>
      Object.values(record).some(v => typeof v === 'string' && v.toLowerCase().includes(wanted)),
    )
  )
}

/**
 * A recorded answer about the probed object shows `marker`: the probe's own, the record served at the URL it writes, or
 * one naming an id the probe names.
 */
function isShownOnProbedObject(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  marker: string,
): boolean {
  const reach = probeReachOf(snapshot, probe)
  return snapshot.facts.some(f => {
    const shown = responseLeavesOf(f)
    return (
      (shown.kind === 'json' || shown.kind === 'markup') &&
      leafCarries(shown.leaves, marker) &&
      (f.exchangeId === probe.exchangeId || statedByProbedUrl(f, probe, marker) || reach.object(f))
    )
  })
}

/**
 * Who the host attests as an owner of the probed object: the writer of its anchor, and the holder of each counterparty mint.
 * Every planted seed of the run is on the ledger, so a `grant_seed` names an owner only where the object shows it.
 */
export function objectOwnersOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
): ReadonlySet<string> {
  const anchor = snapshot.facts.find(f => f.exchangeId === snapshot.claims.anchor)
  const isOwnerWrite =
    anchor !== undefined &&
    !isAnonymousKisFact(snapshot, anchor) &&
    statusMayHaveLanded(anchor.status) &&
    !decodedRequestOf(anchor).isReadOperation
  const custody = mintsOf(snapshot, probe)
  return new Set([
    ...(isOwnerWrite && anchor.actorPersona !== null ? [anchor.actorPersona] : []),
    ...snapshot.canaries.flatMap(c =>
      custody.get(c.value) === 'counterparty' &&
      (c.purpose !== 'grant_seed' || isShownOnProbedObject(snapshot, probe, c.value))
        ? [c.ownerPersona]
        : [],
    ),
  ])
}

/** The senders of a served create that surely precedes the probe and answers with the probed object's own id. */
function creatorsOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  probed: RequestObject,
): readonly string[] {
  const object = targetObjectOf(probed)
  if (object === null) return []
  const { near, precedes } = stateBeforeProbeOf(snapshot, probe, object)
  const creators = near.flatMap(f =>
    f.actorPersona !== null &&
    !isAnonymousKisFact(snapshot, f) &&
    precedes(f, probe) &&
    createsObject(f, object)
      ? [f.actorPersona]
      : [],
  )
  // Two accounts that each created a record under this id (a reused serial) leave its creator in doubt.
  return creators.every(c => sharesAccount(snapshot, c, creators[0]!)) ? creators : []
}

/** The sender of the claim's own anchor, when it was served or is a write that may have landed (a form post's redirect). */
function anchorPersonasOf(snapshot: KernelInputSnapshotV1): readonly string[] {
  const anchor = snapshot.facts.find(f => f.exchangeId === snapshot.claims.anchor)
  if (anchor === undefined || anchor.actorPersona === null) return []
  if (isAnonymousKisFact(snapshot, anchor)) return []
  const isSetUp = decodedRequestOf(anchor).isReadOperation
    ? outcomeIsOk(foldStatus(anchor.status))
    : statusMayHaveLanded(anchor.status)
  return isSetUp ? [anchor.actorPersona] : []
}

/** The holders of the counterparty mints a recorded answer about the probed object shows. */
function plantedOwnersOf(snapshot: KernelInputSnapshotV1, probe: KisFact): readonly string[] {
  const custody = mintsOf(snapshot, probe)
  return snapshot.canaries.flatMap(c =>
    custody.get(c.value) === 'counterparty' && isShownOnProbedObject(snapshot, probe, c.value)
      ? [c.ownerPersona]
      : [],
  )
}

/**
 * The personas the capsule attests on the other side of the probed object: the sender of the claim's anchor, the holder of
 * a planted value the object shows, and the object's creator. Each is stated to a reviewer as such, so this is narrower
 * than `objectOwnersOf`, which also counts a mint no answer shows. No handle of the prober's own account is among them.
 */
export function counterpartiesOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact & { readonly actorPersona: string },
  probed: RequestObject,
): readonly string[] {
  const attested = new Set([
    ...anchorPersonasOf(snapshot),
    ...plantedOwnersOf(snapshot, probe),
    ...creatorsOf(snapshot, probe, probed),
  ])
  return [...attested].filter(handle => !sharesAccount(snapshot, handle, probe.actorPersona))
}
