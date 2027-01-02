/**
 * Whom the host attests as the other side of the probed object, apart from the prober: read off claims, mint custody and
 * recorded creates alone, never off a role, a route word or a field name. Pure over the sealed facts.
 */
import { isDeepStrictEqual } from 'node:util'
import { assertNever } from '../../../shared/run-status.ts'
import { parseJsonSafe } from '../../protocol/json-path-helpers.ts'
import { foldStatus, outcomeIsOk } from '../../protocol/wire-outcome.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { kisQueryPairsOf } from '../replay/kis-capsule-arms.ts'
import type { RequestObject } from './denial-object-binding.ts'
import { readOwnExactId } from './exact-id.ts'
import { ranOnForeignFork } from './fork-universe-scope.ts'
import { perFact } from './per-fact-memo.ts'
import {
  answersObject,
  createsObject,
  recordIn,
  segmentsOf,
  stateBeforeProbeOf,
  targetObjectOf,
  type TargetObject,
} from './pre-write-owner.ts'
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
 * `f` reads the very URL a REST write `probe` was sent to: the one record it serves is the probed object, however the path
 * spells it (a slug is no id the host can tell from a route word). Another query may select another object, and one path of
 * a multiplexed endpoint names many: neither counts.
 */
function readsProbedUrl(f: KisFact, probe: KisFact): boolean {
  const [read, write] = [decodedRequestOf(f), decodedRequestOf(probe)]
  return (
    !write.isReadOperation &&
    write.transport === 'rest' &&
    read.transport === 'rest' &&
    read.isReadOperation &&
    f.origin === probe.origin &&
    f.path === probe.path &&
    isDeepStrictEqual(kisQueryPairsOf(f), kisQueryPairsOf(probe))
  )
}

/**
 * The record served at the URL `probe` writes states `marker` itself. A record inside an array is one of a listing, which a
 * write to the same URL may only add to, so it does not count.
 */
function statedByProbedUrl(f: KisFact, probe: KisFact, marker: string): boolean {
  const wanted = marker.toLowerCase()
  return (
    readsProbedUrl(f, probe) &&
    [...standaloneRecordsOf(f).values()].some(record =>
      Object.values(record).some(v => typeof v === 'string' && v.toLowerCase().includes(wanted)),
    )
  )
}

/**
 * A recorded answer that may be about the probed object shows `marker`: the probe's own, the record served at the URL it
 * writes, or one naming an id the probe names. On doubt `true`, which only sends a lead to review (`objectOwnersOf`): never
 * state it to a reviewer (`isHeldByProbedObject`).
 */
function mayBeShownOnProbedObject(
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
 * Every planted seed of the run is on the ledger, so a `grant_seed` names an owner only where the object may show it.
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
      (c.purpose !== 'grant_seed' || mayBeShownOnProbedObject(snapshot, probe, c.value))
        ? [c.ownerPersona]
        : [],
    ),
  ])
}

type JsonRecord = Readonly<Record<string, unknown>>

const isRecord = (v: unknown): v is JsonRecord =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

interface ServedRecord {
  readonly record: JsonRecord
  /** An array holds it. */
  readonly isListed: boolean
}

/** The records of a JSON answer that state their own id, none nested in another such record. */
const outermostRecordsOf = perFact((f): readonly ServedRecord[] => {
  const parsed = f.responseJson === undefined ? parseJsonSafe(f.responseBody) : null
  const root: unknown = parsed?.ok === true ? parsed.value : f.responseJson
  const out: ServedRecord[] = []
  const pending: [node: unknown, isListed: boolean][] = [[root, false]]
  for (let next = pending.pop(); next !== undefined; next = pending.pop()) {
    const [node, isListed] = next
    if (Array.isArray(node)) for (const item of node) pending.push([item, true])
    else if (isRecord(node)) {
      if (readOwnExactId(node) !== null) out.push({ record: node, isListed })
      else for (const value of Object.values(node)) pending.push([value, isListed])
    }
  }
  return out
})

/** `record` itself holds `marker`: no record it lists, and none nested in it that states an id of its own. */
function holdsMarker(record: JsonRecord, marker: string): boolean {
  const wanted = marker.toLowerCase()
  const pending: JsonRecord[] = [record]
  for (let next = pending.pop(); next !== undefined; next = pending.pop())
    for (const value of Object.values(next)) {
      const texts: readonly unknown[] = Array.isArray(value) ? value : [value]
      if (texts.some(v => typeof v === 'string' && v.toLowerCase().includes(wanted))) return true
      if (isRecord(value) && readOwnExactId(value) === null) pending.push(value)
    }
  return false
}

/** The object's own record in a served answer, a listing of its collection included. `null`: none, or two that may be it. */
function servedRecordOf(f: KisFact, object: TargetObject): JsonRecord | null {
  switch (object.kind) {
    case 'rest_path': {
      const isListing =
        decodedRequestOf(f).isReadOperation && segmentsOf(f).at(-1) === object.collection
      if (!isListing && !answersObject(f, object)) return null
      const own = outermostRecordsOf(f).filter(r => readOwnExactId(r.record) === object.id)
      return own.length === 1 ? own[0]!.record : null
    }
    case 'protocol_arg':
      return recordIn(f, object)
    default:
      return assertNever(object, 'TargetObject')
  }
}

/** The one record served at the URL `probe` writes, whatever id it states. `null`: a listing, or several. */
function recordAtProbedUrl(f: KisFact, probe: KisFact): JsonRecord | null {
  if (!readsProbedUrl(f, probe)) return null
  const [only, ...others] = outermostRecordsOf(f)
  if (only === undefined) return standaloneRecordsOf(f).get('') ?? null
  return others.length > 0 || only.isListed ? null : only.record
}

/**
 * The probed object holds `marker` for certain: the probe was answered with it, or the object's own record shows it in an
 * answer from a state the probe may have seen. Forks of one snapshot hand out the same sequential ids for different
 * objects, and another row of a listing is another object: neither counts.
 */
function isHeldByProbedObject(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  object: TargetObject | null,
  marker: string,
): boolean {
  const shown = responseLeavesOf(probe)
  if ((shown.kind === 'json' || shown.kind === 'markup') && leafCarries(shown.leaves, marker))
    return true
  return snapshot.facts.some(f => {
    if (f.exchangeId === probe.exchangeId || f.origin !== probe.origin) return false
    if (ranOnForeignFork(f, [probe]) || !outcomeIsOk(foldStatus(f.status))) return false
    const record =
      (object === null ? null : servedRecordOf(f, object)) ?? recordAtProbedUrl(f, probe)
    return record !== null && holdsMarker(record, marker)
  })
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

/** The holders of the counterparty mints the probed object holds. */
function plantedOwnersOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  probed: RequestObject,
): readonly string[] {
  const custody = mintsOf(snapshot, probe)
  const object = targetObjectOf(probed)
  return snapshot.canaries.flatMap(c =>
    custody.get(c.value) === 'counterparty' &&
    isHeldByProbedObject(snapshot, probe, object, c.value)
      ? [c.ownerPersona]
      : [],
  )
}

/**
 * The personas the capsule attests on the other side of the probed object: the sender of the claim's anchor, the holder of
 * a planted value the object holds, and the object's creator. Each is stated to a reviewer as such, so this is narrower
 * than `objectOwnersOf`, which also counts a mint no answer surely shows on it. No handle of the prober's own account is among them.
 */
export function counterpartiesOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact & { readonly actorPersona: string },
  probed: RequestObject,
): readonly string[] {
  const attested = new Set([
    ...anchorPersonasOf(snapshot),
    ...plantedOwnersOf(snapshot, probe, probed),
    ...creatorsOf(snapshot, probe, probed),
  ])
  return [...attested].filter(handle => !sharesAccount(snapshot, handle, probe.actorPersona))
}
