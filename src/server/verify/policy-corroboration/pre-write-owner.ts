/**
 * Whose record the probe acted on, as the application itself stated it before the probe: the ids the probed record's own
 * answer refers to (`"user":{"id":1}`, `"projectId":7`). What a write answers is the state it left behind, so the actor it
 * may have moved the record to is never read as the owner the record had.
 *
 * Structural only, never a field wordlist: a reference is an id-keyed field or a nested record with an id. A bare scalar
 * (`"user":1`) may be a count or a flag, so it counts only when it is the one bare field of the record holding the id a
 * recorded persona's own self record states. Which reference is the owner is the reviewer's to read.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { readOwnPrimaryId } from '../../kernel/support/shared-authz-bedrock.ts'
import { selfIdNorm } from '../../kernel/support/response-leaves.ts'
import { foldStatus, outcomeIsOk } from '../../protocol/wire-outcome.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import type { RequestObject } from './denial-object-binding.ts'
import { isExactId, readOwnExactId } from './exact-id.ts'
import { argumentReadingsOf } from './exact-object-args.ts'
import { ranOnForeignFork } from './fork-universe-scope.ts'
import { resultRecordOf, standaloneRecordsOf } from './prober-recipient.ts'
import { foldedName, leafKeyOf, pathSegmentsOf } from './referent-names.ts'
import { surelyBefore } from './recorded-window.ts'
import {
  isSameArgument,
  calledResourceOf,
  protocolArgumentsOf,
  protocolCallOf,
  referentOfArgument,
  type ProtocolArgument,
} from './protocol-call.ts'
import {
  claimReferencedIds,
  decodedRequestOf,
  objectArgsOf,
  statusMayHaveLanded,
} from './wire-facts.ts'

/** One id the probed record held before the probe, by what it refers to (folded: `projectId` -> `project`). */
export interface OwnerReference {
  readonly name: string
  readonly value: string
}

export interface PreWriteRecord {
  /** The exchange that stated it. */
  readonly exchangeId: string
  /** The single ids it stated, each under a name that stated no other. A list of ids names no owner, so none is here. */
  readonly references: readonly OwnerReference[]
  /**
   * Every id it stated under a name, alone (`projectId`) or in a list (`projectIds`). An empty set: it stated that it holds
   * none. No entry: it stated nothing readable under that name, so nobody can tell what the record held.
   */
  readonly heldIds: ReadonlyMap<string, ReadonlySet<string>>
}

/** The one object a request names. */
export type TargetObject =
  /** By its path: its collection and its id. */
  | { readonly kind: 'rest_path'; readonly collection: string; readonly id: string }
  /** By a decoded argument of its protocol call. */
  | ({ readonly kind: 'protocol_arg' } & ProtocolArgument)

export function targetObjectOf({
  bindings,
  innermost,
  arguments: [argument, ...more],
}: RequestObject): TargetObject | null {
  // A call naming several objects acts on no one of them.
  if (more.length > 0) return null
  if (argument !== undefined) return { kind: 'protocol_arg', ...argument }
  const [id, ...others] = innermost === null ? [] : (bindings.get(innermost) ?? [])
  return innermost === null || id === undefined || others.length > 0
    ? null
    : { kind: 'rest_path', collection: innermost.slice(1), id: selfIdNorm(id) }
}

/** The named segments of the request's path, its query left out. */
export const segmentsOf = (f: KisFact): readonly string[] => pathSegmentsOf(f.path).filter(Boolean)

/** `f` sends the id at all, or arguments the host cannot read: the key it is sent under need not name the object. */
function mayName(f: KisFact, id: string): boolean {
  const sent = argumentReadingsOf(objectArgsOf(f, decodedRequestOf(f)))
  if (sent === null || segmentsOf(f).some(s => selfIdNorm(s) === id)) return true
  return [...sent.values()].some(readings => readings.includes(id))
}

/** The request may act on the object: its path runs through it, or (a protocol object) it sends its id. */
function touches(f: KisFact, object: TargetObject): boolean {
  switch (object.kind) {
    case 'rest_path':
      return segmentsOf(f).some(
        (s, i, all) => s === object.collection && selfIdNorm(all[i + 1]) === object.id,
      )
    case 'protocol_arg':
      return mayName(f, object.id)
    default:
      return assertNever(object, 'TargetObject')
  }
}

/** `f` is a protocol call whose own argument names the object, and no other beside it. */
function callsFor(f: KisFact, object: ProtocolArgument): boolean {
  const call = protocolCallOf(f)
  const [own, ...others] = call === null ? [] : protocolArgumentsOf(call)
  return own !== undefined && others.length === 0 && isSameArgument(own, object)
}

/** `f` answers with the object itself: its own path, a create on its collection, or a protocol call for it. */
export function answersObject(f: KisFact, object: TargetObject): boolean {
  switch (object.kind) {
    case 'rest_path': {
      const segments = segmentsOf(f)
      return segments.at(-1) === object.collection
        ? !decodedRequestOf(f).isReadOperation
        : segments.at(-2) === object.collection && touches(f, object)
    }
    case 'protocol_arg':
      return callsFor(f, object)
    default:
      return assertNever(object, 'TargetObject')
  }
}

type JsonRecord = Readonly<Record<string, unknown>>

/**
 * The result of a protocol call that is named after the object (`updateRecord(recordId: 5)`) and states its id. Any other
 * call may answer another kind of record whose serial is the same (`latestComment(recordId: 5)`).
 */
function resultStating(f: KisFact, object: ProtocolArgument): JsonRecord | null {
  const call = protocolCallOf(f)
  const referent = referentOfArgument(object)
  if (call === null || referent === null) return null
  if (!calledResourceOf(call.opId).endsWith(referent)) return null
  const result = resultRecordOf(f)
  return result !== null && readOwnExactId(result) === object.id ? result : null
}

/** The object's own record in a whole served answer: the outermost one that states its id and stands alone. */
function recordIn(f: KisFact, object: TargetObject): JsonRecord | null {
  if (!outcomeIsOk(foldStatus(f.status)) || carriesBrokerCutMark(f.responseHeaders)) return null
  if (!answersObject(f, object)) return null
  if (object.kind === 'protocol_arg') return resultStating(f, object)
  const [own] = [...standaloneRecordsOf(f)]
    .filter(([, record]) => readOwnPrimaryId(record) === object.id)
    .toSorted(([a], [b]) => a.split('.').length - b.split('.').length)
  return own?.[1] ?? null
}

/** `f` is a served create that answers with the object as its own record: the id was issued, not addressed, by `f`. */
export function createsObject(f: KisFact, object: TargetObject): boolean {
  if (decodedRequestOf(f).isReadOperation) return false
  switch (object.kind) {
    case 'rest_path':
      return (
        f.method.toUpperCase() === 'POST' &&
        segmentsOf(f).at(-1) === object.collection &&
        recordIn(f, object) !== null
      )
    case 'protocol_arg':
      return (
        outcomeIsOk(foldStatus(f.status)) &&
        !carriesBrokerCutMark(f.responseHeaders) &&
        !mayName(f, object.id) &&
        resultStating(f, object) !== null
      )
    default:
      return assertNever(object, 'TargetObject')
  }
}

/** The ids `value` states under an id key: one, or a whole list. `null`: any of them is unreadable. */
function idsStatedBy(value: unknown): readonly string[] | null {
  const stated: readonly unknown[] = Array.isArray(value) ? value : value === null ? [] : [value]
  const ids = stated.map(id => (isExactId(id) ? selfIdNorm(id) : ''))
  return ids.includes('') ? null : ids
}

function heldBy(
  record: JsonRecord,
  principalIds: ReadonlySet<string>,
): Pick<PreWriteRecord, 'references' | 'heldIds'> {
  const values = new Map<string, Set<string>>()
  const heldIds = new Map<string, ReadonlySet<string>>()
  const hold = (name: string, ids: readonly string[]): void => {
    heldIds.set(name, new Set([...(heldIds.get(name) ?? []), ...ids]))
  }
  const put = (name: string, value: string): void => {
    if (value === '') return
    values.set(name, (values.get(name) ?? new Set()).add(value))
    hold(name, [value])
  }
  const bare: (readonly [name: string, value: string, isExact: boolean])[] = []
  for (const [key, value] of Object.entries(record)) {
    if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
      put(foldedName(key), readOwnExactId(value as JsonRecord) ?? '')
      continue
    }
    const leaf = leafKeyOf(`.${key}`)
    switch (leaf.kind) {
      case 'suffixed_id': {
        const ids = idsStatedBy(value)
        if (ids === null) break
        hold(leaf.referent, ids)
        if (!Array.isArray(value)) put(leaf.referent, ids[0] ?? '')
        break
      }
      case 'plain':
        bare.push([leaf.name ?? '', selfIdNorm(value), isExactId(value)])
        break
      case 'bare_id':
        break
      default:
        assertNever(leaf, 'LeafKeyKind')
    }
  }
  for (const [name, value, isExact] of bare)
    if (
      isExact &&
      principalIds.has(value) &&
      bare.filter(([, other]) => other === value).length === 1
    )
      put(name, value)
  // One name with two values says nothing for certain.
  const references = [...values].flatMap(([name, [value, ...others]]) =>
    value === undefined || others.length > 0 ? [] : [{ name, value }],
  )
  return { references, heldIds }
}

/** What was recorded beside a probe on the state it acted on, and which of it the probe still found unchanged. */
export interface StateBeforeProbe {
  /** Every other exchange at the probe's origin that ran on no foreign fork. */
  readonly near: readonly KisFact[]
  /** `a` surely ended before `b` was sent. */
  readonly precedes: (a: KisFact, b: KisFact) => boolean
  /** `f` surely precedes the probe, and no other write on the object may fall between the two. */
  readonly holdsUntilProbe: (f: KisFact) => boolean
}

export function stateBeforeProbeOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  object: TargetObject,
): StateBeforeProbe {
  const cited = claimReferencedIds(snapshot)
  const runWide = new Set((snapshot.claims.priorRunGrants ?? []).filter(id => !cited.has(id)))
  const inRound = (f: KisFact): boolean => !runWide.has(f.exchangeId)
  const precedes = (a: KisFact, b: KisFact): boolean => surelyBefore(a, b, inRound(a) && inRound(b))
  const near = snapshot.facts.filter(
    f =>
      f.exchangeId !== probe.exchangeId &&
      f.origin === probe.origin &&
      !ranOnForeignFork(f, [probe]),
  )
  const writes = near.filter(
    f =>
      !decodedRequestOf(f).isReadOperation && statusMayHaveLanded(f.status) && touches(f, object),
  )
  const holdsUntilProbe = (f: KisFact): boolean =>
    precedes(f, probe) && !writes.some(w => w !== f && !precedes(w, f) && !precedes(probe, w))
  return { near, precedes, holdsUntilProbe }
}

/**
 * The references of the probed record before the probe: a read probe's own answer, else a recorded answer that surely
 * precedes the probe with no other write on the object that may fall between. `null`: none is certain.
 */
export function preWriteRecordOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  probed: RequestObject,
  /** Every primary id a recorded persona's own self records state (`recordedPrincipalIdsOf`). */
  principalIds: ReadonlySet<string>,
): PreWriteRecord | null {
  const object = targetObjectOf(probed)
  if (object === null) return null
  const stated = (f: KisFact): PreWriteRecord | null => {
    const record = recordIn(f, object)
    if (record === null) return null
    const held = heldBy(record, principalIds)
    return held.references.length === 0 ? null : { exchangeId: f.exchangeId, ...held }
  }
  const own = decodedRequestOf(probe).isReadOperation ? stated(probe) : null
  if (own !== null) return own
  const { near, holdsUntilProbe } = stateBeforeProbeOf(snapshot, probe, object)
  for (const f of near) {
    if (!holdsUntilProbe(f)) continue
    const record = stated(f)
    if (record !== null) return record
  }
  return null
}

/** The reference a read's query filters by under the same name (`?user=1`, `?user_id=1`), or `null`. */
export function referenceQueriedBy(
  references: readonly OwnerReference[],
  { bindings, innermost }: RequestObject,
): OwnerReference | null {
  if (innermost !== null) return null
  const asked = [...bindings].map(
    ([key, values]) => [foldedName(key.slice(key.lastIndexOf('?') + 1)), [...values]] as const,
  )
  const isAsked = ({ name, value }: OwnerReference): boolean =>
    asked.some(
      ([key, [only, ...others]]) =>
        (key === name || key === `${name}id`) &&
        others.length === 0 &&
        only !== undefined &&
        selfIdNorm(only) === value,
    )
  return references.find(isAsked) ?? null
}
