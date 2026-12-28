/**
 * Whose record the probe acted on, as the application itself stated it before the probe: the ids the probed record's own
 * answer refers to (`"user":{"id":1}`, `"projectId":7`). What a write answers is the state it left behind, so the actor it
 * may have moved the record to is never read as the owner the record had.
 *
 * Structural only, never a field wordlist: a reference is an id-keyed field or a nested record with an id. A bare scalar
 * (`"user":1`) may be a count or a flag, so it counts only when it is the one bare field of the record holding the id a
 * recorded persona's own self record states. Which reference is the owner is the reviewer's to read.
 */
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { readOwnPrimaryId } from '../../kernel/support/shared-authz-bedrock.ts'
import { selfIdNorm } from '../../kernel/support/response-leaves.ts'
import { foldStatus, outcomeIsOk } from '../../protocol/wire-outcome.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import type { RequestObject } from './denial-object-binding.ts'
import { isExactId, readOwnExactId } from './exact-id.ts'
import { ranOnForeignFork } from './fork-universe-scope.ts'
import { standaloneRecordsOf } from './prober-recipient.ts'
import { surelyBefore } from './state-pollution.ts'
import { claimReferencedIds, decodedRequestOf, statusMayHaveLanded } from './wire-facts.ts'

/** One id the probed record held before the probe, by what it refers to (folded: `projectId` -> `project`). */
export interface OwnerReference {
  readonly name: string
  readonly value: string
}

export interface PreWriteRecord {
  /** The exchange that stated it. */
  readonly exchangeId: string
  readonly references: readonly OwnerReference[]
}

export const foldedName = (name: string): string =>
  name.toLowerCase().replaceAll('_', '').replaceAll('-', '')

/**
 * What an id-keyed JSON leaf refers to, by its own key or by the object holding it: `.data.projectId` and `.project.id`
 * both name `project`. `null`: the key states no reference.
 */
export function referentOf(leafPath: string): string | null {
  const keys = leafPath.split('.').map(key => key.split('#', 1)[0]!)
  const last = keys.at(-1) ?? ''
  if (last.toLowerCase() === 'id' || last.toLowerCase() === '_id')
    return foldedName(keys.at(-2) ?? '') || null
  if (!last.toLowerCase().endsWith('id')) return null
  // The key must mark `id` as its own word (`projectId`, `project_id`), so `paid` and `valid` state no reference.
  const before = last.at(-3)
  const isOwnWord = last.at(-2) === 'I' || before === '_' || before === '-'
  return isOwnWord ? foldedName(last.slice(0, -2)) || null : null
}

/** The one path object a request names: its collection and its id. */
export interface PathObject {
  readonly collection: string
  readonly id: string
}

export function pathObjectOf({ bindings, innermost }: RequestObject): PathObject | null {
  const [id, ...others] = innermost === null ? [] : (bindings.get(innermost) ?? [])
  return innermost === null || id === undefined || others.length > 0
    ? null
    : { collection: innermost.slice(1), id: selfIdNorm(id) }
}

const segmentsOf = (f: KisFact): string[] => f.path.split('/').filter(Boolean)

/** The request's path runs through the object. */
const touches = (f: KisFact, { collection, id }: PathObject): boolean =>
  segmentsOf(f).some((s, i, all) => s === collection && selfIdNorm(all[i + 1]) === id)

/** `f` answers with the object itself: its own path, or a create on its collection. */
export function answersObject(f: KisFact, object: PathObject): boolean {
  const segments = segmentsOf(f)
  return segments.at(-1) === object.collection
    ? !decodedRequestOf(f).isReadOperation
    : segments.at(-2) === object.collection && touches(f, object)
}

type JsonRecord = Readonly<Record<string, unknown>>

/** The object's own record in a whole served answer: the outermost one that states its id and stands alone. */
function recordIn(f: KisFact, object: PathObject): JsonRecord | null {
  if (!outcomeIsOk(foldStatus(f.status)) || carriesBrokerCutMark(f.responseHeaders)) return null
  if (!answersObject(f, object)) return null
  const [own] = [...standaloneRecordsOf(f)]
    .filter(([, record]) => readOwnPrimaryId(record) === object.id)
    .toSorted(([a], [b]) => a.split('.').length - b.split('.').length)
  return own?.[1] ?? null
}

function referencesOf(
  record: JsonRecord,
  principalIds: ReadonlySet<string>,
): readonly OwnerReference[] {
  const values = new Map<string, Set<string>>()
  const put = (name: string, value: string): void => {
    if (value !== '') values.set(name, (values.get(name) ?? new Set()).add(value))
  }
  const bare: (readonly [name: string, value: string, isExact: boolean])[] = []
  for (const [key, value] of Object.entries(record)) {
    const referent = referentOf(`.${key}`)
    if (value !== null && typeof value === 'object' && !Array.isArray(value))
      put(foldedName(key), readOwnExactId(value as JsonRecord) ?? '')
    else if (referent !== null) put(referent, isExactId(value) ? selfIdNorm(value) : '')
    else if (key.toLowerCase() !== 'id' && key.toLowerCase() !== '_id')
      bare.push([foldedName(key), selfIdNorm(value), isExactId(value)])
  }
  for (const [name, value, isExact] of bare)
    if (
      isExact &&
      principalIds.has(value) &&
      bare.filter(([, other]) => other === value).length === 1
    )
      put(name, value)
  // One name with two values says nothing for certain.
  return [...values].flatMap(([name, [value, ...others]]) =>
    value === undefined || others.length > 0 ? [] : [{ name, value }],
  )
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
  object: PathObject,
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
  const object = pathObjectOf(probed)
  if (object === null) return null
  const stated = (f: KisFact): PreWriteRecord | null => {
    const record = recordIn(f, object)
    const references = record === null ? [] : referencesOf(record, principalIds)
    return references.length === 0 ? null : { exchangeId: f.exchangeId, references }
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
