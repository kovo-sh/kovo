/**
 * DJ-BL4 S1 pure leaf: the pre-creation 404 nonexistence-control test and the entity creation / sighting readers it
 * rests on, moved verbatim out of `oracles/family-4.ts` (which re-exports them) so the proof kernel's control
 * legitimacy stage reads it without importing a k3 oracle module.
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import { stepReadsState } from '../invariants/oracle-invariants-1.ts'
import type { HydratableEntry } from '../ir/transcript-entry.ts'
import {
  DYNAMIC_SEG_RE,
  compareChronoAsc,
  finiteNum,
  hostBefore,
  isErrorOrDeniedBatchObj,
  isObj,
  isOk,
  normKey,
  originsCompat,
  ownEntries,
  ownVal,
  parseJsonOrBody,
  splitPq,
  stepPq,
  tryDecodeSeg,
  type GuardChronoEntry,
} from './hydrated-entry-primitives.ts'
import { allHeaderStrings, singleHeader } from './v8-family-evidence.ts'

type HEntry = HydratableEntry

const COMPOUND_SEG_RE = /^(?:[\w-]*[.:][\w.:-]*\d[\w.:-]*|[\w-]*\d[\w-]*[.:][\w.:-]+)$/i
export const isEntityDynSeg = (s: string): boolean =>
  DYNAMIC_SEG_RE.test(s) || COMPOUND_SEG_RE.test(s)
const JSON_ECHO_KEY_RE = /^(?:q|query|search|filter|input|requested_?ids?|errors?|message|detail)$/i
const idSegsFromRaw = (raw: string): string[] => {
  const [p, q] = splitPq(raw)
  return [
    ...p
      .split('/')
      .filter(Boolean)
      .map(x => tryDecodeSeg(x).trim().toLowerCase()),
    ...(q ? [...new URLSearchParams(q).values()].map(normKey) : []),
  ]
}
export const idSegsOf = (e: HEntry): string[] => idSegsFromRaw(stepPq(e))
/**
 * How far a body read may reach. `creation` (creation detection only): the WHOLE parsed value and body, since a bulk or
 * deeply nested creation is as much a creation as a flat one (c60-d2899156fe). `reference` (non-creation shadow /
 * sighting / route-reference readers): the original bounded reach (depth 5, 64 elements, 64 KiB token fallback). A wider
 * reference set shadows real creations and loosens the pre-creation veto, so only the creation side may widen
 * (P0 e698bcc361ff: the veto stays monotone-tightening).
 */
type LeafReach = 'creation' | 'reference'
const walksKey = (k: string): boolean => !JSON_ECHO_KEY_RE.test(k)
const jsonHasLeafWithin = (v: unknown, id: string, d = 0): boolean => {
  if (d > 5 || v == null) return false
  if (typeof v !== 'object') return String(v).trim().toLowerCase() === id
  if (Array.isArray(v)) return v.slice(0, 64).some(x => jsonHasLeafWithin(x, id, d + 1))
  if (!isObj(v) || isErrorOrDeniedBatchObj(v)) return false
  if (ownVal(v, 'found') === false || ownVal(v, 'exists') === false) return false
  return ownEntries(v).some(([k, x]) => walksKey(k) && jsonHasLeafWithin(x, id, d + 1))
}
/** Whether `root` carries `id` as a JSON leaf anywhere (iterative, visited-guarded): the `creation` reach. */
const jsonHasLeafAnywhere = (root: unknown, id: string): boolean => {
  const stack: unknown[] = [root]
  const seen = new Set<object>()
  while (stack.length > 0) {
    const v = stack.pop()
    if (v == null) continue
    if (typeof v !== 'object') {
      if (String(v).trim().toLowerCase() === id) return true
      continue
    }
    if (seen.has(v)) continue
    seen.add(v)
    if (Array.isArray(v)) {
      for (const x of v) stack.push(x)
      continue
    }
    if (!isObj(v) || isErrorOrDeniedBatchObj(v)) continue
    if (ownVal(v, 'found') === false || ownVal(v, 'exists') === false) continue
    for (const [k, x] of ownEntries(v)) if (walksKey(k)) stack.push(x)
  }
  return false
}
/** A recorded JSON-shaped body that does not parse (wire-truncated): its content is unknown, never read as absence. */
const unreadableJsonBody = (e: HEntry): boolean => {
  if (e.step.json !== undefined || typeof e.step.body !== 'string') return false
  const t = e.step.body.trimStart()
  return (t.startsWith('{') || t.startsWith('[')) && parseJsonOrBody(undefined, t) === undefined
}
const respRefsEntityAt = (e: HEntry, id: string, anyLoc: boolean, reach: LeafReach): boolean => {
  const parsed = parseJsonOrBody(e.step.json, e.step.body)
  if (reach === 'creation' ? jsonHasLeafAnywhere(parsed, id) : jsonHasLeafWithin(parsed, id))
    return true
  const h = anyLoc ? null : singleHeader(e.step.responseHeaders, 'location')
  const locs = anyLoc
    ? allHeaderStrings(e.step.responseHeaders, 'location')
    : h?.ok && h.value
      ? [h.value]
      : []
  if (
    locs.some(loc => idSegsFromRaw(loc.replace(/^[a-z][a-z0-9+.-]*:\/\/[^/]*/i, '')).includes(id))
  )
    return true
  return (
    parsed === undefined &&
    typeof e.step.body === 'string' &&
    (reach === 'creation' ? e.step.body : e.step.body.slice(0, 65536))
      .toLowerCase()
      .split(/[^a-z0-9_.:-]+/)
      .includes(id)
  )
}
export const respRefsEntity = (e: HEntry, id: string, anyLoc = false): boolean =>
  respRefsEntityAt(e, id, anyLoc, 'reference')
const entityRefsAt = (e: HEntry, id: string, anyLoc: boolean, reach: LeafReach): boolean =>
  normKey(e.entityId) === id || idSegsOf(e).includes(id) || respRefsEntityAt(e, id, anyLoc, reach)
export const entityRefs = (e: HEntry, id: string, anyLoc = false): boolean =>
  entityRefsAt(e, id, anyLoc, 'reference')
export const entryRefsEntity = (e: HEntry, id: string): boolean => entityRefs(e, id)
const lastSeg = (e: HEntry): string =>
  splitPq(stepPq(e))[0].split('/').filter(Boolean).pop()?.trim().toLowerCase() ?? ''
/**
 * An OK write whose wire-truncated JSON body could be the creation of `id`: the structural (body-free) half of
 * `creationExchangeIn`'s creation test holds, and only the unreadable body could decide the rest. Fails closed.
 */
const mayHideCreation = (e: HEntry, id: string): boolean =>
  isOk(e.step.status) &&
  !stepReadsState(e.step) &&
  unreadableJsonBody(e) &&
  (e.step.status === 201 ||
    !idSegsOf(e).includes(id) ||
    (e.step.method.toUpperCase() === 'PUT' && lastSeg(e) === id))
/**
 * Which creation a reader needs. `clock_first`: the first creation in clock order, unless a non-creation reference
 * clock-precedes it. `veto_unshadowed` (QA-A1A78DA5D n5 straddle; callers that reject on a creation): the first creation
 * that no non-creation reference provably precedes in host-span order. A read sent while the creation was still in
 * flight may see the id only because the creation committed, so it never proves the entity pre-existed.
 */
type CreationRead = 'clock_first' | 'veto_unshadowed'
export function findEntityCreationExchange<T extends HydratableEntry>(
  id: string,
  entries: Iterable<T>,
  refOrigin?: string,
): T | null {
  return creationExchangeIn(id, entries, refOrigin, 'clock_first')
}
export function creationExchangeIn<T extends HydratableEntry>(
  id: string,
  entries: Iterable<T>,
  refOrigin: string | undefined,
  read: CreationRead,
): T | null {
  return creationExchangeAt(id, entries, refOrigin, read, 'creation')
}
/**
 * `creationExchangeIn` with an explicit creation-detection reach. Non-creation references always keep the bounded
 * `reference` reach; `crReach: 'reference'` reproduces the pre-widening creation test exactly.
 */
function creationExchangeAt<T extends HydratableEntry>(
  id: string,
  entries: Iterable<T>,
  refOrigin: string | undefined,
  read: CreationRead,
  crReach: LeafReach,
): T | null {
  const nid = normKey(id)
  if (!nid) return null
  const pool = [...entries]
    .filter(e => !refOrigin || originsCompat((e as GuardChronoEntry).origin, refOrigin))
    .sort(compareChronoAsc)
  const before = hostBefore(pool)
  const hasCrFlag = (e: T): boolean => {
    const j = parseJsonOrBody(e.step.json, e.step.body)
    return (
      isObj(j) &&
      (ownVal(j, 'created') === true ||
        Object.hasOwn(j, 'createdAt') ||
        Object.hasOwn(j, 'created_at'))
    )
  }
  const isCr = (e: T): boolean => {
    if (stepReadsState(e.step)) return false
    if (e.step.status === 201) return entityRefsAt(e, nid, true, crReach)
    if (!respRefsEntityAt(e, nid, true, crReach)) return false
    if (!idSegsOf(e).includes(nid)) return true
    const laterW = pool.some(
      o =>
        o.exchangeId !== e.exchangeId &&
        isOk(o.step.status) &&
        !stepReadsState(o.step) &&
        before(e, o) &&
        entityRefsAt(o, nid, true, crReach),
    )
    return e.step.method.toUpperCase() === 'PUT' && lastSeg(e) === nid && (hasCrFlag(e) || laterW)
  }
  const untimedCr = (u: T): boolean =>
    isOk(u.step.status) && !finiteNum((u as GuardChronoEntry).timestampMs) && isCr(u)
  for (const e of pool) {
    if (!isOk(e.step.status)) continue
    if (isCr(e)) return e
    if (!respRefsEntity(e, nid)) continue
    if (read === 'clock_first') return pool.find(untimedCr) ?? null
    const refs = pool.filter(r => isOk(r.step.status) && respRefsEntity(r, nid) && !isCr(r))
    return (
      pool.find(
        u => untimedCr(u) || (isOk(u.step.status) && isCr(u) && !refs.some(r => before(r, u))),
      ) ?? null
    )
  }
  return null
}
export function isPreCreationNonexistenceControl<T extends HydratableEntry>(
  control: T,
  entityId: string | null | undefined,
  entries: Iterable<T>,
  requireSighting = false,
): boolean {
  if (control.step.status !== 404) return false
  const refOrig = (control as GuardChronoEntry).origin
  const others = [...entries].filter(
    e =>
      e.exchangeId !== control.exchangeId &&
      (!refOrig || originsCompat((e as GuardChronoEntry).origin, refOrig)),
  )
  const eid = normKey(entityId),
    baseIds = [
      ...new Set([normKey(control.entityId), ...idSegsOf(control).filter(isEntityDynSeg)]),
    ].filter(Boolean)
  const ids = eid ? [...new Set([eid, ...baseIds])] : baseIds,
    sightIds = eid ? [eid] : baseIds
  // C60-S8b: a creation or sighting counts only when it provably completed before the control (host order).
  const before = hostBefore([control, ...others])
  // Either creation reach vetoes: a whole-body creation hit can be an earlier deep mention that the first-creation scan
  // returns ahead of the real (post-control) creation, so the widened reach alone would drop a bounded-reach veto.
  const reaches: readonly LeafReach[] = ['creation', 'reference']
  return (
    ids.some(id =>
      reaches.some(reach => {
        const cr = creationExchangeAt(id, others, refOrig, 'veto_unshadowed', reach)
        return Boolean(cr && !before(cr, control))
      }),
    ) ||
    // c60-d2899156fe: a truncated creation response cannot hide a pre-creation 404 (fail closed on unreadable wire).
    ids.some(id => others.some(e => mayHideCreation(e, id) && !before(e, control))) ||
    (requireSighting &&
      !sightIds.some(id =>
        others.some(e => isOk(e.step.status) && respRefsEntity(e, id) && before(e, control)),
      ))
  )
}
