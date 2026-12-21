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
 * Whether `root` carries `id` as a JSON leaf. Walks the WHOLE parsed value (iterative, visited-guarded): a bulk or deeply
 * nested creation is as much a creation as a flat one, so no element / depth cutoff may hide it (c60-d2899156fe).
 */
const jsonHasLeaf = (root: unknown, id: string): boolean => {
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
    for (const [k, x] of ownEntries(v)) if (!JSON_ECHO_KEY_RE.test(k)) stack.push(x)
  }
  return false
}
/** A recorded JSON-shaped body that does not parse (wire-truncated): its content is unknown, never read as absence. */
const unreadableJsonBody = (e: HEntry): boolean => {
  if (e.step.json !== undefined || typeof e.step.body !== 'string') return false
  const t = e.step.body.trimStart()
  return (t.startsWith('{') || t.startsWith('[')) && parseJsonOrBody(undefined, t) === undefined
}
export const respRefsEntity = (e: HEntry, id: string, anyLoc = false): boolean => {
  const parsed = parseJsonOrBody(e.step.json, e.step.body)
  if (jsonHasLeaf(parsed, id)) return true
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
    e.step.body
      .toLowerCase()
      .split(/[^a-z0-9_.:-]+/)
      .includes(id)
  )
}
export const entityRefs = (e: HEntry, id: string, anyLoc = false): boolean =>
  normKey(e.entityId) === id || idSegsOf(e).includes(id) || respRefsEntity(e, id, anyLoc)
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
    if (e.step.status === 201) return entityRefs(e, nid, true)
    if (!respRefsEntity(e, nid, true)) return false
    if (!idSegsOf(e).includes(nid)) return true
    const laterW = pool.some(
      o =>
        o.exchangeId !== e.exchangeId &&
        isOk(o.step.status) &&
        !stepReadsState(o.step) &&
        before(e, o) &&
        entityRefs(o, nid, true),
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
  return (
    ids.some(id => {
      const cr = creationExchangeIn(id, others, refOrig, 'veto_unshadowed')
      return Boolean(cr && !before(cr, control))
    }) ||
    // c60-d2899156fe: a truncated creation response cannot hide a pre-creation 404 (fail closed on unreadable wire).
    ids.some(id => others.some(e => mayHideCreation(e, id) && !before(e, control))) ||
    (requireSighting &&
      !sightIds.some(id =>
        others.some(e => isOk(e.step.status) && respRefsEntity(e, id) && before(e, control)),
      ))
  )
}
