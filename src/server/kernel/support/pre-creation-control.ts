/**
 * DJ-BL4 S1 pure leaf: the pre-creation 404 nonexistence-control test and the entity creation / sighting readers it
 * rests on, moved verbatim out of `oracles/family-4.ts` (which re-exports them) so the proof kernel's control
 * legitimacy stage reads it without importing a k3 oracle module.
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import { stepMayMutate, stepMutatesState } from '../invariants/oracle-invariants-1.ts'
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
  splitPq,
  stepPq,
  tryDecodeSeg,
  type GuardChronoEntry,
} from './hydrated-entry-primitives.ts'
import { allHeaderStrings, singleHeader } from '../../core/http/rfc-transport-headers.ts'
import { readBodyJson, type StepJsonReading } from './json-leaves.ts'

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
 * How far a body read reaches: fixed by what a hit DOES, never chosen by a caller (pmr-b6023a74a3bd, pmr-d687b2ab95c7).
 * - `whole`: the WHOLE parsed value and body. The binding / veto reader `entryRefsEntity`,
 *   creation detection (a bulk or deeply nested creation is as much a creation as a flat one, c60-d2899156fe), and the
 *   `clock_first` shadow (a hit ends the clock-order scan with no creator).
 * - `veto_bar`: evidence whose only effect is to DISCHARGE the pre-creation 404 veto (the `veto_unshadowed` shadow
 *   references, the sightings, the `entityRefs` sighting gate, and the extra bar-reach creation term). It admits only
 *   what lies within the registered
 *   {@link VETO_BAR}; past the bar nothing is admitted, which can only keep the veto (fail
 *   closed), so the veto stays monotone-tightening (P0 e698bcc361ff).
 */
type LeafReach = 'whole' | 'veto_bar'
// Kernel-owned soundness bar, registered in `run-safety-budgets.ts` (pmr-b6023a74a3bd block; the pure kernel has no
// import edge to it). `tests/pre-creation-control-reader-reach.test.ts` pins it behaviourally.
const VETO_BAR = Object.freeze({ depth: 5, arrayElements: 64, tokenScanChars: 65_536 })
const assertNeverReach = (r: never): never => {
  throw new TypeError(`unhandled leaf reach: ${String(r)}`)
}
const assertNeverReading = (r: never): never => {
  throw new TypeError(`unhandled step JSON reading: ${JSON.stringify(r)}`)
}
const walksKey = (k: string): boolean => !JSON_ECHO_KEY_RE.test(k)
/** Whether `v` carries `id` as a JSON leaf admissible under {@link VETO_BAR}: the `veto_bar` reach. */
const jsonHasLeafWithinBar = (v: unknown, id: string, d = 0): boolean => {
  if (d > VETO_BAR.depth || v == null) return false
  if (typeof v !== 'object') return String(v).trim().toLowerCase() === id
  if (Array.isArray(v))
    return v.slice(0, VETO_BAR.arrayElements).some(x => jsonHasLeafWithinBar(x, id, d + 1))
  if (!isObj(v) || isErrorOrDeniedBatchObj(v)) return false
  if (ownVal(v, 'found') === false || ownVal(v, 'exists') === false) return false
  return ownEntries(v).some(([k, x]) => walksKey(k) && jsonHasLeafWithinBar(x, id, d + 1))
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
/**
 * A recorded JSON-shaped body with no one sealed reading (`unread`: wire-truncated, a repeated key, a cut mark): its
 * content is unknown, never read as absence.
 */
const unreadableJsonBody = (e: HEntry): boolean => readBodyJson(e.step).kind === 'unread'
const jsonHasLeafAt = (parsed: unknown, id: string, reach: LeafReach): boolean => {
  switch (reach) {
    case 'whole':
      return jsonHasLeafAnywhere(parsed, id)
    case 'veto_bar':
      return jsonHasLeafWithinBar(parsed, id)
    default:
      return assertNeverReach(reach)
  }
}
const tokenWindow = (body: string, reach: LeafReach): string => {
  switch (reach) {
    case 'whole':
      return body
    case 'veto_bar':
      return body.slice(0, VETO_BAR.tokenScanChars)
    default:
      return assertNeverReach(reach)
  }
}
/**
 * Whether the raw body text names `id` as a token, for a body with no parsed reading. An `absent` (non-JSON) body is
 * scanned within the reach's {@link tokenWindow}. An `unread` JSON-shaped body (repeated key, cut, malformed) has no one
 * sealed reading: the raw scan sees every copy, including echo keys ({@link walksKey}) the leaf walk skips, so it may
 * only KEEP the pre-creation veto (`whole`: a creation, a `clock_first` shadow that credits nothing) and never
 * discharge it (`veto_bar` admits nothing: a sighting or shadow from an unread body would read an echoed id as
 * pre-existence; P0 d1b135720f).
 */
const rawBodyNamesId = (
  e: HEntry,
  reading: StepJsonReading,
  id: string,
  reach: LeafReach,
): boolean => {
  if (typeof e.step.body !== 'string') return false
  const scan = (): boolean =>
    tokenWindow(e.step.body as string, reach)
      .toLowerCase()
      .split(/[^a-z0-9_.:-]+/)
      .includes(id)
  switch (reading.kind) {
    case 'parsed':
      return false
    case 'absent':
      return scan()
    case 'unread':
      return reach === 'whole' && scan()
    default:
      return assertNeverReading(reading)
  }
}
const respRefsEntityAt = (e: HEntry, id: string, anyLoc: boolean, reach: LeafReach): boolean => {
  // c60-f7910c6032: an `unread` body binds no one reading; {@link rawBodyNamesId} decides it by veto polarity.
  const reading = readBodyJson(e.step),
    parsed = reading.kind === 'parsed' ? reading.value : undefined
  if (jsonHasLeafAt(parsed, id, reach)) return true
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
  return rawBodyNamesId(e, reading, id, reach)
}
const entityRefsAt = (e: HEntry, id: string, anyLoc: boolean, reach: LeafReach): boolean =>
  normKey(e.entityId) === id || idSegsOf(e).includes(id) || respRefsEntityAt(e, id, anyLoc, reach)
/**
 * Veto-discharge reader: its one reader (`family-4.ts` `isCleanDeniedControl`) drops the sighting requirement of the
 * pre-creation veto when the denied control itself references the entity, so it admits only `veto_bar` evidence.
 */
export const entityRefs = (e: HEntry, id: string, anyLoc = false): boolean =>
  entityRefsAt(e, id, anyLoc, 'veto_bar')
/** Binding / veto reader (`crypto-forgery.ts` readback binding and its sibling-write veto): the whole body. */
export const entryRefsEntity = (e: HEntry, id: string): boolean =>
  entityRefsAt(e, id, false, 'whole')
const lastSeg = (e: HEntry): string =>
  splitPq(stepPq(e))[0].split('/').filter(Boolean).pop()?.trim().toLowerCase() ?? ''
/**
 * An OK write whose wire-truncated JSON body could be the creation of `id`: the structural (body-free) half of
 * `creationExchangeIn`'s creation test holds, and only the unreadable body could decide the rest. Fails closed.
 */
const mayHideCreation = (e: HEntry, id: string): boolean =>
  isOk(e.step.status) &&
  stepMayMutate(e.step) &&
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
/**
 * The reach of a read's non-creation shadow references. `clock_first` (`findEntityCreationExchange`: a found creation
 * credits a newly created entity) reads them whole, so a deep earlier mention ends the scan like a shallow one.
 * `veto_unshadowed` (a found creation rejects) admits only shadows within the veto bar, so no deep coincidental mention
 * can discharge the veto.
 */
const shadowReachOf = (read: CreationRead): LeafReach => {
  switch (read) {
    case 'clock_first':
      return 'whole'
    case 'veto_unshadowed':
      return 'veto_bar'
    default:
      return assertNeverReach(read)
  }
}
export function findEntityCreationExchange<T extends HydratableEntry>(
  id: string,
  entries: Iterable<T>,
  refOrigin?: string,
): T | null {
  return creationExchangeAt(id, entries, refOrigin, 'clock_first', 'whole')
}
/**
 * Both creation reaches. A `whole` hit can be an earlier deep coincidental mention that the first-creation scan returns
 * ahead of the real creation, and a `veto_bar` hit misses a deep real creation, so neither reach alone decides a veto
 * or a custody claim (c60-1bac1a67e7).
 */
const CREATION_REACHES: readonly LeafReach[] = ['whole', 'veto_bar']
/** OK writes whose wire-truncated JSON body could hide the creation of `id` ({@link mayHideCreation}): unknown wire. */
const hiddenCreations = <T extends HydratableEntry>(id: string, pool: readonly T[]): T[] =>
  pool.filter(e => mayHideCreation(e, id))
const originPool = <T extends HydratableEntry>(
  entries: Iterable<T>,
  refOrigin: string | undefined,
): T[] =>
  [...entries].filter(e => !refOrigin || originsCompat((e as GuardChronoEntry).origin, refOrigin))
/**
 * Every exchange a REJECTING reader (a creation vetoes) must treat as a possible creation of `id`: the
 * `veto_unshadowed` creation under each reach, plus every OK write whose truncated body could hide it. A veto
 * reads the union, so a deep mention or an unreadable body can only keep the veto (monotone-tightening).
 */
export function vetoCreationExchanges<T extends HydratableEntry>(
  id: string,
  entries: Iterable<T>,
  refOrigin: string | undefined,
): T[] {
  const nid = normKey(id)
  if (!nid) return []
  const pool = originPool(entries, refOrigin)
  const out: T[] = []
  for (const reach of CREATION_REACHES) {
    const cr = creationExchangeAt(nid, pool, refOrigin, 'veto_unshadowed', reach)
    if (cr && !out.includes(cr)) out.push(cr)
  }
  for (const e of hiddenCreations(nid, pool)) if (!out.includes(e)) out.push(e)
  return out
}
/**
 * The `clock_first` creator of `id` as evidence whose only effect is to DISCHARGE a veto (`family-4.ts` foreign path
 * custody): both reaches must name the same creator, and no truncated OK write that is not provably after it may hide
 * an earlier creation. Any disagreement or unknown wire yields no creator (fail closed: no custody is proven).
 */
export function dischargeCreationExchange<T extends HydratableEntry>(
  id: string,
  entries: Iterable<T>,
  refOrigin: string | undefined,
): T | null {
  const nid = normKey(id)
  if (!nid) return null
  const pool = originPool(entries, refOrigin)
  const [cr, ...rest] = CREATION_REACHES.map(reach =>
    creationExchangeAt(nid, pool, refOrigin, 'clock_first', reach),
  )
  if (!cr || rest.some(o => o !== cr)) return null
  const before = hostBefore(pool)
  return hiddenCreations(nid, pool).some(e => e !== cr && !before(cr, e)) ? null : cr
}
/**
 * The first creation of `id` for `read` under an explicit creation-detection reach ({@link CREATION_REACHES}). Shadow
 * references always take {@link shadowReachOf} `read`.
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
  const shadowReach = shadowReachOf(read)
  const hasCrFlag = (e: T): boolean => {
    const reading = readBodyJson(e.step) // `unread`: no creation flag (`mayHideCreation` holds its veto)
    const j = reading.kind === 'parsed' ? reading.value : undefined
    return (
      isObj(j) &&
      (ownVal(j, 'created') === true ||
        Object.hasOwn(j, 'createdAt') ||
        Object.hasOwn(j, 'created_at'))
    )
  }
  // Veto polarity for the scan: an `unknown` effect (persisted-query / unread `POST` body) may be the creation, so it
  // keeps a pre-creation veto and never shadows as a pre-existence reference. A `clock_first` creator is credit: one
  // that is not a provable write names no creator (fail closed).
  const isCr = (e: T): boolean => {
    if (!stepMayMutate(e.step)) return false
    if (e.step.status === 201) return entityRefsAt(e, nid, true, crReach)
    if (!respRefsEntityAt(e, nid, true, crReach)) return false
    if (!idSegsOf(e).includes(nid)) return true
    const laterW = pool.some(
      o =>
        o.exchangeId !== e.exchangeId &&
        isOk(o.step.status) &&
        stepMayMutate(o.step) &&
        before(e, o) &&
        entityRefsAt(o, nid, true, crReach),
    )
    return e.step.method.toUpperCase() === 'PUT' && lastSeg(e) === nid && (hasCrFlag(e) || laterW)
  }
  const untimedCr = (u: T): boolean =>
    isOk(u.step.status) && !finiteNum((u as GuardChronoEntry).timestampMs) && isCr(u)
  for (const e of pool) {
    if (!isOk(e.step.status)) continue
    if (isCr(e)) return read === 'clock_first' && !stepMutatesState(e.step) ? null : e
    if (!respRefsEntityAt(e, nid, false, shadowReach)) continue
    // An earlier mention proves the entity pre-existed; an untimed creation cannot be host-ordered before it, so no
    // creator is provable (fail closed: every `clock_first` reader treats no creator as no credit / no foreign custody).
    if (read === 'clock_first') return null
    const refs = pool.filter(
      r => isOk(r.step.status) && respRefsEntityAt(r, nid, false, shadowReach) && !isCr(r),
    )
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
  // C60-S8b: a creation or sighting counts only when it provably completed before the control (host order). Every
  // creation reach and every truncated creation response (c60-d2899156fe) vetoes: unreadable wire fails closed.
  const before = hostBefore([control, ...others])
  return (
    ids.some(id => vetoCreationExchanges(id, others, refOrig).some(cr => !before(cr, control))) ||
    (requireSighting &&
      !sightIds.some(id =>
        others.some(
          e =>
            isOk(e.step.status) && respRefsEntityAt(e, id, false, 'veto_bar') && before(e, control),
        ),
      ))
  )
}
