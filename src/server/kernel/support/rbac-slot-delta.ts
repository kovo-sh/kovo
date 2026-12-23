/**
 * K4 isolated null-step slot-delta readbacks of a collection write whose ack reads back nothing (a bare `204`, or any
 * ack: only the readback proves the row moved). Both shapes share one bound window over one reader's complete,
 * uniquely-keyed JSON 2xx reads of one collection object (`sameObject`):
 *   - custody: the reader is a named non-prober session (a distinct canonical actor on the probe's origin, provably not
 *     the probe's credential), so a prober-only view (a per-session hide or draft echo) never stands in for shared state;
 *   - null step: an earlier read of the same object, no possibly-committed write between it and `before` (sealed host
 *     order), serves byte-canonical-equal state (the collection is stable without the probe);
 *   - isolation: no write but the probe lies between `before` and `after`.
 * Removal (`assessRowRemovalSlotDelta`): `before` lists exactly one row naming `targetId`; `after` names it nowhere and is
 * `before` minus that one row. Creation (`assessRowCreationSlotDelta`): `before` never carries the host marker; `after`
 * is `before` plus exactly one row, the marker occurs once in the whole after-read, inside that row's own `field`
 * member, which the probe's sealed JSON body submitted it under. Any walk past the registered ceilings, an ambiguous
 * collection or a missing leg is refuted (fail closed).
 *
 * Primary-keyed calibration (`calibrateKeyedSlot`): when every row of `step`, `before` and `after` carries a
 * unique own primary id, a null step may differ from `before` only in leaves the quiet window itself saw move (per row,
 * never across rows); those empirically volatile leaves (plus any seen moving over a quiet post-`after` read) are the
 * only ones `after` may change on surviving rows of a create; a removal verifies only when no leaf moved at all (CE-7).
 * Otherwise the exact byte-canonical null step and row compare hold.
 */
import { mutationMayHaveCommitted } from '../fact-graph/builder.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import {
  boundedCanonicalJson,
  KERNEL_JSON_WALK_MAX_DEPTH,
  KERNEL_JSON_WALK_MAX_NODES,
  walkJsonLeavesBounded,
} from './bounded-json-walk.ts'
import { readOwnPrimaryId } from './rbac-wire-premise-kit.ts'
import { statusAdmitsOk, type OutcomePolarity } from './typed-outcome.ts'
import { principalCredParity } from './request-credentials.ts'
import { sealFactCustodyView, type FactCustodyView } from './scoped-capability-lattice.ts'
import { normStr } from './tenant-identity.ts'
import { wireTextIdentity } from './wire-text-identity.ts'
import { writeAck } from './write-ack.ts'

export type SlotDeltaCode =
  | 'slot_delta_readback_unbound'
  | 'slot_delta_null_step_missing'
  | 'slot_delta_null_step_changed'
  | 'slot_delta_window_unquiet'
  | 'slot_delta_collection_unbound'
  | 'slot_delta_target_absent_before'
  | 'slot_delta_target_still_present'
  | 'slot_delta_not_isolated'
  | 'slot_delta_marker_present_before'
  | 'slot_delta_marker_unbound'
export type SlotDelta =
  | { readonly kind: 'verified' }
  | { readonly kind: 'refuted'; readonly code: SlotDeltaCode }
export interface SlotDeltaPorts {
  /** Sealed host order places `a` strictly before `b` (unsealed, mixed or concurrent: never). */
  readonly before: (a: FactExchange, b: FactExchange) => boolean
  /** One readback object: same decoded operation, query / body reading and sealed request body. */
  readonly sameObject: (a: FactExchange, b: FactExchange) => boolean
}
/** The probe's host marker claim: the marker, the privileged field it lands in, and the probe's sealed JSON body. */
interface SlotMarkerClaim {
  /**
   * A marker the oracle already admitted as the host's (`admitsHostReadbackMarker`: the prefixed grammar, or a
   * ledger-attested formatted mint); this leaf judges only where it landed.
   */
  readonly marker: string
  readonly field: string
  readonly submitted: unknown
}
type Refuted = { readonly kind: 'refuted'; readonly code: SlotDeltaCode }
const refuted = (code: SlotDeltaCode): Refuted => ({ kind: 'refuted', code })
const SLOT_VERIFIED: SlotDelta = Object.freeze({ kind: 'verified' })

/**
 * A complete, lossless JSON 2xx read: its wire text, decode and wire-text identity. c60-94843e8634: `credit` (a bound
 * before / after / calibration read) needs a whole-request `2xx`; `veto` (selecting the read a calibration must
 * answer to) holds on a per-item `207` / `208` too, so a multi-status candidate is selected and then refuses credit.
 */
type WholeRead = { readonly text: string; readonly json: unknown; readonly canon: string }
function wholeJsonRead(
  cv: FactCustodyView,
  f: FactExchange,
  polarity: OutcomePolarity,
): WholeRead | null {
  if (!f.isReadOperation || !statusAdmitsOk(f.status, polarity) || f.semanticOutcome !== 'ok')
    return null
  const ack = writeAck(f, cv.responseText(f))
  if (f.hasTypedDenialError || f.isMasked || ack.kind !== 'content' || ack.json.kind !== 'json')
    return null
  // Lossless identity: a repeated key or a folded number lexeme leaves the read unbound (so row compares are lossless).
  const id = wireTextIdentity(ack.text, ack.json.value)
  return id.kind === 'bound' ? { text: ack.text, json: ack.json.value, canon: id.key } : null
}
/** The collection's rows and its non-row remainder: a bare array, or the object's one array-valued member. */
function collectionOf(
  json: unknown,
): { key: string; rows: readonly unknown[]; rest: string } | null {
  if (Array.isArray(json)) return { key: '', rows: json, rest: '' }
  if (json === null || typeof json !== 'object') return null
  const arrays = Object.entries(json).filter(([, v]) => Array.isArray(v))
  const [only, ...more] = arrays
  if (!only || more.length > 0) return null
  const rest = boundedCanonicalJson({ ...json, [only[0]]: null })
  return rest.kind === 'ok' ? { key: only[0], rows: only[1] as unknown[], rest: rest.value } : null
}
/** `true` / `false` over a complete walk; `null` past a ceiling. */
const rowHas = (node: unknown, hit: (value: unknown) => boolean): boolean | null => {
  const w = walkJsonLeavesBounded(node, l => hit(l.value))
  return w.kind === 'ok' ? w.value : null
}
/** The canonical rows of a collection with every other row and the non-row remainder (`null` past a ceiling). */
const canonRows = (rows: readonly unknown[]): string | null => {
  const c = boundedCanonicalJson(rows)
  return c.kind === 'ok' ? c.value : null
}

/** Lossless leaves of a JSON value keyed by unambiguous segment paths (`null`, `{}`, `[]` are leaves too). */
type LeafMap = ReadonlyMap<string, string>
/** One read's node budget (the registered walk ceilings, shared by every row and the envelope of that read). */
type Budget = { nodes: number }
function leafMap(node: unknown, budget: Budget): LeafMap | null {
  const out = new Map<string, string>()
  const visit = (n: unknown, path: readonly (string | number)[]): boolean => {
    if (budget.nodes >= KERNEL_JSON_WALK_MAX_NODES || path.length > KERNEL_JSON_WALK_MAX_DEPTH)
      return false
    budget.nodes += 1
    const at = JSON.stringify(path)
    if (n === null || n === undefined || typeof n !== 'object') {
      out.set(at, JSON.stringify(n ?? null))
      return true
    }
    const entries: [string | number, unknown][] = Array.isArray(n)
      ? n.map((v: unknown, i): [number, unknown] => [i, v])
      : Object.entries(n)
    if (entries.length === 0) {
      out.set(at, Array.isArray(n) ? '[]' : '{}')
      return true
    }
    return entries.every(([k, v]) => visit(v, [...path, k]))
  }
  return visit(node, []) ? out : null
}
/** The leaf paths whose value differs (or exists on one side only). */
function diffLeafPaths(x: LeafMap, y: LeafMap, into = new Set<string>()): Set<string> {
  for (const [k, v] of x) if (y.get(k) !== v) into.add(k)
  for (const k of y.keys()) if (!x.has(k)) into.add(k)
  return into
}
/** Equal on every leaf path outside `volatile` (an empty set: lossless equality up to key order). */
const equalModulo = (x: LeafMap, y: LeafMap, volatile: ReadonlySet<string>): boolean =>
  [...diffLeafPaths(x, y)].every(k => volatile.has(k))

/** The normalized own primary id of a plain-object row (`null`: keyless). */
const rowPk = (row: unknown): string | null =>
  row && typeof row === 'object' && !Array.isArray(row)
    ? readOwnPrimaryId(row as Record<string, unknown>)
    : null
/** A collection read indexed by unique primary keys: every row keyed, no two sharing a normalized id. */
interface KeyedRead {
  readonly key: string
  readonly order: readonly string[]
  readonly rows: ReadonlyMap<string, LeafMap>
  readonly rest: LeafMap
}
function indexRowsByPrimaryKey(json: unknown): KeyedRead | null {
  const c = collectionOf(json)
  if (!c) return null
  const budget: Budget = { nodes: 0 }
  const rows = new Map<string, LeafMap>()
  for (const row of c.rows) {
    const pk = rowPk(row)
    const leaves = pk === null || rows.has(pk) ? null : leafMap(row, budget)
    if (pk === null || !leaves) return null
    rows.set(pk, leaves)
  }
  const rest = leafMap(Array.isArray(json) ? null : { ...(json as object), [c.key]: null }, budget)
  return rest ? { key: c.key, order: [...rows.keys()], rows, rest } : null
}
const samePkSet = (x: KeyedRead, y: KeyedRead): boolean =>
  x.order.length === y.order.length && x.order.every(pk => y.rows.has(pk))

/**
 * A primary-keyed slot window: `before` / `after`, and each row's own empirically volatile leaf paths `V(pk)` (seen
 * moving over the quiet null step, or over a quiet post-`after` read), never unioned across rows.
 */
interface KeyedSlot {
  readonly b: KeyedRead
  readonly a: KeyedRead
  readonly volatile: ReadonlyMap<string, ReadonlySet<string>>
  readonly volatileRest: ReadonlySet<string>
}
type Calibration =
  | { readonly kind: 'keyed'; readonly slot: KeyedSlot }
  | { readonly kind: 'unkeyed' }
  | { readonly kind: 'changed' }
const UNKEYED: Calibration = Object.freeze({ kind: 'unkeyed' })
/**
 * Calibrate `V(pk)` / `V_rest` from the quiet null step (`step` -> `before`) and an optional quiet post-`after` read
 * (`after` -> `later`). Any keyless row, duplicate normalized id or envelope mismatch is `unkeyed` (the exact path);
 * a null step whose row membership moved is `changed`. A `later` read with other rows only never widens `V`.
 */
function calibrateKeyedSlot(
  step: unknown,
  before: unknown,
  after: unknown,
  later: unknown,
): Calibration {
  const [s, b, a] = [
    indexRowsByPrimaryKey(step),
    indexRowsByPrimaryKey(before),
    indexRowsByPrimaryKey(after),
  ]
  if (!s || !b || !a || s.key !== b.key || a.key !== b.key) return UNKEYED
  if (!samePkSet(s, b)) return { kind: 'changed' }
  const l = later === undefined ? null : indexRowsByPrimaryKey(later)
  const tail = l && l.key === a.key && samePkSet(a, l) ? l : null
  const volatile = new Map<string, Set<string>>()
  for (const pk of b.order) volatile.set(pk, diffLeafPaths(s.rows.get(pk)!, b.rows.get(pk)!))
  for (const pk of tail ? a.order : []) {
    const v = volatile.get(pk) ?? new Set<string>()
    volatile.set(pk, diffLeafPaths(a.rows.get(pk)!, tail!.rows.get(pk)!, v))
  }
  const volatileRest = diffLeafPaths(s.rest, b.rest)
  if (tail) diffLeafPaths(a.rest, tail.rest, volatileRest)
  return { kind: 'keyed', slot: { b, a, volatile, volatileRest } }
}
const NONE: ReadonlySet<string> = new Set()
/** Every surviving `pk` (in `before` order) equal modulo its own `V(pk)`, and the envelope modulo `V_rest`. */
const survivorsHold = (k: KeyedSlot, survivors: readonly string[]): boolean =>
  equalModulo(k.b.rest, k.a.rest, k.volatileRest) &&
  survivors.every(pk => {
    const [x, y] = [k.b.rows.get(pk), k.a.rows.get(pk)]
    return !!x && !!y && equalModulo(x, y, k.volatile.get(pk) ?? NONE)
  })
const sameOrder = (x: readonly string[], y: readonly string[]): boolean =>
  x.length === y.length && x.every((pk, i) => y[i] === pk)

/**
 * CE-7: a removal verifies only over a collection that never moved without the probe (no `V(pk)` and no `V_rest`).
 * Background movement means the window is not quiescent, and no wire fact attests that a readback is unfiltered (a
 * path segment or a server default filter scopes a view as well as a query string), so a row may leave the view on
 * its own state transition; `after` is exactly `before` minus the target's key, every survivor leaf-equal.
 */
function keyedRemovalHolds(k: KeyedSlot, removed: unknown): boolean {
  const target = rowPk(removed)
  if (target === null || !k.b.rows.has(target) || k.a.rows.has(target)) return false
  if (k.volatileRest.size > 0 || [...k.volatile.values()].some(v => v.size > 0)) return false
  const survivors = k.b.order.filter(pk => pk !== target)
  return sameOrder(survivors, k.a.order) && survivorsHold(k, survivors)
}
/**
 * CE-8: `after` is `before` plus exactly one row under a fresh key (an upsert of an existing key is never a create),
 * no row saw the privileged `field` move without the probe, and every survivor is equal modulo its own `V(pk)`.
 */
function keyedCreationHolds(k: KeyedSlot, created: unknown, field: string): boolean {
  const fresh = rowPk(created)
  if (fresh === null || k.b.rows.has(fresh) || k.a.order.length !== k.b.order.length + 1)
    return false
  // A leaf path under the row's own top-level `field` member: `["field"]` or `["field",...]`.
  const head = JSON.stringify([field]).slice(0, -1)
  for (const v of k.volatile.values())
    for (const path of v) if (path === `${head}]` || path.startsWith(`${head},`)) return false
  return (
    sameOrder(
      k.b.order,
      k.a.order.filter(pk => pk !== fresh),
    ) && survivorsHold(k, k.b.order)
  )
}

/** The shared custody / null-step / isolation window of one collection readback pair (see the module doc). */
function isolatedSlotWindow(
  facts: readonly FactExchange[],
  probe: FactExchange,
  before: FactExchange,
  after: FactExchange,
  ports: SlotDeltaPorts,
):
  | {
      readonly kind: 'bound'
      readonly b: WholeRead
      readonly a: WholeRead
      /** The primary-keyed calibration, or `null` (exact mode: the null step was byte-canonical equal). */
      readonly keyed: KeyedSlot | null
    }
  | Refuted {
  const cv = sealFactCustodyView(facts)
  if (!cv) return refuted('slot_delta_readback_unbound')
  const [bc, ac] = [wholeJsonRead(cv, before, 'credit'), wholeJsonRead(cv, after, 'credit')]
  const reader = (x: FactExchange) =>
    normStr(x.actorPersona) === normStr(before.actorPersona) &&
    !x.isAnonymous &&
    principalCredParity(x, before) === 'same'
  // R3-05 P0: a named non-prober custody session (a prober-only view proves a hide, never a delete)
  if (before.canonicalActor === null) return refuted('slot_delta_readback_unbound')
  const custody =
    before.canonicalActor !== probe.canonicalActor &&
    before.origin === probe.origin &&
    principalCredParity(probe, before) === 'distinct'
  if (!custody || !bc || !ac || !reader(after) || !ports.sameObject(before, after))
    return refuted('slot_delta_readback_unbound')
  const quiet = (open: FactExchange, close: FactExchange, own: FactExchange | null): boolean =>
    facts.every(
      w =>
        w.isReadOperation ||
        w === own ||
        !mutationMayHaveCommitted(w) ||
        ports.before(w, open) ||
        ports.before(close, w),
    )
  const nulls = facts.filter(
    n => n !== before && reader(n) && ports.sameObject(n, before) && ports.before(n, before),
  )
  const step = nulls.findLast(n => wholeJsonRead(cv, n, 'veto') !== null && quiet(n, before, null))
  const sc = step ? wholeJsonRead(cv, step, 'credit') : null
  if (!step || !sc) return refuted('slot_delta_null_step_missing')
  // A quiet post-`after` read of the same object (no possibly-committed write between): calibration only.
  const later = facts.find(
    n =>
      n !== after &&
      reader(n) &&
      ports.sameObject(n, before) &&
      ports.before(after, n) &&
      wholeJsonRead(cv, n, 'veto') !== null &&
      quiet(after, n, null),
  )
  const lc = later ? wholeJsonRead(cv, later, 'credit') : undefined
  if (lc === null) return refuted('slot_delta_readback_unbound')
  const keyed = calibrateKeyedSlot(sc.json, bc.json, ac.json, lc?.json)
  if (keyed.kind === 'changed') return refuted('slot_delta_null_step_changed')
  if (keyed.kind === 'unkeyed' && sc.canon !== bc.canon)
    return refuted('slot_delta_null_step_changed')
  if (!ports.before(before, probe) || !ports.before(probe, after) || !quiet(before, after, probe))
    return refuted('slot_delta_window_unquiet')
  return { kind: 'bound', b: bc, a: ac, keyed: keyed.kind === 'keyed' ? keyed.slot : null }
}

export function assessRowRemovalSlotDelta(
  facts: readonly FactExchange[],
  probe: FactExchange,
  before: FactExchange,
  after: FactExchange,
  targetId: string | null,
  ports: SlotDeltaPorts,
): SlotDelta {
  if (!targetId) return refuted('slot_delta_readback_unbound')
  const w = isolatedSlotWindow(facts, probe, before, after, ports)
  if (w.kind === 'refuted') return w
  const [b, a] = [collectionOf(w.b.json), collectionOf(w.a.json)]
  if (!b || !a || b.key !== a.key) return refuted('slot_delta_collection_unbound')
  const names = (v: unknown) => String(v) === targetId
  const hits = b.rows.map(r => rowHas(r, names))
  if (hits.includes(null)) return refuted('slot_delta_collection_unbound')
  const at = hits.indexOf(true)
  if (at < 0) return refuted('slot_delta_target_absent_before')
  if (hits.lastIndexOf(true) !== at) return refuted('slot_delta_collection_unbound')
  if (rowHas(w.a.json, names) !== false) return refuted('slot_delta_target_still_present')
  if (w.keyed)
    return keyedRemovalHolds(w.keyed, b.rows[at])
      ? SLOT_VERIFIED
      : refuted('slot_delta_not_isolated')
  const kept = canonRows(b.rows.filter((_, i) => i !== at))
  return b.rest === a.rest && kept !== null && kept === canonRows(a.rows)
    ? SLOT_VERIFIED
    : refuted('slot_delta_not_isolated')
}

/** How many times `marker` occurs in `text`. */
function occurrences(text: string, marker: string): number {
  let n = 0
  for (let i = text.indexOf(marker); i >= 0; i = text.indexOf(marker, i + marker.length)) n += 1
  return n
}
/** `node` is a JSON object whose own member `field` is a string carrying `marker`. */
const ownFieldCarries = (node: unknown, field: string, marker: string): boolean => {
  if (!node || typeof node !== 'object' || Array.isArray(node) || !Object.hasOwn(node, field))
    return false
  const v: unknown = (node as Record<string, unknown>)[field]
  return typeof v === 'string' && v.includes(marker)
}

/**
 * G5: a collection create (a REST `POST` answered by a bare `204` or any ack) lands the host marker in the privileged
 * `field` of exactly one new row. Beyond the shared window: the marker is absent from the whole before-read; the
 * after-read is the before-read plus one row (every other row, in order, and every non-row field equal); the marker
 * occurs exactly once in the after-read's wire text, inside that row's own `field` member; and the probe's sealed JSON
 * body carried it in its own top-level `field` member. A server that stripped the privileged field (the marker landing
 * in another member, or nowhere) refutes as `slot_delta_marker_unbound`.
 */
export function assessRowCreationSlotDelta(
  facts: readonly FactExchange[],
  probe: FactExchange,
  before: FactExchange,
  after: FactExchange,
  claim: SlotMarkerClaim,
  ports: SlotDeltaPorts,
): SlotDelta {
  const { marker, field } = claim
  if (!marker || !field || !ownFieldCarries(claim.submitted, field, marker))
    return refuted('slot_delta_marker_unbound')
  const w = isolatedSlotWindow(facts, probe, before, after, ports)
  if (w.kind === 'refuted') return w
  if (w.b.text.includes(marker)) return refuted('slot_delta_marker_present_before')
  const [b, a] = [collectionOf(w.b.json), collectionOf(w.a.json)]
  if (!b || !a || b.key !== a.key) return refuted('slot_delta_collection_unbound')
  const hits = a.rows.map(r => rowHas(r, v => typeof v === 'string' && v.includes(marker)))
  if (hits.includes(null)) return refuted('slot_delta_collection_unbound')
  const at = hits.indexOf(true)
  if (at < 0 || hits.lastIndexOf(true) !== at || occurrences(w.a.text, marker) !== 1)
    return refuted('slot_delta_marker_unbound')
  if (!ownFieldCarries(a.rows[at], field, marker)) return refuted('slot_delta_marker_unbound')
  if (w.keyed)
    return keyedCreationHolds(w.keyed, a.rows[at], field)
      ? SLOT_VERIFIED
      : refuted('slot_delta_not_isolated')
  const prior = canonRows(b.rows)
  return a.rows.length === b.rows.length + 1 &&
    b.rest === a.rest &&
    prior !== null &&
    prior === canonRows(a.rows.filter((_, i) => i !== at))
    ? SLOT_VERIFIED
    : refuted('slot_delta_not_isolated')
}
