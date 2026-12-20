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
 */
import { mutationMayHaveCommitted } from '../fact-graph/builder.ts'
import { isHttp2xx } from '../fact-graph/predicates.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { boundedCanonicalJson, walkJsonLeavesBounded } from './bounded-json-walk.ts'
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

/** A complete, lossless JSON 2xx read: its wire text, decode and wire-text identity. */
type WholeRead = { readonly text: string; readonly json: unknown; readonly canon: string }
function wholeJsonRead(cv: FactCustodyView, f: FactExchange): WholeRead | null {
  if (!f.isReadOperation || !isHttp2xx(f.status) || f.semanticOutcome !== 'ok') return null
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

/** The shared custody / null-step / isolation window of one collection readback pair (see the module doc). */
function isolatedSlotWindow(
  facts: readonly FactExchange[],
  probe: FactExchange,
  before: FactExchange,
  after: FactExchange,
  ports: SlotDeltaPorts,
): { readonly kind: 'bound'; readonly b: WholeRead; readonly a: WholeRead } | Refuted {
  const cv = sealFactCustodyView(facts)
  if (!cv) return refuted('slot_delta_readback_unbound')
  const [bc, ac] = [wholeJsonRead(cv, before), wholeJsonRead(cv, after)]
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
  const step = nulls.findLast(n => wholeJsonRead(cv, n) !== null && quiet(n, before, null))
  if (!step) return refuted('slot_delta_null_step_missing')
  if (wholeJsonRead(cv, step)?.canon !== bc.canon) return refuted('slot_delta_null_step_changed')
  if (!ports.before(before, probe) || !ports.before(probe, after) || !quiet(before, after, probe))
    return refuted('slot_delta_window_unquiet')
  return { kind: 'bound', b: bc, a: ac }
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
  const prior = canonRows(b.rows)
  return a.rows.length === b.rows.length + 1 &&
    b.rest === a.rest &&
    prior !== null &&
    prior === canonRows(a.rows.filter((_, i) => i !== at))
    ? SLOT_VERIFIED
    : refuted('slot_delta_not_isolated')
}
