/**
 * DJ-DBDIFF / DJ-BHW S2: the DB row-diff stage's decoded probe request (`layer: kernel`; pure, sync, zero-I/O, zero-LLM,
 * zero route / table / column vocabulary): its value leaves (`exchangeValuePlanes`) and its isolated map-key planes
 * (`decodeKeyAddressSlots`), and the ONE slot through which the request addresses a row (`probeAddressSlot`):
 *  - `target`: the row's high-entropy key rides the request target as ONE decoded path segment or query value (a
 *    second target coordinate naming it under the fold is two objects: the dup-PK guard). A body value leaf never
 *    addresses, a read operation's (`variables.id`) included: the peer-control judge has no body-value twin, so such a
 *    slot could never confirm (post-merge review pmr-ebee73596137);
 *  - `body_key`: the key is a map KEY of the body (`products[<pk>][col]`, `{"products":{"<pk>":{...}}}`), never a body
 *    value leaf (a value is a link: `{"product_id":"<pk>"}` addresses nothing). The key is the request's one
 *    high-entropy key (no second high-entropy key slot or incidental key, a batch), it appears nowhere else in the
 *    request target or body (under the fold), and every other high-entropy query / body value leaf is a value the
 *    addressed key's own direct child cells carry (a high-entropy path segment is the parent route; F1) (`products[<pk>][<col>]`, `/products/<pk>/<col>`): the write names one object.
 * Small decimal keys never address (`isValidBaselineObjectId`).
 */
import { sealFactCustodyView } from '../evidence-view/custody-view.ts'
import { uniqueKeySlot } from '../support/key-address-planes.ts'
import {
  decodeKeyAddressSlots,
  foldRequestHeaders,
  type DecodedKeyAddressPlane,
  type KeyAddressCarrier,
} from '../support/object-address-planes.ts'
import type { CustodyArm } from '../support/typed-outcome.ts'
import { isValidBaselineObjectId } from '../support/value-provenance.ts'
import { foldedId } from './db-row-diff-parties.ts'
import { exchangeValuePlanes, type WirePlaneValue } from './wire-value-planes.ts'

/** The probe's whole decoded request: its path, query and body value leaves (`null`: the request side is not whole). */
export interface ProbeRequestValues {
  /** Request-target value leaves (path segments and query values): the object the request addresses. */
  readonly target: ReadonlySet<string>
  /** Query and body value leaves: the values a write may carry into a cell. */
  readonly carried: ReadonlySet<string>
  /**
   * Each query / body field name (a JSON member's own key, a form or query name) and every value it carries (none for
   * a member holding only an object or an empty array).
   */
  readonly fields: ReadonlyMap<string, ReadonlySet<string>>
  /** The request's isolated map-key planes (query and form / JSON body keys; a `gap` never addresses). */
  readonly keys: DecodedKeyAddressPlane
  /** Every body value leaf by its wire coordinate (`form:<decoded name>`, `json:<RFC 6901 pointer>`). */
  readonly body: ReadonlyMap<string, ReadonlySet<string>>
  /** Every request-target value leaf by its coordinate (`path:<segment index>`, `query:<name>`). */
  readonly targetAt: ReadonlyMap<string, ReadonlySet<string>>
}

/** Where the probe's request addresses the row keyed `pk` (module doc). */
export type ProbeAddressSlot =
  | { readonly kind: 'target' }
  | {
      readonly kind: 'body_key'
      readonly carrier: KeyAddressCarrier
      readonly childKeys: readonly string[]
    }

/** The request-target slot (the small-integer judge's one slot kind too). */
export const REQUEST_TARGET_SLOT: ProbeAddressSlot = Object.freeze({ kind: 'target' })
const NONE: ReadonlySet<string> = new Set()

/** The field name one query / body value leaf rides under (`null`: a path segment, a header, or no named field). */
function fieldNameOf(v: WirePlaneValue): string | null {
  if (v.plane === 'query') return v.key
  if (v.plane !== 'request_body') return null
  if (v.key.startsWith('form:')) return v.key.slice('form:'.length)
  if (!v.key.startsWith('json:/') && !v.key.startsWith('args:/')) return null
  // RFC 6901: the leaf's own member name is the pointer's last reference token.
  return v.key
    .slice(v.key.lastIndexOf('/') + 1)
    .replaceAll('~1', '/')
    .replaceAll('~0', '~')
}

export function probeRequestValues(probe: CustodyArm): ProbeRequestValues | null {
  const view = sealFactCustodyView([probe.fact])
  if (view === null) return null
  const side = exchangeValuePlanes(view, probe.fact).request
  if (side.kind !== 'complete') return null
  const payload = view.requestPayload(probe.fact)
  const values = side.values.filter(v => v.role === 'value')
  const fields = new Map<string, Set<string>>()
  for (const v of side.values) {
    if (v.plane !== 'query' && v.plane !== 'request_body') continue
    const name = fieldNameOf(v)
    if (name === null) continue
    const carried = fields.get(name) ?? new Set<string>()
    fields.set(name, v.role === 'value' ? carried.add(v.value) : carried)
  }
  const body = new Map<string, Set<string>>()
  const targetAt = new Map<string, Set<string>>()
  for (const v of values) {
    if (v.plane === 'request_body') body.set(v.key, (body.get(v.key) ?? new Set()).add(v.value))
    if (v.plane !== 'path' && v.plane !== 'query') continue
    const at = `${v.plane}:${v.key}`
    targetAt.set(at, (targetAt.get(at) ?? new Set()).add(v.value))
  }
  const keys = decodeKeyAddressSlots({
    method: probe.fact.method,
    target: probe.fact.pathAndQuery,
    headers: foldRequestHeaders(probe.fact.requestHeaders),
    attestedAuthHeaders: probe.fact.attestedAuthHeaders,
    body: payload.kind === 'wire' ? payload.text : null,
  })
  return {
    target: new Set(
      values.filter(v => v.plane === 'path' || v.plane === 'query').map(v => v.value),
    ),
    carried: new Set(
      values.filter(v => v.plane === 'query' || v.plane === 'request_body').map(v => v.value),
    ),
    fields,
    keys,
    body,
    targetAt,
  }
}

/**
 * The values the body cell `<key>.<child>` carries under the map key spelled `exact` at `carrier` (a form
 * `<container>[<exact>][<child>]`, a JSON `<parent>/<exact>/<child>` scalar); empty when that cell is no scalar.
 */
export function keyedCellValues(
  values: ProbeRequestValues,
  carrier: KeyAddressCarrier,
  exact: string,
  child: string,
): ReadonlySet<string> {
  switch (carrier.plane) {
    case 'form_key':
      return values.body.get(`form:${carrier.containerKey}[${exact}][${child}]`) ?? NONE
    case 'body_json_key':
      // An escaped pointer token never aligns (fail closed): the key grammar never escapes a container key.
      if (child.includes('/') || child.includes('~')) return NONE
      return values.body.get(`json:${carrier.parentPointer}/${exact}/${child}`) ?? NONE
    default: {
      const unreachable: never = carrier
      throw new TypeError(`unknown key carrier ${JSON.stringify(unreachable)}`)
    }
  }
}

/** Every key of the request's map-key planes as sent: its key slots and its incidental (folded) keys. */
export const keyPlaneNames = (values: ProbeRequestValues): readonly string[] => [
  ...values.keys.slots.map(s => s.exact),
  ...values.keys.incidental,
]

/** The coordinates of `planes` holding a value that names `folded` (a high-entropy key, case-folded). */
const coordsNaming = (planes: ReadonlyMap<string, ReadonlySet<string>>, folded: string): string[] =>
  [...planes].flatMap(([at, vs]) => ([...vs].some(v => foldedId(v).includes(folded)) ? [at] : []))

/**
 * The slot through which the request addresses the row keyed `pk` (module doc), or `null`: `pk` is no high-entropy id,
 * or the request names it on no slot, at a value leaf, more than once, or beside a second high-entropy object.
 */
export function probeAddressSlot(values: ProbeRequestValues, pk: string): ProbeAddressSlot | null {
  if (!isValidBaselineObjectId(pk)) return null
  const folded = foldedId(pk)
  // The dup-PK guard: a `Set` reads `/a/<pk>/b/<pk>` as one leaf; two target coordinates naming the key are two slots.
  if (values.target.has(pk))
    return coordsNaming(values.targetAt, folded).length === 1 ? REQUEST_TARGET_SLOT : null
  const { keys } = values
  if (keys.gap !== null) return null
  const match = uniqueKeySlot(keys, pk)
  if (match.kind !== 'slot') return null
  const { carrier, childKeys } = match.slot
  const others = [...keys.slots.filter(s => s !== match.slot).map(s => s.exact), ...keys.incidental]
  if (others.some(k => isValidBaselineObjectId(k) || foldedId(k).includes(folded))) return null
  const cells = new Set(childKeys.flatMap(c => [...keyedCellValues(values, carrier, pk, c)]))
  for (const v of [...values.target, ...values.carried])
    if (foldedId(v).includes(folded)) return null
  // DJ-BHW F1: a high-entropy PATH segment is the parent route the keyed body writes under (`/containers/<id>`), so
  // single-object uniqueness spans the query and body planes only; the stage still vetoes a path naming another
  // target-table row (`targetAmbiguous`).
  for (const v of values.carried) if (isValidBaselineObjectId(v) && !cells.has(v)) return null
  return Object.freeze({ kind: 'body_key', carrier, childKeys })
}

/**
 * The request names `pk` (under the fold) on a map-key plane, or on two target coordinates: a body key or target leaf
 * that did not address alone is ambiguous.
 */
export const keyNamesRow = (values: ProbeRequestValues, pk: string): boolean =>
  keyPlaneNames(values).some(k => foldedId(k).includes(foldedId(pk))) ||
  coordsNaming(values.targetAt, foldedId(pk)).length > 1
