/**
 * C84-W1 (M4): unified object addressing (pure k2 support; never imports k3 `oracles/**` or `invariants/**`).
 *
 * `extractRequestAddressSurface` decodes one raw request into its address slots (`object-address-planes.ts`), with
 * principal-credential and volatile transport headers excluded through `request-credentials.ts`. `touchOf` relates
 * that surface to ONE object handle by exact slot equality with the handle's attested binding key, three-valued:
 *   - `exact_leaf`: the value is the request's target. Only a terminal path segment, a query / header value, or a body
 *     slot of a replay-safe read; `sole_target` when no other slot or key embeds it (a GraphQL document is a slot too) and no batch list
 *     carries it. A terminal path hit stays the target when a body slot merely echoes it.
 *   - `parent_ancestor`: a non-terminal path segment, or a body / variable slot of a write (a reference or foreign key,
 *     never proof the write targeted it). It never masquerades as the target object.
 *   - `does_not_address`: no slot equals the value and a complete decoded search of every raw plane (credential header
 *     values included) shows no occurrence.
 *   - `undecidable`: an unattested handle, an undecodable plane, two address slots carrying the value
 *     (`value_collision`), or an occurrence that is not a slot (`embedded_value`).
 * `objectScopeAdmits(touch, polarity)` is the one polarity collapse: `credit` admits only a sole-target exact leaf;
 * `veto` stands on everything except a proven `does_not_address`. So `undecidable` fails closed both ways: it never
 * earns credit and never lifts a veto (a create is credited only from `!objectScopeAdmits(touch, 'veto')`).
 *
 * C84-W4 (M1): the denied single-object control binding (`addressedObjectId`, `isCollectionLevelRoute`,
 * `bodyTargetsOnlyObject`, formerly `proof-kernel/control-object-address.ts`) lives here too, so the kernel has one
 * object-addressing module. It compares the denied control's id VERBATIM (never through the identity fold: `Doc1` and
 * `doc1` can be two objects), and decodes a raw body only losslessly: a repeated key, a numeral a double cannot carry,
 * or an undecodable body never binds.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import type { BindableObjectHandle } from './entity-handle.ts'
import { objectBindingKey } from './entity-handle.ts'
import { decodeAddressPlanes } from './object-address-planes.ts'
import type {
  AddressCarrier,
  AddressRequest,
  AddressSlot,
  DecodedAddressPlanes,
} from './object-address-planes.ts'
import { planesWitnessAbsence } from './plane-decode.ts'
import { exchangeAuthHeaderPredicate, isVolatileTransportHeader } from './request-credentials.ts'

export type RequestAddressSurface = DecodedAddressPlanes

export type ObjectTouchGap =
  | 'duplicate_key'
  | 'unreadable_plane'
  | 'unmodeled_envelope'
  | 'handle_not_attested'
  | 'value_collision'
  | 'embedded_value'

export type ObjectTouch =
  | {
      readonly kind: 'exact_leaf'
      readonly carrier: AddressCarrier
      readonly exclusivity: 'sole_target' | 'shares_slot_shape'
    }
  | { readonly kind: 'parent_ancestor'; readonly carrier: AddressCarrier }
  | { readonly kind: 'does_not_address'; readonly slotsWalked: number }
  | { readonly kind: 'undecidable'; readonly gap: ObjectTouchGap }

/** Credit needs proof the request addresses the object; a veto stands unless the request provably does not. */
export type ObjectScopePolarity = 'credit' | 'veto'

/**
 * The address surface of one raw request: every plane decoded, credential / volatile headers never slots. A credential
 * header can still carry a server-read selector (a cookie-held workspace id), so its values join the raw planes: they
 * block `does_not_address` and make a value requester-supplied, never credit.
 */
export function extractRequestAddressSurface(req: AddressRequest): RequestAddressSurface {
  const isCredential = exchangeAuthHeaderPredicate({ attestedAuthHeaders: req.attestedAuthHeaders })
  const surface = decodeAddressPlanes(
    req,
    lower => !isCredential(lower) && !isVolatileTransportHeader(lower),
  )
  if (surface.kind === 'undecidable' || req.headers.kind === 'duplicate_key') return surface
  const credentialValues = [...req.headers.entries].flatMap(([n, v]) =>
    isCredential(n) ? [v] : [],
  )
  return { ...surface, rawPlanes: [...surface.rawPlanes, ...credentialValues] }
}

const isBodyPlane = (c: AddressCarrier): boolean => c.plane === 'body_json' || c.plane === 'form'

/** Whether a single hit is the request's target (an exact leaf) or only a parent / reference. */
function isTargetCarrier(c: AddressCarrier, readOnly: boolean): boolean {
  switch (c.plane) {
    case 'path':
      return c.terminal
    case 'query':
    case 'header':
      return true
    case 'form':
    case 'body_json':
      return readOnly
    default: {
      const unhandled: never = c
      return unhandled
    }
  }
}

function exclusivityOf(
  hit: AddressSlot,
  others: readonly AddressSlot[],
  incidental: readonly string[],
  key: string,
) {
  const listed = hit.carrier.plane === 'body_json' && hit.carrier.listed
  const embedded = others.some(s => s.folded.includes(key)) || incidental.some(t => t.includes(key))
  return listed || embedded ? 'shares_slot_shape' : 'sole_target'
}

/** How one request touches one object handle (see the module header). */
export function touchOf(surface: RequestAddressSurface, handle: BindableObjectHandle): ObjectTouch {
  const key = objectBindingKey(handle)
  if (key === null) return { kind: 'undecidable', gap: 'handle_not_attested' }
  if (surface.kind === 'undecidable') return { kind: 'undecidable', gap: surface.gap }
  const hits = surface.slots.filter(s => s.folded === key)
  const others = surface.slots.filter(s => s.folded !== key)
  if (hits.length === 0) {
    const absent = planesWitnessAbsence(surface.rawPlanes, view => view.toLowerCase().includes(key))
    return absent
      ? { kind: 'does_not_address', slotsWalked: surface.slots.length }
      : { kind: 'undecidable', gap: 'embedded_value' }
  }
  const terminal = hits.find(s => s.carrier.plane === 'path' && s.carrier.terminal)
  const echoesOnly =
    terminal !== undefined && hits.every(s => s === terminal || isBodyPlane(s.carrier))
  if (hits.length > 1 && !echoesOnly) return { kind: 'undecidable', gap: 'value_collision' }
  const hit = terminal ?? hits[0]!
  if (!isTargetCarrier(hit.carrier, surface.readOnly))
    return { kind: 'parent_ancestor', carrier: hit.carrier }
  return {
    kind: 'exact_leaf',
    carrier: hit.carrier,
    exclusivity: exclusivityOf(hit, others, surface.incidental, key),
  }
}

/** The one polarity collapse of an object touch (see the module header). */
export function objectScopeAdmits(touch: ObjectTouch, polarity: ObjectScopePolarity): boolean {
  switch (touch.kind) {
    case 'exact_leaf':
      return polarity === 'veto' || touch.exclusivity === 'sole_target'
    case 'parent_ancestor':
    case 'undecidable':
      return polarity === 'veto'
    case 'does_not_address':
      return false
    default: {
      const unhandled: never = touch
      return unhandled
    }
  }
}

/** Percent-decoded path segments of a concrete request target, verbatim (never folded); `null` on a malformed escape. */
export function requestPathSegments(
  pathAndQuery: string | null | undefined,
): readonly string[] | null {
  const path = (pathAndQuery ?? '').split('?')[0]!.split('#')[0]!
  const out: string[] = []
  for (const seg of path.split('/')) {
    if (!seg) continue
    try {
      out.push(decodeURIComponent(seg))
    } catch (err) {
      if (err instanceof URIError) return null
      throw err
    }
  }
  return out
}

/** Verbatim object id a single-object request addresses (its last concrete path segment), or `null`. */
export function addressedObjectId(pathAndQuery: string | null | undefined): string | null {
  const last = requestPathSegments(pathAndQuery)?.at(-1)
  return last && !last.startsWith(':') && !last.startsWith('{') ? last : null
}

/** `probeRoute` is the collection of the `<collection>/:id` template `controlRoute`, or one static segment below it. */
export function isCollectionLevelRoute(controlRoute: string, probeRoute: string): boolean {
  if (!controlRoute.endsWith('/:id')) return false
  const collection = controlRoute.slice(0, -'/:id'.length)
  if (!collection) return false
  if (probeRoute === collection) return true
  if (!probeRoute.startsWith(`${collection}/`)) return false
  const rest = probeRoute.slice(collection.length + 1)
  return rest.length > 0 && !rest.includes('/') && rest !== ':id'
}

interface BodyLeaf {
  /** Leaf path with every array index generalized to `*` (the sibling slots of one target list share it). */
  readonly shape: string
  readonly value: string
}

/** Every scalar JSON leaf of `body` (iterative: no recursion depth or count ceiling on host-recorded bodies). */
function bodyLeaves(body: unknown): BodyLeaf[] {
  const leaves: BodyLeaf[] = []
  const stack: Array<readonly [unknown, string]> = [[body, '']]
  while (stack.length > 0) {
    const [value, shape] = stack.pop()!
    if (typeof value === 'string' || typeof value === 'boolean') {
      leaves.push({ shape, value: String(value) })
    } else if (typeof value === 'number') {
      if (Number.isFinite(value)) leaves.push({ shape, value: String(value) })
    } else if (Array.isArray(value)) {
      for (const item of value) stack.push([item, `${shape}[*]`])
    } else if (value !== null && typeof value === 'object') {
      for (const [k, v] of Object.entries(value as Record<string, unknown>))
        stack.push([v, shape ? `${shape}.${k}` : k])
    }
  }
  return leaves
}

/**
 * The lossless reading of a raw body text (a host pre-parsed record is walked as recorded); `undefined` (binds nothing)
 * for a repeated key, a numeral a double cannot carry verbatim, or an undecodable / truncated text.
 */
function losslessBody(requestBody: unknown): unknown {
  if (typeof requestBody !== 'string') return requestBody
  const wire = parseWireJsonText(requestBody)
  return wire.kind === 'unique' && wire.exactNumerals.size === 0 ? wire.value : undefined
}

/**
 * The probe body targets `objectId`: >= 1 scalar leaf equals it verbatim. Unless `siblingTargets` is set (the control
 * contract lets the arms differ in request payload, e.g. a partial-authz batch mixing own and foreign ids), every leaf
 * sharing an addressing slot shape with such a hit equals it too (no other object rides the same target list).
 */
export function bodyTargetsOnlyObject(
  requestBody: unknown,
  objectId: string,
  siblingTargets: 'allowed' | 'forbidden',
): boolean {
  const leaves = bodyLeaves(losslessBody(requestBody))
  const hitShapes = new Set(leaves.filter(l => l.value === objectId).map(l => l.shape))
  if (hitShapes.size === 0) return false
  return (
    siblingTargets === 'allowed' ||
    leaves.every(l => !hitShapes.has(l.shape) || l.value === objectId)
  )
}
