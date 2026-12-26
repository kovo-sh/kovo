/**
 * AuthZ kernel, exact object anchor (M4; pure k2 leaf, zero key-name or route vocabulary). An address atom anchors an
 * effect only when it is the exact leaf target of BOTH the probe and the owner exchange that shows the effect. A parent
 * or foreign-key id the probe names instead (`/orgs/10` for note `99` of org `10`) is no leaf of the owner's locator, and
 * an id a request spells twice (`/orgs/10/notes/10`) names two objects. One exception: a REST write whose body only
 * repeats its terminal path id (`PATCH /notes/99 {"id":99}`) still targets that path id when the other exchange reads
 * the very same resource path under the same query (`GET /notes/99`). Under any other the repeat may be a foreign key to
 * the owner's object from a record of another type that shares its id (`PATCH /comments/99 {"noteId":99}`), so it anchors
 * nothing. Nor does the path or query id of a write whose body names a second round-born id: that id may be the owner's
 * object under its other name (`PATCH /comments/99 {"note":"nt_x"}`).
 *
 * Leaf slots: the deepest key of the path (`isDeepestSmallIntPathSlot`: terminal, or before static sub-views only), a
 * query value, or a body value of a read or of a non-REST operation (whose body IS its address). A REST write's body
 * value is a reference, never its target. An undecoded operation (repeated JSON key, unrecorded headers) anchors nothing.
 */
import type { SightingExchange } from './first-sight.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import type { AddressSlot } from './object-address-planes.ts'
import { isDeepestSmallIntPathSlot } from '../causal/db-row-ownership.ts'
import { extractRequestAddressSurface, requestPathSegments } from './object-address.ts'

export type ObjectAnchorRejectCode =
  | 'operation_or_object_unbound'
  | 'parent_fk_alias_not_leaf_target'

export type ObjectAnchor =
  | { readonly kind: 'anchored'; readonly atoms: readonly string[] }
  | { readonly kind: 'refused'; readonly code: ObjectAnchorRejectCode }

const inBody = ({ carrier }: AddressSlot): boolean =>
  carrier.plane === 'body_json' || carrier.plane === 'form'
/** The raw query: it can name the resource type (`/records/99?type=notes`), so two of them are two resources. */
const queryOf = ({ request }: SightingExchange): string =>
  request.target.split('?').slice(1).join('?')

/** Whether `other` addresses `x`'s whole resource path, or a sub-view below it, on the same origin and query. */
function sharesResourcePath(
  view: EvidenceView,
  x: SightingExchange,
  other: SightingExchange,
): boolean {
  const [path, under] = [x, other].map(e => requestPathSegments(e.request.target))
  const sameOrigin = !('kind' in view.bind(x.ref, other.ref, ['origin'], { baseline: null }))
  if (!sameOrigin || !path || !under || queryOf(x) !== queryOf(other)) return false
  return path.every((segment, i) => under[i] === segment)
}

/**
 * The atoms `x` addresses as its exact leaf target (`null`: its operation or address planes do not decode). `other` is
 * the exchange `x` is bound to: it alone tells a body echo of the path id from a reference to another object.
 */
function leafAtoms(
  view: EvidenceView,
  x: SightingExchange,
  other: SightingExchange,
  atoms: readonly string[],
): readonly string[] | null {
  const operation = view.decodedOperation(x.ref)
  const surface = extractRequestAddressSurface(x.request)
  if (!operation.ok || surface.kind === 'undecidable') return null
  const bodyAddresses = surface.readOnly || operation.value.transport !== 'rest'
  return atoms.filter(atom => {
    const hits = surface.slots.filter(s => s.exact === atom)
    const [hit, ...rest] = hits
    if (hit === undefined) return false
    // A write that also names another round-born id in its body may only reference the owner's object there.
    const cites = surface.slots.some(s => inBody(s) && s.exact !== atom && atoms.includes(s.exact))
    if (!surface.readOnly && !inBody(hit) && cites) return false
    if (rest.length > 0) {
      // A body that is itself an address names a second object; a REST write's body may echo the terminal path id.
      const target = hits.find(s => s.carrier.plane === 'path' && s.carrier.terminal)
      const echoes = hits.every(s => s === target || inBody(s))
      const isEcho = target !== undefined && echoes && !bodyAddresses
      return isEcho && sharesResourcePath(view, x, other)
    }
    if (hit.carrier.plane === 'path') return isDeepestSmallIntPathSlot(surface, atom)
    return hit.carrier.plane === 'query' || (hit.carrier.plane !== 'header' && bodyAddresses)
  })
}

/** Binds the probe to the one object the owner's `locator` read, by the round-born `atoms` both address as a leaf. */
export function bindExactLeafTarget(
  view: EvidenceView,
  atoms: readonly string[],
  probe: SightingExchange,
  locator: SightingExchange,
): ObjectAnchor {
  const probed = leafAtoms(view, probe, locator, atoms)
  const located = leafAtoms(view, locator, probe, atoms)
  if (!probed || !located) return { kind: 'refused', code: 'operation_or_object_unbound' }
  const shared = probed.filter(atom => located.includes(atom))
  return shared.length > 0
    ? { kind: 'anchored', atoms: shared }
    : { kind: 'refused', code: 'parent_fk_alias_not_leaf_target' }
}
