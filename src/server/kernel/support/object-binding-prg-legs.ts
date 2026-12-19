/**
 * OB-W2A: the Post-Redirect-Get and HTML legs of `resolveObjectBindingLegs` (pure k2 support).
 *
 * A form app names an object's containers in URI references, not in JSON: the owner's create answers a same-origin
 * 302 / 303 whose `Location` nests the new object under its container (`/boards/<board>/cards/<card>`), and the owner's
 * HTML page links (`href`) or posts (`action` / `formaction`) to the object under that container. Each leg reads one
 * such reference and returns the path slots that precede the object's own path slot: the CANDIDATE scope anchors of
 * the node. A candidate is only a claim; the graph verifies every claimed scope anchor on the sealed wire
 * (`verifyScopeAnchors`, `verifyContainment`) and never trusts it, so a leg can only add a check, never a credit.
 *
 * Fail closed: an unreadable body, an undecidable HTML attribute plane, a cross-origin or malformed reference, a value
 * carrying a character reference (`&`: its raw and decoded spellings differ) or a reference that names the node in no
 * single path slot yields no candidate. No key name, route word or id shape is read.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import type { AttestedObjectId } from '../../../shared/brands.ts'
import { decodeHtmlAttrPlane } from './html-attr-planes.ts'
import { prgLocation } from './object-binding-containment.ts'
import { resolveScopedAddress } from './object-binding-scope.ts'
import type { ScopedAddress } from './object-binding-scope.ts'
import { responseTextOf } from './object-binding-types.ts'
import type { BindingExchange, BindingView } from './object-binding-types.ts'
import { foldRequestHeaders } from './object-address-planes.ts'

/** The URL-valued HTML attributes that address an object (a link, a form target, an embedded resource). */
const URL_ATTRS: ReadonlySet<string> = new Set(['href', 'action', 'formaction', 'src'])

/** `node`'s ONE path slot in the URI reference `ref` resolved against `base`'s request (same origin only), or `null`. */
function uriNodeSlot(
  base: BindingExchange,
  ref: string,
  node: AttestedObjectId,
): { readonly at: ScopedAddress; readonly depth: number } | null {
  const from = URL.parse(base.request.target, base.origin)
  const url = from === null ? null : URL.parse(ref.trim(), from)
  if (from === null || url === null || url.origin !== from.origin) return null
  const at = resolveScopedAddress(
    {
      method: 'GET',
      target: `${url.pathname}${url.search}`,
      headers: foldRequestHeaders({}),
      attestedAuthHeaders: [],
      body: null,
    },
    node,
    [],
  )
  return at.kind === 'scoped' && at.target.plane === 'path' ? { at, depth: at.target.depth } : null
}

/**
 * The folded path slots before `node`'s own path slot in one URI reference `ref` resolved against `base`'s request
 * (same origin only), or `[]` when the reference does not address `node` as exactly one path slot.
 */
function uriAncestorSlots(
  base: BindingExchange,
  ref: string,
  node: AttestedObjectId,
): readonly string[] {
  const hit = uriNodeSlot(base, ref, node)
  if (hit === null) return []
  return hit.at.slots.flatMap(s =>
    s.carrier.plane === 'path' && s.carrier.index < hit.depth ? [s.folded] : [],
  )
}

/** PRG create leg: the owner's create redirect `Location` names `node` as its ONE, terminal path slot. */
export function prgCreatesNode(
  view: BindingView,
  mint: BindingExchange,
  node: AttestedObjectId,
): boolean {
  const location = prgLocation(view, mint)
  const hit = location === null ? null : uriNodeSlot(mint, location, node)
  return hit !== null && hit.at.path.length === hit.depth + 1
}

/** PRG `Location` leg: the containers the owner's create redirect nests `node` under (`[]`: no sole PRG `Location`). */
export function prgLocationLegs(
  view: BindingView,
  mint: BindingExchange,
  node: AttestedObjectId,
): readonly string[] {
  const location = prgLocation(view, mint)
  return location === null ? [] : uriAncestorSlots(mint, location, node)
}

/**
 * HTML read / write leg: the containers an owner HTML page nests `node` under, over every link (`href`, `src`) and
 * form target (`action`, `formaction`) that addresses it (`[]`: no readable HTML attribute plane).
 */
export function htmlPageLegs(
  view: BindingView,
  page: BindingExchange,
  node: AttestedObjectId,
): readonly string[] {
  const body = responseTextOf(view, page)
  if (body.kind !== 'text') return []
  const plane = decodeHtmlAttrPlane(body.text)
  if (plane.kind === 'undecidable') return []
  return plane.attrs.flatMap(a =>
    URL_ATTRS.has(a.name) && !a.value.includes('&') ? uriAncestorSlots(page, a.value, node) : [],
  )
}
