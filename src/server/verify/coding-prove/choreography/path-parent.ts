/**
 * The parent collection of an item path (`layer: verify`, pure, structural: no segment or parameter name is ever read).
 * Two derivations, never interchangeable, both keeping the item's scoping query (`withParentCollectionQuery`):
 *   - {@link slugSafeParentCollectionOf}: the leaf IS the item, whatever it spells (a slug is an item id), so a refuter
 *     never misses a listing because the id does not look like one;
 *   - {@link idScopedParentCollectionOf}: the item is the concrete id at the leaf or right above one trailing segment, so
 *     an RBAC witness of `/items/<id>/<action>` reads `/items` and a static leaf names no collection.
 */
import { isConcreteIdValue } from '../../inline/role-premise-coverage.ts'
import { withParentCollectionQuery } from '../parent-collection-query.ts'

/** `<collection>` of a REST item `<collection>/<item>`, its scoping query kept; null for a root / single-segment path. */
export function slugSafeParentCollectionOf(pathAndQuery: string): string | null {
  if (pathAndQuery.includes('#')) return null
  const at = pathAndQuery.indexOf('?')
  const segs = (at < 0 ? pathAndQuery : pathAndQuery.slice(0, at)).replace(/\/+$/, '').split('/')
  const item = segs.at(-1) ?? ''
  if (segs.length <= 2 || item === '') return null
  const query = at < 0 ? '' : pathAndQuery.slice(at + 1)
  return withParentCollectionQuery(segs.slice(0, -1).join('/'), query, item)
}

/** One path segment decodes to a concrete id (a malformed escape is none). */
function isIdSegment(segment: string | undefined): boolean {
  if (segment === undefined) return false
  try {
    return isConcreteIdValue(decodeURIComponent(segment))
  } catch {
    return false
  }
}

/**
 * The path above the concrete id, where that id is the leaf (`/api/items/it_7` -> `/api/items`) or sits right before one
 * trailing non-id segment (`/api/items/it_7/<tail>` -> `/api/items`, whatever the tail spells); else `null` (no such id,
 * or no segment left above it). The RBAC resolver re-checks what the witness pair proves about the probe.
 */
export function idScopedParentCollectionOf(pathAndQuery: string): string | null {
  const wire = pathAndQuery.split('#', 1)[0] ?? ''
  const at = wire.indexOf('?')
  const path = (at < 0 ? wire : wire.slice(0, at)).split('/').filter(seg => seg !== '')
  const idAt = isIdSegment(path.at(-1)) ? path.length - 1 : path.length - 2
  const item = path[idAt]
  if (idAt <= 0 || item === undefined || !isIdSegment(item)) return null
  const query = at < 0 ? '' : wire.slice(at + 1)
  return withParentCollectionQuery(`/${path.slice(0, idAt).join('/')}`, query, item)
}
