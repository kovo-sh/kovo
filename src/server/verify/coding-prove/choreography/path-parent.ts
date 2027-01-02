/**
 * The parent collection of an item path (`layer: verify`, pure, structural: no segment or parameter name is ever read),
 * its scoping query kept (`withParentCollectionQuery`). The leaf IS the item, whatever it spells (a slug is an item id), so
 * a refuter never misses a listing because the id does not look like one.
 */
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
