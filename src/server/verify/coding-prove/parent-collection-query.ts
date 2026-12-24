/**
 * The query a probe's parent-collection read keeps (`layer: verify`, pure): an item URL's scoping parameters
 * (`/api/items/42?user=1`) are required on its collection too (`/api/items?user=1`), so the host sends them there
 * verbatim. Only a pair whose value IS the item's own id is dropped: it names the item, never the collection.
 * Structural only: no parameter name is ever read.
 */

/** The decoded query value `raw` spells (form decoding never throws on a malformed escape). */
const decoded = (raw: string): string => new URLSearchParams(`v=${raw}`).get('v') ?? ''

/** `collection` (a bare path) with `query`'s raw pairs, minus every pair whose value equals the path segment `item`. */
export function withParentCollectionQuery(collection: string, query: string, item: string): string {
  // A `+` or `&` is a literal in a path segment but not in a form-encoded value.
  const id = decoded(item.replaceAll('+', '%2B').replaceAll('&', '%26'))
  const kept = query.split('&').filter(pair => {
    const eq = pair.indexOf('=')
    return pair !== '' && (eq < 0 || decoded(pair.slice(eq + 1)) !== id)
  })
  return kept.length === 0 ? collection : `${collection}?${kept.join('&')}`
}
