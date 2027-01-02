// The lists of WorkOS: `limit`, `order`, and the numbers `before` and `after` which a page begins. The rules are those of its API
// description and of its emulator (`core/pagination.ts`, `core/middleware/strict-query.ts`). A parameter that a list does not have
// is refused, as WorkOS does: an app that sends one would take the whole list for a chosen part.
import { invalid } from './fields.mjs'

const PAGING = ['limit', 'order', 'before', 'after']
const ORDERS = ['normal', 'desc', 'asc']
/** WorkOS's own: how many a page has when nobody says, and at most. */
const PAGE = { usual: 10, most: 100 }

/** The parameter a key names: `statuses[]` and `statuses[0]` are `statuses`. @param {string} key */
const nameOf = key => key.replace(/\[.*$/, '')

/** @param {URLSearchParams} query @param {string} name @returns {string[]} */
export const several = (query, name) =>
  [...query]
    .filter(([key]) => nameOf(key) === name)
    .flatMap(([, value]) => value.split(','))

/**
 * What a parameter that takes one value got; null: nothing came. Two values, or a list, are none.
 * @param {URLSearchParams} query @param {string} name
 */
function single(query, name) {
  const keys = [...query.keys()].filter(key => nameOf(key) === name)
  if (keys.length === 0) return null
  return keys.length === 1 && keys[0] === name ? { value: query.get(name) } : { value: undefined }
}

/**
 * Refuse what the list does not take.
 * @param {URLSearchParams} query @param {string[]} filters what it has besides paging
 */
function assertQuery(query, filters) {
  const errors = [...new Set([...query.keys()].map(nameOf))]
    .filter(name => !PAGING.includes(name) && !filters.includes(name))
    .map(field => ({ field, code: `property ${field} should not exist` }))
  const limit = single(query, 'limit')
  if (limit !== null) {
    const count = Number(limit.value)
    const field = 'limit'
    if (!(count >= 1)) errors.push({ field, code: 'limit must not be less than 1' })
    else if (count > PAGE.most)
      errors.push({ field, code: `limit must not be greater than ${PAGE.most}` })
    else if (!Number.isInteger(count))
      errors.push({ field, code: 'limit must be an integer number' })
  }
  const order = single(query, 'order')
  if (order !== null && !ORDERS.includes(String(order.value)))
    errors.push({
      field: 'order',
      code: `order must be one of the following values: ${ORDERS.join(', ')}`,
    })
  if (errors.length > 0) throw invalid(errors)
}

/**
 * One page. In the order `normal`, the newest come first as in `desc`, and `before` leads to older ones and `after` to newer.
 * @template {{ id: string }} T
 * @param {T[]} rows the oldest first @param {URLSearchParams} query @param {(row: T) => object} show
 * @param {{ filters?: string[], order?: 'normal' | 'desc' }} [list] `order`: the one of a call that names none
 */
export function pageOf(rows, query, show, { filters = [], order: usual = 'desc' } = {}) {
  assertQuery(query, filters)
  const order = query.get('order') ?? usual
  const limit = Number(query.get('limit') ?? PAGE.usual)
  const sorted = order === 'asc' ? rows : rows.toReversed()
  const [behind, ahead] = order === 'normal' ? ['before', 'after'] : ['after', 'before']
  const placeOf = (/** @type {string} */ name) =>
    sorted.findIndex(({ id }) => id === query.get(name))
  // A number that is not there (any more) sets no bound.
  const [last, next] = [placeOf(behind), placeOf(ahead)]
  const end = next === -1 ? sorted.length : next
  // Backwards, the page is the one that lies next to where the app stands.
  const start = last === -1 && next !== -1 ? Math.max(0, end - limit) : last + 1
  const page = sorted.slice(start, Math.min(end, start + limit))
  const [first, final] = [page[0], page[page.length - 1]]
  const bounds = {
    [ahead]: first !== undefined && start > 0 ? first.id : null,
    [behind]: final !== undefined && start + page.length < sorted.length ? final.id : null,
  }
  return {
    object: 'list',
    data: page.map(show),
    list_metadata: { before: bounds.before, after: bounds.after },
  }
}
