// Stripe request parameters as stripe-node and curl send them: form-encoded with brackets (`items[0][price]=price_1`,
// `metadata[plan]=pro`, `expand[]=customer`), decoded into nested objects and arrays. Every value stays a string, as
// on the wire; an empty string is Stripe's "unset" (`cancel_at=` clears it). Also: Stripe's error answer, the list
// envelope every list route shares, and the small typed readers the billing routes use.
import { randomBytes } from 'node:crypto'

/**
 * @typedef {string | ParamList | Params} ParamValue
 * @typedef {ParamValue[]} ParamList
 * @typedef {{ [key: string]: ParamValue }} Params
 * @typedef {{ object: 'list', data: object[], has_more: boolean, url: string }} StripeList
 */

/** A Stripe API error: the HTTP status and the `error` object Stripe answers with. */
export class StripeError extends Error {
  /**
   * @param {number} status
   * @param {string} message
   * @param {{ type?: 'invalid_request_error' | 'card_error' | 'api_error', code?: string, param?: string,
   *   decline_code?: string }} [detail]
   */
  constructor(status, message, detail = {}) {
    super(message)
    this.status = status
    this.body = { error: { type: detail.type ?? 'invalid_request_error', message, ...detail } }
  }
}

/** A new Stripe-style id: the resource prefix and 24 random hex characters. @param {string} prefix */
export const newId = prefix => `${prefix}_${randomBytes(12).toString('hex')}`

/**
 * An empty record for keys the sender chose: with no prototype, `__proto__` or `constructor` is a key like any other.
 * @returns {Record<string, any>}
 */
const keyRecord = () => Object.create(null)

/** Whether every key of a decoded bracket object is an array index. @param {Record<string, unknown>} node */
const indexKeys = node =>
  Object.keys(node).every(k => k !== '' && [...k].every(ch => ch >= '0' && ch <= '9'))

/** The bracket steps of a key: `items[0][price]` → `['items', '0', 'price']`; `expand[]` → `['expand', '']`. */
function keySteps(key) {
  const open = key.indexOf('[')
  if (open <= 0 || !key.endsWith(']')) return [key]
  const steps = [key.slice(0, open)]
  for (const part of key.slice(open + 1, -1).split('][')) steps.push(part)
  return steps
}

/** Turn every all-index object into an array, ordered by index. @param {any} node @returns {ParamValue} */
function arrays(node) {
  if (typeof node === 'string') return node
  const keys = Object.keys(node)
  const out = Object.fromEntries(keys.map(k => [k, arrays(node[k])]))
  if (keys.length === 0 || !indexKeys(node)) return out
  return keys.sort((a, b) => Number(a) - Number(b)).map(k => out[k])
}

/**
 * Decode a form or query string the way Stripe reads it.
 * @param {string} text
 * @returns {Params}
 */
export function decodeParams(text) {
  const root = keyRecord()
  for (const [key, value] of new URLSearchParams(text)) {
    const steps = keySteps(key)
    let node = root
    for (const [i, raw] of steps.entries()) {
      const last = i === steps.length - 1
      const step = raw === '' ? String(Object.keys(node).length) : raw
      if (last) {
        node[step] = value
        break
      }
      if (node[step] === undefined || typeof node[step] === 'string') node[step] = keyRecord()
      node = node[step]
    }
  }
  return /** @type {Params} */ (arrays(root))
}

/** @param {ParamValue | undefined} v @returns {v is Params} */
export const isParams = v => v !== undefined && typeof v === 'object' && !Array.isArray(v)

/**
 * A string parameter, or null when absent. An object or array where a string belongs is refused.
 * @param {ParamValue | undefined} v @param {string} name
 */
export function str(v, name) {
  if (v === undefined) return null
  if (typeof v !== 'string') throw new StripeError(400, `Invalid string: ${name}`, { param: name })
  return v
}

/** An integer parameter, or null when absent or unset (''). @param {ParamValue | undefined} v @param {string} name */
export function int(v, name) {
  const s = str(v, name)
  if (s === null || s === '') return null
  const n = Number(s)
  if (!Number.isInteger(n)) throw new StripeError(400, `Invalid integer: ${s}`, { param: name })
  return n
}

/** A boolean parameter, or null when absent. @param {ParamValue | undefined} v @param {string} name */
export function bool(v, name) {
  const s = str(v, name)
  if (s === null) return null
  if (s === 'true') return true
  if (s === 'false') return false
  throw new StripeError(400, `Invalid boolean: ${s}`, { param: name })
}

/**
 * One of `allowed`, or `fallback` when absent.
 * @template {string} T @param {ParamValue | undefined} v @param {readonly T[]} allowed @param {T} fallback
 * @param {string} name @returns {T}
 */
export function oneOf(v, allowed, fallback, name) {
  const s = str(v, name)
  if (s === null) return fallback
  if (!allowed.includes(/** @type {T} */ (s)))
    throw new StripeError(400, `Invalid ${name}: must be one of ${allowed.join(', ')}`, {
      param: name,
    })
  return /** @type {T} */ (s)
}

/** A list parameter (`items[0][...]`), empty when absent. @param {ParamValue | undefined} v @param {string} name */
export function list(v, name) {
  if (v === undefined) return []
  if (!Array.isArray(v)) throw new StripeError(400, `Invalid array: ${name}`, { param: name })
  return v
}

/**
 * Metadata after an update: each key set, a key set to '' removed, and `metadata=''` clearing all of it.
 * @param {Record<string, string>} current @param {ParamValue | undefined} v
 * @returns {Record<string, string>}
 */
export function mergeMetadata(current, v) {
  if (v === undefined) return current
  if (v === '') return {}
  if (!isParams(v))
    throw new StripeError(400, 'Invalid metadata: must be an object', { param: 'metadata' })
  const out = Object.assign(keyRecord(), current)
  for (const [key, value] of Object.entries(v)) {
    if (typeof value !== 'string')
      throw new StripeError(400, `Invalid metadata[${key}]`, { param: `metadata[${key}]` })
    if (value === '') delete out[key]
    else out[key] = value
  }
  return out
}

/**
 * One page of a list, newest first, with Stripe's `limit` (1-100, default 10), `starting_after` and `ending_before`.
 * @param {object[]} items every matching object, newest first
 * @param {Params} params @param {string} url the list's path
 * @returns {StripeList}
 */
export function listPage(items, params, url) {
  const limit = int(params.limit, 'limit') ?? 10
  if (limit < 1 || limit > 100)
    throw new StripeError(400, 'This value must be between 1 and 100.', { param: 'limit' })
  const after = str(params.starting_after, 'starting_after')
  const before = str(params.ending_before, 'ending_before')
  const ids = items.map(item => /** @type {any} */ (item).id)
  let page = items
  if (after !== null) {
    const at = ids.indexOf(after)
    if (at < 0)
      throw new StripeError(400, `No such object: '${after}'`, {
        code: 'resource_missing',
        param: 'starting_after',
      })
    page = items.slice(at + 1)
  } else if (before !== null) {
    const at = ids.indexOf(before)
    if (at < 0)
      throw new StripeError(400, `No such object: '${before}'`, {
        code: 'resource_missing',
        param: 'ending_before',
      })
    page = items.slice(Math.max(0, at - limit), at)
    return { object: 'list', data: page, has_more: at - limit > 0, url }
  }
  return { object: 'list', data: page.slice(0, limit), has_more: page.length > limit, url }
}

/**
 * Give `map` exactly the entries of `saved`; the map itself stays, since others hold it.
 * @template K, V @param {Map<K, V>} map @param {ReadonlyMap<K, V>} saved
 */
export function replaceEntries(map, saved) {
  map.clear()
  for (const [key, value] of saved) map.set(key, value)
}

/** Newest first: by `created`, then by insertion order (later first). @param {Iterable<any>} values */
export const newestFirst = values =>
  [...values]
    .map((v, i) => [v, i])
    .sort((a, b) => b[0].created - a[0].created || b[1] - a[1])
    .map(([v]) => v)
