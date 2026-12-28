/**
 * c60-6278ec4627: the denied single-record control of `batch_partial_authz` is the batch request itself, narrowed to the
 * foreign record. Method, path, query, non-custody headers and body must agree, except that at most ONE requested-ID
 * carrier (a list, or a comma-joined string, whose every item names requested ids) may narrow to the foreign item alone
 * (`[f]` or `f`). A refusal of another action, flag, operation or header is no refusal of this batch's read or write.
 *
 * Structural only: a carrier is recognised by the requested ids it holds, never by its key name. Every leaf compares by
 * its wire spelling, and an unread, digest-only, cut, malformed or repeated-key request binds nothing.
 *
 * recall-8e8794fb00: a declared `application/x-www-form-urlencoded` body has its own lossless plane beside JSON.
 * recall-c8f4727227: a narrowed control may carry its own `Idempotency-Key`, only under every guard of
 * {@link freshIdempotencyKeyBound}; no other binder shares that exemption.
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import { observedCustodyText } from '../../core/http/body-observation.ts'
import { parseWireJsonText, spelledJsonReading } from '../../core/json/wire-json.ts'
import { stepRequestBody } from '../../core/receipts/recorded-request-body.ts'
import type { BindingStep } from './impact-target.ts'
import { stableCanonicalJson } from './json-leaves.ts'
import { sameRecordOperation } from './observed-operation.ts'
import { basePath, queryValues } from './resource-identity.ts'
import { requestHeadersBound } from './v8-family-evidence.ts'

export interface BatchControlIds {
  readonly own: string
  readonly foreign: string
  readonly requested: ReadonlySet<string>
}

/** Whether another recorded exchange already carried the control's own `Idempotency-Key`. */
export type ControlIdempotencyKey = 'fresh' | 'reused'

/** One request plane, every string / number leaf wire-spelled (`spelledJsonReading`: `s` / `n` tag, then the text). */
type Plane = { readonly value: unknown }
/** A body plane keeps its media kind: a form and a JSON body never match, whatever their leaves spell. */
type BodyPlane = Plane & { readonly kind: 'none' | 'json' | 'form' }
const NO_BODY: BodyPlane = { kind: 'none', value: null }
type Headers = BindingStep['requestHeaders']
type SentBody = Pick<BindingStep, 'requestBody' | 'requestJson' | 'requestHeaders'>
const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

const lower = (k: string): string => k.trim().toLowerCase()
/** Every recorded value of the header `name`, one per spelling of its name. */
const headerValues = (h: Headers, name: string): readonly unknown[] =>
  Object.entries(h ?? {}).flatMap(([k, v]: [string, unknown]) => (lower(k) === name ? [v] : []))

/** Decoded pairs by key, every value spelled as a string leaf and each key's values in wire order. */
const spelledPairs = (byKey: ReadonlyMap<string, readonly string[]>): Record<string, unknown> =>
  Object.fromEntries(
    [...byKey].map(([k, texts]) => {
      const values = texts.map(t => `s${t}`)
      return [k, values.length > 1 ? values : values[0]] as const
    }),
  )

/** Query pairs by key; `null` when the target has no single lossless reading. */
function queryPlane(target: string): Plane | null {
  const byKey = queryValues(target)
  return byKey === null ? null : { value: spelledPairs(byKey) }
}

/** The parameters of a sole `Content-Type` declaring a urlencoded form; `null` for any other declaration. */
function formParams(h: Headers): readonly string[] | null {
  const hits = headerValues(h, 'content-type'),
    declared = hits.length === 1 ? hits[0] : null
  if (typeof declared !== 'string') return null
  const [essence, ...params] = declared.split(';').map(lower)
  return essence === 'application/x-www-form-urlencoded' ? params.filter(Boolean) : null
}

/**
 * The one reading of a urlencoded body, decoded as {@link queryPlane} decodes a query. A text that also reads as JSON,
 * is past the body ceiling, or holds a raw `#` (which the query decoder would drop with all that follows) reads as
 * nothing. Two or more repeated keys pair up by wire order in record-list decoders (`i[][op]=a&i[][id]=1&i[][op]=b`),
 * which a by-key reading loses, so such a body stays one opaque text and binds only its identical twin.
 */
function formPlane(text: string): BodyPlane | null {
  const json = parseWireJsonText(text)
  if (json.kind !== 'invalid_or_truncated' || json.reason === 'budget_exceeded') return null
  const byKey = text.includes('#') ? null : queryValues(`?${text}`)
  if (byKey === null) return null
  const repeated = [...byKey.values()].filter(v => v.length > 1).length
  return { kind: 'form', value: repeated > 1 ? { wire: [`s${text}`] } : spelledPairs(byKey) }
}

/**
 * The one reading of a sealed request body: none, one declared UTF-8 urlencoded form, or one lossless JSON document with
 * no repeated key; else `null`.
 */
function bodyPlane(s: SentBody): BodyPlane | null {
  const sealed = stepRequestBody({ step: s }),
    text = sealed === null ? null : observedCustodyText(sealed)
  if (text === null) return null
  if (text === '') return NO_BODY
  const form = formParams(s.requestHeaders)
  if (form !== null) return form.every(p => p === 'charset=utf-8') ? formPlane(text) : null
  const json = parseWireJsonText(text)
  return json.kind === 'unique' ? { kind: 'json', value: spelledJsonReading(json) } : null
}

/** Whether a declared form body of `s` sends the record id `id` as a whole value, or as one item of a joined list. */
export function formBodyNamesId(s: SentBody, id: string): boolean {
  const body = bodyPlane(s)
  if (body?.kind !== 'form' || !isRecord(body.value)) return false
  const leaf = `s${id}`
  return Object.values(body.value)
    .flat()
    .some(v => v === leaf || itemsOf(v)?.includes(leaf) === true)
}

/** The items of a list-shaped value: an array's elements, or a comma-joined string's parts. */
const itemsOf = (v: unknown): readonly unknown[] | null =>
  Array.isArray(v)
    ? v
    : typeof v === 'string' && v.startsWith('s') && v.includes(',')
      ? v
          .slice(1)
          .split(',')
          .map(part => `s${part.trim()}`)
      : null

/** `v` with every leaf naming an id of `from` renamed to `to` (its string / number type kept). */
function renameIds(v: unknown, from: ReadonlySet<string>, to: string): unknown {
  if (typeof v === 'string') return from.has(v.slice(1)) ? `${v[0]}${to}` : v
  if (Array.isArray(v)) return v.map(x => renameIds(x, from, to))
  if (!isRecord(v)) return v
  return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, renameIds(x, from, to)]))
}

const same = (a: unknown, b: unknown): boolean => {
  const key = stableCanonicalJson(a)
  return key !== null && key === stableCanonicalJson(b)
}

/**
 * The control value `c` is the requested-ID carrier `b` narrowed to its foreign item: `c` is that very item, alone or as
 * the sole element, and every item of `b` is that item but for which requested id it names.
 *
 * Stated limit (recall-e8a2d3a4fa): a batch whose items differ in more than their id never binds, even when the control
 * is byte-for-byte its foreign item. On the wire it equals three clean apps whose lone item is refused for its own
 * sake: an op or mode inherited from the first item, offsetting budget deltas conserved only as a whole, and an item
 * that needs an earlier one. Never relax `items.every`.
 */
function narrowsToForeign(b: unknown, c: unknown, ids: BatchControlIds): boolean {
  const items = itemsOf(b),
    item: unknown = Array.isArray(c) && c.length === 1 ? c[0] : c
  if (items === null) return false
  const names = (v: unknown, id: string): boolean => !same(v, renameIds(v, new Set([id]), `${id}~`))
  const shape = renameIds(item, ids.requested, ids.foreign)
  return (
    names(item, ids.foreign) &&
    items.some(x => same(x, item)) &&
    items.some(x => names(x, ids.own)) &&
    items.every(x => same(renameIds(x, ids.requested, ids.foreign), shape))
  )
}

/** How many requested-ID carriers `c` narrows from `b`; `null` when they differ anywhere else. */
function narrowedCarriers(b: unknown, c: unknown, ids: BatchControlIds): number | null {
  if (same(b, c)) return 0
  if (narrowsToForeign(b, c, ids)) return 1
  const paired =
    Array.isArray(b) && Array.isArray(c)
      ? b.length === c.length
      : isRecord(b) && isRecord(c) && same(Object.keys(b).sort(), Object.keys(c).sort())
  if (!paired) return null
  const right = c as Record<string, unknown>
  let total = 0
  for (const [k, v] of Object.entries(b as Record<string, unknown>)) {
    const n = narrowedCarriers(v, right[k], ids)
    if (n === null) return null
    total += n
  }
  return total
}

const targetOf = (s: BindingStep): string => s.pathAndQuery ?? s.route ?? '/'
/** One decoded protocol operation, sent by one method to one byte-exact path. */
const sameAddress = (a: BindingStep, b: BindingStep): boolean =>
  sameRecordOperation(a, b) &&
  a.method.toUpperCase() === b.method.toUpperCase() &&
  basePath(targetOf(a)) === basePath(targetOf(b))

const IDEMPOTENCY_KEY = 'idempotency-key'
/** The trimmed value of a sole, non-blank `Idempotency-Key`; `null` when absent, blank, repeated or not text. */
function soleIdempotencyKey(h: Headers): string | null {
  const hits = headerValues(h, IDEMPOTENCY_KEY),
    only = hits.length === 1 ? hits[0] : null
  return typeof only === 'string' && only.trim() ? only.trim() : null
}
const namesIdempotency = (k: string): boolean => lower(k).includes('idempoten')

/**
 * Whether the control's own `Idempotency-Key` is new to the transcript, given the request headers of every OTHER
 * exchange. A key seen before may replay that exchange's cached refusal. `undefined` when the two arms do not carry
 * two differing sole keys, so there is nothing to exempt.
 */
export function controlIdempotencyKeyOf(
  control: Headers,
  batch: Headers,
  others: Iterable<Headers>,
): ControlIdempotencyKey | undefined {
  const [kc, kb] = [soleIdempotencyKey(control), soleIdempotencyKey(batch)]
  if (kc === null || kb === null || kc === kb) return undefined
  for (const h of others)
    for (const [k, v] of Object.entries(h ?? {}) as [string, unknown][])
      if (namesIdempotency(k) && (typeof v !== 'string' || lower(v) === lower(kc))) return 'reused'
  return 'fresh'
}

/**
 * recall-c8f4727227: the arms agree on every header but their `Idempotency-Key`, and the control's refusal is its own:
 * its key is fresh, its observed response declares no idempotent replay, and neither key spells a tenant or record id.
 */
function freshIdempotencyKeyBound(
  c: BindingStep,
  b: BindingStep,
  ids: BatchControlIds,
  tenants: ReadonlySet<string>,
  controlKey: ControlIdempotencyKey,
): boolean {
  const [kc, kb] = [soleIdempotencyKey(c.requestHeaders), soleIdempotencyKey(b.requestHeaders)]
  if (controlKey !== 'fresh' || kc === null || kb === null || kc === kb) return false
  if (!c.responseHeaders || Object.keys(c.responseHeaders).some(namesIdempotency)) return false
  const scoped = [...tenants, ids.own, ids.foreign].map(lower).filter(Boolean)
  if ([kc, kb].some(key => scoped.some(id => key.toLowerCase().includes(id)))) return false
  const masked = (s: BindingStep) => ({
    step: {
      requestHeaders: Object.fromEntries(
        Object.entries(s.requestHeaders ?? {}).map(([k, v]) => [
          k,
          lower(k) === IDEMPOTENCY_KEY ? IDEMPOTENCY_KEY : v,
        ]),
      ),
    },
  })
  return requestHeadersBound(masked(c), masked(b), tenants)
}

/**
 * The sealed denied control `c` refuses the sealed batch request `b` for the foreign record (module doc). `controlKey`
 * is the host's transcript scan ({@link controlIdempotencyKeyOf}); unscanned, a differing key never binds.
 */
export function batchControlBinds(
  c: BindingStep,
  b: BindingStep,
  ids: BatchControlIds,
  tenants: ReadonlySet<string>,
  controlKey: ControlIdempotencyKey = 'reused',
): boolean {
  if (!sameAddress(c, b)) return false
  const headersBound = requestHeadersBound({ step: c }, { step: b }, tenants)
  if (!headersBound && !freshIdempotencyKeyBound(c, b, ids, tenants, controlKey)) return false
  const [bodyC, bodyB] = [bodyPlane(c), bodyPlane(b)]
  if (!bodyC || !bodyB || bodyC.kind !== bodyB.kind) return false
  const plane = (s: BindingStep, body: BodyPlane): unknown => {
    const query = queryPlane(targetOf(s))
    return query && { query: query.value, body: body.value }
  }
  const [pc, pb] = [plane(c, bodyC), plane(b, bodyB)]
  // The depth-bounded canonical text also bounds every recursive walk below: an over-deep request binds nothing.
  const text = pb ? stableCanonicalJson(pb) : null
  if (!pc || text === null || stableCanonicalJson(pc) === null) return false
  const narrowed = narrowedCarriers(pb, pc, ids)
  // An identical pair must show the foreign id on the wire: a body custody could not render reads here as no body. Two
  // requests differing only in their `Idempotency-Key` never bind: that key is then the whole differential.
  if (narrowed === 0)
    return (
      headersBound &&
      `${basePath(targetOf(b))}${text}`.includes(JSON.stringify(ids.foreign).slice(1, -1))
    )
  return narrowed === 1
}
