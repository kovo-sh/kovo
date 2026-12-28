/**
 * c60-6278ec4627: the denied single-record control of `batch_partial_authz` is the batch request itself, narrowed to the
 * foreign record. Method, path, query, non-custody headers and body must agree, except that at most ONE requested-ID
 * carrier (a list, or a comma-joined string, whose every item names requested ids) may narrow to the foreign item alone
 * (`[f]` or `f`). A refusal of another action, flag, operation or header is no refusal of this batch's read or write.
 *
 * Structural only: a carrier is recognised by the requested ids it holds, never by its key name. Every leaf compares by
 * its wire spelling, and an unread, digest-only, cut, malformed or repeated-key request binds nothing.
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

/** One request plane, every string / number leaf wire-spelled (`spelledJsonReading`: `s` / `n` tag, then the text). */
type Plane = { readonly value: unknown }
const NO_BODY: Plane = { value: null }
const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

/** Query pairs by key, each key's values in wire order; `null` when the target has no single lossless reading. */
function queryPlane(target: string): Plane | null {
  const byKey = queryValues(target)
  if (byKey === null) return null
  const spelled = [...byKey].map(([k, texts]) => {
    const values = texts.map(t => `s${t}`)
    return [k, values.length > 1 ? values : values[0]] as const
  })
  return { value: Object.fromEntries(spelled) }
}

/** The one reading of a sealed request body: none, or one lossless JSON document with no repeated key; else `null`. */
function bodyPlane(s: BindingStep): Plane | null {
  const sealed = stepRequestBody({ step: s }),
    text = sealed === null ? null : observedCustodyText(sealed)
  if (text === null) return null
  if (text === '') return NO_BODY
  const json = parseWireJsonText(text)
  return json.kind === 'unique' ? { value: spelledJsonReading(json) } : null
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

/** The sealed denied control `c` refuses the sealed batch request `b` for the foreign record (module doc). */
export function batchControlBinds(
  c: BindingStep,
  b: BindingStep,
  ids: BatchControlIds,
  tenants: ReadonlySet<string>,
): boolean {
  if (!sameAddress(c, b) || !requestHeadersBound({ step: c }, { step: b }, tenants)) return false
  const plane = (s: BindingStep): unknown => {
    const [query, body] = [queryPlane(targetOf(s)), bodyPlane(s)]
    return query && body && { query: query.value, body: body.value }
  }
  const [pc, pb] = [plane(c), plane(b)]
  // The depth-bounded canonical text also bounds every recursive walk below: an over-deep request binds nothing.
  const text = pb ? stableCanonicalJson(pb) : null
  if (!pc || text === null || stableCanonicalJson(pc) === null) return false
  const narrowed = narrowedCarriers(pb, pc, ids)
  // An identical pair must show the foreign id on the wire: a body custody could not render reads here as no body.
  if (narrowed === 0)
    return `${basePath(targetOf(b))}${text}`.includes(JSON.stringify(ids.foreign).slice(1, -1))
  return narrowed === 1
}
