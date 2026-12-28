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
import type { HydratableEntry } from '../ir/transcript-entry.ts'
import { leafVisitor, walkJsonBounded } from './bounded-json-walk.ts'
import type { BindingStep } from './impact-target.ts'
import { readBodyJson, stableCanonicalJson } from './json-leaves.ts'
import { sameRecordOperation } from './observed-operation.ts'
import { textCarriesPercentDecoded } from './percent-decode-run.ts'
import {
  idempotencyHeaders,
  idempotencyScalars,
  keysIn,
  namesIdempotency,
  requestIdempotencyKeys,
  type RequestKeyPlanes,
} from './request-idempotency-keys.ts'
import { basePath, queryValues } from './resource-identity.ts'
import { requestHeadersBound } from './v8-family-evidence.ts'

export interface BatchControlIds {
  readonly own: string
  readonly foreign: string
  readonly requested: ReadonlySet<string>
}

/** `fresh`: neither arm may be a stored idempotent answer ({@link controlIdempotencyKeyOf}). */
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

/**
 * What another key must start with to be a member of the same record as `key`: `r[` for `r[][id]` and `r[id]`, `r.` for
 * `r.id`. A sole trailing `[]` marks a list of scalars, so only a longer spelling of that list (`ids[][op]`) joins it.
 * `null`: a flat key, which no record holds.
 */
function recordStem(key: string): string | null {
  if (key.endsWith('[]') && key.indexOf('[]') === key.length - 2) return key
  const at = [...key].findIndex(c => c === '[' || c === '.')
  return at < 0 ? null : [...key].slice(0, at + 1).join('')
}

/** Whether `key` spells a list position (`op[]`, `op[0]`, `r[op][0]`, `op.0`), so its value belongs to one item. */
const namesListItem = (key: string): boolean =>
  key
    .replaceAll(']', '')
    .replaceAll('.', '[')
    .split('[')
    .slice(1)
    .some(part => [...part].every(c => c >= '0' && c <= '9'))

/**
 * Whether a repeated key of `text` may pair with a sibling by wire order, as record-list decoders read
 * `i[][id]=1&i[][op]=a&i[][id]=2`: two or more keys repeat, another key stands between the copies, another key is a
 * member of the same record ({@link recordStem}), however often that one is sent, or another key itself names
 * a list position, which index-pairing decoders zip with this one (`id[]=1&id[]=2&op[]=a`, or `op[0]=a`, gives `op` to
 * the first id alone).
 */
function pairsByWireOrder(text: string, byKey: ReadonlyMap<string, readonly string[]>): boolean {
  const repeated = [...byKey].flatMap(([k, values]) => (values.length > 1 ? [k] : [])),
    [key] = repeated
  if (key === undefined) return false
  if (repeated.length > 1 || [...byKey.keys()].some(k => k !== key && namesListItem(k))) return true
  const stem = recordStem(key)
  if (stem !== null && [...byKey.keys()].some(k => k !== key && k.startsWith(stem))) return true
  const wire = text
    .split('&')
    .filter(Boolean)
    .map(pair => queryValues(`?${pair}`)?.has(key) === true)
  return wire.lastIndexOf(true) - wire.indexOf(true) >= byKey.get(key)!.length
}

/**
 * Decoded pairs by key, every value spelled as a string leaf and each key's values in wire order. A by-key reading loses
 * which values pair up, so a text that {@link pairsByWireOrder} stays one opaque leaf and binds only its identical twin.
 */
const spelledPairs = (
  text: string,
  byKey: ReadonlyMap<string, readonly string[]>,
): Record<string, unknown> =>
  pairsByWireOrder(text, byKey)
    ? { wire: [`s${text}`] }
    : Object.fromEntries(
        [...byKey].map(([k, texts]) => {
          const values = texts.map(t => `s${t}`)
          return [k, values.length > 1 ? values : values[0]] as const
        }),
      )

/** Query pairs by key; `null` when the target has no single lossless reading. */
function queryPlane(target: string): Plane | null {
  const byKey = queryValues(target),
    sent = target.split('#')[0] ?? ''
  return byKey === null
    ? null
    : { value: spelledPairs(sent.slice(basePath(sent).length + 1), byKey) }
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
 * The decoded pairs of a urlencoded body, as {@link queryPlane} decodes a query. A text that also reads as JSON, is past
 * the body ceiling, or holds a raw `#` (which the query decoder would drop with all that follows) reads as nothing.
 */
function formValues(text: string): Map<string, string[]> | null {
  const json = parseWireJsonText(text)
  if (json.kind !== 'invalid_or_truncated' || json.reason === 'budget_exceeded') return null
  return text.includes('#') ? null : queryValues(`?${text}`)
}
const isUtf8 = (params: readonly string[]): boolean => params.every(p => p === 'charset=utf-8')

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
  if (form !== null) {
    const byKey = isUtf8(form) ? formValues(text) : null
    return byKey && { kind: 'form', value: spelledPairs(text, byKey) }
  }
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

/**
 * How many requested-ID carriers `c` narrows from `b`; `null` when they differ anywhere else. A list (comma-joined too)
 * narrowed beside another non-empty list of its record is no narrowing: an app that zips the two gives
 * `{"ids":[1,2],"ops":["a"]}` its `op` for the first id alone.
 */
function narrowedCarriers(b: unknown, c: unknown, ids: BatchControlIds): number | null {
  if (same(b, c)) return 0
  if (narrowsToForeign(b, c, ids)) return 1
  const paired =
    Array.isArray(b) && Array.isArray(c)
      ? b.length === c.length
      : isRecord(b) && isRecord(c) && same(Object.keys(b).sort(), Object.keys(c).sort())
  if (!paired) return null
  const right = c as Record<string, unknown>
  const members = isRecord(b) ? Object.entries(b) : [],
    cut = members.find(([k, v]) => itemsOf(v) !== null && !same(v, right[k]))?.[0]
  const zips = ([k, v]: readonly [string, unknown]): boolean =>
    k !== cut && (Array.isArray(v) ? v.length > 0 : namesListItem(k))
  if (cut !== undefined && members.some(zips)) return null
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

/**
 * Whether `responseHeaders` holds any idempotency header other than a sole, verbatim echo of the request's own sole
 * `Idempotency-Key` header (unrecorded headers fail closed).
 */
function hasNonEchoIdempotencyResponseHeader(
  requestHeaders: Headers,
  responseHeaders: Headers,
): boolean {
  if (!responseHeaders) return true
  const hits = Object.entries(responseHeaders).filter(([k]) => namesIdempotency(k))
  if (hits.length === 0) return false
  const sent = soleIdempotencyKey(requestHeaders)
  return !(
    sent !== null &&
    hits.length === 1 &&
    lower(hits[0]![0]) === IDEMPOTENCY_KEY &&
    typeof hits[0]![1] === 'string' &&
    hits[0]![1].trim() === sent
  )
}

/** The host transcript as the hydrator seals it (`transcript-host-view.ts`), for {@link controlIdempotencyKeyOf}. */
export interface SealedTranscriptReader {
  readonly entries: readonly HydratableEntry[]
  /** Host order over `entries`: the first arm completed before the second was sent. */
  readonly order: () => (a: HydratableEntry, b: HydratableEntry) => boolean
  /** The sealed request body text; `null` when none was recorded or custody does not hold it whole. */
  readonly requestText: (e: HydratableEntry) => string | null
}

/** The decoded request body of a host entry for the key scan; `unread` when custody holds no single whole reading. */
function sentBodyOf(e: HydratableEntry, t: SealedTranscriptReader): RequestKeyPlanes['body'] {
  const sealed = stepRequestBody(e),
    text = sealed === null ? null : observedCustodyText(sealed)
  if (text === '') return { kind: 'read', value: undefined }
  // A body the sealed view does not hold whole (cut in transit) is unread, whatever its prefix spells.
  if (text === null || t.requestText(e) === null) return { kind: 'unread' }
  const form = formParams(e.step.requestHeaders)
  if (form !== null) {
    const byKey = isUtf8(form) ? formValues(text) : null
    return byKey ? { kind: 'read', value: Object.fromEntries(byKey) } : { kind: 'unread' }
  }
  const json = parseWireJsonText(text)
  return json.kind === 'unique' ? { kind: 'read', value: json.value } : { kind: 'unread' }
}

const keysOf = (e: HydratableEntry, t: SealedTranscriptReader): ReadonlySet<string> | null => {
  const target = e.step.pathAndQuery ?? e.step.route
  return target === undefined
    ? null
    : requestIdempotencyKeys({ headers: e.step.requestHeaders, target, body: sentBodyOf(e, t) })
}

/**
 * Whether the response of `e` may declare an idempotent replay, in a header or a JSON member. A body that is no JSON
 * declares nothing, nor does a header echoing the request's own key; unrecorded headers and an unread body may.
 */
function mayDeclareReplay(e: HydratableEntry): boolean {
  const headers = e.step.responseHeaders,
    answer = readBodyJson(e.step)
  if (hasNonEchoIdempotencyResponseHeader(e.step.requestHeaders, headers)) return true
  if (answer.kind !== 'parsed') return answer.kind === 'unread'
  const said = idempotencyScalars(answer.value)
  return said === null || said.flatMap(keysIn).some(v => v !== 'false')
}

/**
 * Every text the request of `e` sends, folded as {@link keysIn} folds a key: its target and each
 * header, query and body name and value. `null`: a plane is unread or its walk was cut.
 */
function sentTexts(e: HydratableEntry, t: SealedTranscriptReader): readonly string[] | null {
  const target = e.step.pathAndQuery ?? e.step.route ?? '',
    query = queryValues(target),
    body = sentBodyOf(e, t)
  if (query === null || body.kind === 'unread') return null
  const texts = [
    target,
    ...Object.entries(e.step.requestHeaders ?? {})
      .flat()
      .map(String),
  ]
  const leaves = leafVisitor(value => void texts.push(String(value)), {
    onEntry: name => {
      texts.push(name)
      return 'descend'
    },
  })
  if (walkJsonBounded(body.value, leaves).kind !== 'complete') return null
  return [...texts, ...[...query].flat(2)].map(text => text.replaceAll('"', '').toLowerCase())
}

/** Every key the answer of `e` names, in a header or a JSON member; `null`: unrecorded headers or an unread body may. */
function answeredKeys(e: HydratableEntry): readonly string[] | null {
  const headers = e.step.responseHeaders,
    answer = readBodyJson(e.step)
  if (!headers || answer.kind === 'unread') return null
  const said = answer.kind === 'parsed' ? idempotencyScalars(answer.value) : []
  return said && [...idempotencyHeaders(headers).map(String), ...said].flatMap(keysIn)
}

/**
 * kernel-r305-qa-recall-337b09-4194cb44cd5c-p0-9c043c5bfb: whether `e` may have bound a key of `own`. A server may take
 * the key under an alias no name tells, so `e` also binds a key its answer names, and the arm's own header key `sent`
 * wherever its request holds it, also inside a longer text (a path segment, a cookie pair, `token k`). The other keys of `own` may be mere flags (`idempotent: true`), so they count by name.
 */
function mayHaveBound(
  e: HydratableEntry,
  own: ReadonlySet<string>,
  sent: string | null,
  t: SealedTranscriptReader,
): boolean {
  const [used, answered, texts] = [keysOf(e, t), answeredKeys(e), sentTexts(e, t)]
  if (used === null || answered === null || texts === null) return true
  const header = sent === null ? [] : keysIn(sent)
  return (
    [...used, ...answered].some(k => own.has(k)) ||
    header.some(k => texts.some(text => textCarriesPercentDecoded(text, k) !== false))
  )
}

/**
 * Whether BOTH arms of a pair under two keys answered live. A key an exchange bound before ({@link mayHaveBound}) may
 * replay its stored answer: a cached refusal of another action, or a success from before access was withdrawn. So
 * may an exchange with an unread plane, or one host order does not place after the arm. Arms that do not carry two
 * differing sole header keys have nothing to exempt, but a key they share may still replay a THIRD exchange's answer:
 * `reused` then too, else `undefined`.
 */
export function controlIdempotencyKeyOf(
  control: HydratableEntry | undefined,
  batch: HydratableEntry | undefined,
  transcript: SealedTranscriptReader,
): ControlIdempotencyKey | undefined {
  if (!control || !batch) return undefined
  const [kc, kb] = [control, batch].map(e => soleIdempotencyKey(e.step.requestHeaders)),
    differ = !!kc && !!kb && !same(keysIn(kc), keysIn(kb)),
    before = transcript.order()
  const live = (arm: HydratableEntry): boolean => {
    const own = keysOf(arm, transcript)
    // No key in sight to share. A key header beside an unread plane still counts: the binder may read a body custody
    // could not render as no body.
    if (!differ && !own?.size && idempotencyHeaders(arm.step.requestHeaders).length === 0)
      return true
    if (own === null || mayDeclareReplay(arm)) return false
    return transcript.entries.every(e => {
      if (e.exchangeId === arm.exchangeId || before(arm, e)) return true
      // A refusal never replays as the batch's success, so a control sharing the batch's key does not prime it. A batch
      // not known to follow the control may have bound that key, and the control be refused for its unlike body alone.
      if (!differ && arm === batch && e.exchangeId === control.exchangeId) return true
      return !mayHaveBound(e, own, soleIdempotencyKey(arm.step.requestHeaders), transcript)
    })
  }
  if (!live(control) || !live(batch)) return 'reused'
  return differ ? 'fresh' : undefined
}

/**
 * recall-c8f4727227: the arms agree on every header but their `Idempotency-Key`, and the control's refusal is its own:
 * both arms' keys are fresh, its observed response declares no idempotent replay, and neither key spells a tenant or record id.
 */
function freshIdempotencyKeyBound(
  c: BindingStep,
  b: BindingStep,
  ids: BatchControlIds,
  tenants: ReadonlySet<string>,
  controlKey: ControlIdempotencyKey | undefined,
): boolean {
  const [kc, kb] = [soleIdempotencyKey(c.requestHeaders), soleIdempotencyKey(b.requestHeaders)]
  if (controlKey !== 'fresh' || kc === null || kb === null || kc === kb) return false
  if (hasNonEchoIdempotencyResponseHeader(c.requestHeaders, c.responseHeaders)) return false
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
 * is the host's transcript scan ({@link controlIdempotencyKeyOf}): `reused` never binds; unscanned, a differing key neither.
 */
export function batchControlBinds(
  c: BindingStep,
  b: BindingStep,
  ids: BatchControlIds,
  tenants: ReadonlySet<string>,
  controlKey?: ControlIdempotencyKey,
): boolean {
  if (controlKey === 'reused') return false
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
