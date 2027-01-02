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
 * recall-00a158e9d5: a JSON document under that declaration (the default of `curl -d`) reads as JSON, only under the guard
 * of {@link formReadsOneName}.
 * recall-c8f4727227: a narrowed control may carry its own `Idempotency-Key`, only under every guard of
 * {@link freshIdempotencyKeyBound}; no other binder shares that exemption.
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import { decodeRecordedBody, observedCustodyText } from '../../core/http/body-observation.ts'
import { parseWireJsonText, spelledJsonReading } from '../../core/json/wire-json.ts'
import { stepRequestBody } from '../../core/receipts/recorded-request-body.ts'
import { declaredBodyFormat } from '../wire-body-dispatch.ts'
import type { HydratableEntry } from '../ir/transcript-entry.ts'
import {
  collectJsonLeavesBounded,
  leafVisitor,
  walkJsonBounded,
  type JsonLeaf,
} from './bounded-json-walk.ts'
import type { BindingStep } from './impact-target.ts'
import { readBodyJson, stableCanonicalJson } from './json-leaves.ts'
import { sameRecordOperation } from './observed-operation.ts'
import { carriesAtAlnumEdge } from './percent-decode-run.ts'
import { idempotencyHeaders, keysIn, namesIdempotency } from './request-idempotency-keys.ts'
import { basePath, queryValues } from './resource-identity.ts'
import { requestHeadersBound } from './v8-family-evidence.ts'

export interface BatchControlIds {
  readonly own: string
  readonly foreign: string
  readonly requested: ReadonlySet<string>
}

/** `fresh`: neither arm may be a stored idempotent answer ({@link controlIdempotencyKeyOf}). */
export type ControlIdempotencyKey = 'fresh' | 'reused'

/**
 * A body plane, every string / number leaf wire-spelled (`spelledJsonReading`: `s` / `n` tag, then the text). It keeps
 * its media kind: a form and a JSON body never match, whatever their leaves spell.
 */
type BodyPlane = { readonly kind: 'none' | 'json' | 'form'; readonly value: unknown }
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

/** Whether `part` is a list index, or the blank of `[]`. */
const isIndex = (part: string): boolean => [...part].every(c => c >= '0' && c <= '9')
/** Whether `key` spells a list position (`op[]`, `op[0]`, `r[op][0]`, `op.0`), so its value belongs to one item. */
function namesListItem(key: string): boolean {
  const [, ...parts] = key.replaceAll(']', '').replaceAll('.', '[').split('[')
  return parts.some(isIndex)
}

/**
 * Whether a repeated key of `text` may pair with a sibling by wire order, as record-list decoders read
 * `i[][id]=1&i[][op]=a&i[][id]=2`: two or more keys repeat, another key stands between the copies or joins the same
 * record ({@link recordStem}), or another key names a list position, which index-pairing decoders zip with this one
 * (`id[]=1&id[]=2&op[]=a`, or `op[0]=a`, gives `op` to the first id alone).
 */
function pairsByWireOrder(text: string, byKey: ReadonlyMap<string, readonly string[]>): boolean {
  const repeated = [...byKey].flatMap(([k, values]) => (values.length > 1 ? [k] : [])),
    [key] = repeated
  if (key === undefined) return false
  if (repeated.length > 1 || [...byKey.keys()].some(k => k !== key && namesListItem(k))) return true
  const stem = recordStem(key)
  if (stem !== null && [...byKey.keys()].some(k => k !== key && k.startsWith(stem))) return true
  const sent = text.split('&').filter(Boolean),
    wire = sent.map(pair => queryValues(`?${pair}`)?.has(key) === true)
  return wire.lastIndexOf(true) - wire.indexOf(true) >= byKey.get(key)!.length
}

/**
 * Decoded pairs by key, every value spelled as a string leaf and each key's values in wire order. A by-key reading loses
 * which values pair up, so a text that {@link pairsByWireOrder} stays one opaque leaf and binds only its identical twin.
 */
const spelledPairs = (text: string, byKey: ReadonlyMap<string, readonly string[]>): unknown =>
  pairsByWireOrder(text, byKey)
    ? { wire: [`s${text}`] }
    : Object.fromEntries(
        [...byKey].map(([k, v]) => [k, v.length > 1 ? v.map(t => `s${t}`) : `s${v[0]}`]),
      )

/** The query text of a target, without its `?` or fragment. */
function queryText(target: string): string {
  const sent = target.split('#')[0] ?? ''
  return sent.slice(basePath(sent).length + 1)
}

/** Query pairs by key; `null` when the target has no single lossless reading. */
function queryPlane(target: string): unknown {
  const byKey = queryValues(target)
  return byKey && spelledPairs(queryText(target), byKey)
}

/**
 * Every reading a server may give the pairs of a urlencoded text: a raw `+` as a space or as itself (a base64 key), and,
 * for a pair whose name tells no key, the text undecoded. `null`: it does not decode.
 */
function pairReadings(text: string): readonly Record<string, unknown>[] | null {
  const plain = text.replaceAll('+', '%2B'),
    raw = text.replaceAll('%', '%25').replaceAll('+', '%2B')
  const [form, literal, undecoded] = [text, plain, raw].map(t => queryValues(`?${t}`))
  if (!form || !literal || !undecoded) return null
  const aliases = [...undecoded].filter(([name]) => !namesIdempotency(name))
  return [Object.fromEntries(form), Object.fromEntries(literal), Object.fromEntries(aliases)]
}

/** The folded media type, then the parameters, of a sole `Content-Type`; empty when absent, repeated or not text. */
function contentType(h: Headers): readonly string[] {
  const [declared, ...more] = headerValues(h, 'content-type')
  return typeof declared === 'string' && more.length === 0
    ? declared.split(';').map(lower).filter(Boolean)
    : []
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

type DecodedBody = BodyPlane & { sent: readonly unknown[]; numerals: readonly string[] }
const jsonBody = (json: Parameters<typeof spelledJsonReading>[0]): DecodedBody => ({
  kind: 'json',
  value: spelledJsonReading(json),
  sent: [json.value],
  numerals: [...json.exactNumerals.values()],
})

/**
 * Whether a form decoder gives `text` back whole, as one name without a value. A server that reads the body as a form
 * then finds no field in it, so a JSON reading hides nothing. `{"note":"&op[]=delete&"}` fails: it also sends a form list
 * that an app may zip with narrowed ids. Stated limit: so does any text holding one of `&=;?#%+`.
 */
function formReadsOneName(text: string): boolean {
  const byKey = text.includes('#') ? null : queryValues(`?${text}`)
  return byKey?.size === 1 && byKey.has(text)
}

/**
 * The one reading of a sealed request body: none, one declared UTF-8 urlencoded form, or one lossless JSON document with
 * no repeated key (when declared a form, only an object or array that {@link formReadsOneName}); else `null`. `sent`
 * holds the plain decoded body, whose pairs `value` may keep opaque, once per reading ({@link pairReadings}); `numerals`
 * spells every number `sent` rounds.
 */
function decodedBody(sealed: string | null, h: Headers): DecodedBody | null {
  const text = sealed === null ? null : observedCustodyText(sealed)
  if (text === null) return null
  if (text === '') return { kind: 'none', value: null, sent: [], numerals: [] }
  const [type, ...params] = contentType(h)
  const json = parseWireJsonText(text)
  if (type === 'application/x-www-form-urlencoded') {
    if (!params.every(p => p === 'charset=utf-8')) return null
    const document = json.kind === 'unique' && (isRecord(json.value) || Array.isArray(json.value))
    if (document && formReadsOneName(text)) return jsonBody(json)
    const byKey = formValues(text),
      sent = byKey && pairReadings(text)
    if (!byKey || !sent) return null
    return { kind: 'form', value: spelledPairs(text, byKey), sent, numerals: [] }
  }
  return json.kind === 'unique' ? jsonBody(json) : null
}
const bodyPlane = (s: SentBody): BodyPlane | null =>
  decodedBody(stepRequestBody({ step: s }), s.requestHeaders)

/** Whether a declared form body of `s` sends the record id `id` as a whole value, or as one item of a joined list. */
export function formBodyNamesId(s: SentBody, id: string): boolean {
  const body = bodyPlane(s)
  if (body?.kind !== 'form' || !isRecord(body.value)) return false
  const leaf = `s${id}`,
    values = Object.values(body.value).flat()
  return values.some(v => v === leaf || itemsOf(v)?.includes(leaf) === true)
}

/** The items of a list-shaped value: an array's elements, or a comma-joined string's parts. */
function itemsOf(v: unknown): readonly unknown[] | null {
  if (Array.isArray(v)) return v
  if (typeof v !== 'string' || !v.startsWith('s') || !v.includes(',')) return null
  return Array.from(v.slice(1).split(','), part => `s${part.trim()}`)
}

/**
 * Whether a string leaf is itself JSON text that holds a list, as a server that parses the value reads it: `["delete"]`
 * has no comma, yet gives its operation to the first id alone.
 */
function spellsList(v: unknown): boolean {
  if (typeof v !== 'string' || !v.startsWith('s')) return false
  const json = parseWireJsonText(v.slice(1))
  return json.kind === 'unique' && holdsList(['', spelledJsonReading(json)])
}
/**
 * Whether a record is a list keyed by position: `{"op":{"0":"delete"}}` is the JSON twin of the form pair `op[0]=delete`.
 * Stated limit: a map keyed by numeric record ids reads the same, so it refuses too.
 */
function isIndexMap(v: unknown): boolean {
  const keys = isRecord(v) ? Object.keys(v) : []
  return keys.length > 0 && keys.every(k => k !== '' && isIndex(k))
}
/** Whether the member `k` is a list: non-empty (comma-joined, JSON text or index map too), or one item by its position. */
const isListMember = ([k, v]: readonly [string, unknown]): boolean =>
  namesListItem(k) || (itemsOf(v)?.length ?? 0) > 0 || isIndexMap(v) || spellsList(v)
/** {@link isListMember} at any depth. */
function holdsList(m: readonly [string, unknown]): boolean {
  return isListMember(m) || (isRecord(m[1]) && Object.entries(m[1]).some(holdsList))
}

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
 *
 * Stated limit (recall-9a7181d326): any direct sibling list, an array or comma-joined, refuses, so a plain projection
 * (`fields=id,title`) does too. The wire cannot tell it from a per-record operation or field mask zipped by index
 * (`ops: ["delete", "read"]`, `fields: ["ssn", "title"]`).
 *
 * Stated limit (recall-fbb4a3b576): so does a direct sibling text that merely holds a comma (`reason: "Stale, remove"`,
 * `amount: "1,000"`). A clean app that splits and zips it sends the same bytes and answers the same statuses, so neither
 * the spacing nor the number of its parts tells prose from a list. The same batch sent with comma-free text binds.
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
  if (cut !== undefined && members.some(m => m[0] !== cut && isListMember(m))) return null
  const counts = Object.entries(b as object).map(([k, v]) => narrowedCarriers(v, right[k], ids))
  return counts.reduce((sum, n) => (sum === null || n === null ? null : sum + n), 0)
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
  const [only, ...more] = headerValues(h, IDEMPOTENCY_KEY)
  return typeof only === 'string' && more.length === 0 ? only.trim() || null : null
}

const speaksOfReplay = (name: string): boolean => lower(name).includes('replay')
/** Whether an answer's member speaks of idempotency or of a replay, under whatever name (`replayed` beside an echo). */
const speaksOfStore = (path: string): boolean => namesIdempotency(path) || speaksOfReplay(path)
/** Every scalar of an answer's plane at or below a member that {@link speaksOfStore}; `null`: the walk was cut. */
function idempotencyLeaves(plane: unknown): readonly JsonLeaf[] | null {
  const leaves = collectJsonLeavesBounded(plane)
  return leaves.kind === 'ok' ? leaves.value.filter(x => speaksOfStore(x.path)) : null
}

/**
 * Whether an answered entry ({@link speaksOfStore}) declares no replay: a replay flag that says `false`, or a verbatim
 * echo of the request's sole `Idempotency-Key`. `false` under another name (`idempotency_fresh`) may mean the reverse,
 * and an echoed key spelled `true` reads as a flag.
 */
function isBenignIdempotencyEntry({ key, path, value }: JsonLeaf, sent: string | null): boolean {
  if (speaksOfReplay(key)) return lower(String(value)) === 'false'
  if (speaksOfReplay(path) || typeof value !== 'string' || sent === null) return false
  return lower(sent) !== 'true' && value.trim() === sent
}

/** Whether response headers may declare a replay: unrecorded, a name repeated by casing, or an entry not benign. */
function headersMayDeclareReplay(request: Headers, response: Headers): boolean {
  const names = Object.keys(response ?? {}).filter(speaksOfStore),
    said = idempotencyLeaves(response),
    benign = (x: JsonLeaf): boolean =>
      (speaksOfReplay(x.key) || lower(x.key) === IDEMPOTENCY_KEY) &&
      isBenignIdempotencyEntry(x, soleIdempotencyKey(request))
  if (!response || said?.length !== names.length || !said.every(benign)) return true
  return new Set(names.map(lower)).size !== names.length
}

/** The host transcript as the hydrator seals it (`transcript-host-view.ts`), for {@link controlIdempotencyKeyOf}. */
export interface SealedTranscriptReader {
  readonly entries: readonly HydratableEntry[]
  /** Host order over `entries`: the first arm completed before the second was sent. */
  readonly order: () => (a: HydratableEntry, b: HydratableEntry) => boolean
  /** The sealed request body text; `null` when none was recorded or custody does not hold it whole. */
  readonly requestText: (e: HydratableEntry) => string | null
}

/** Every idempotency or replay entry of the JSON answer of `e`; `null`: an unread body may hide one. */
function answeredLeaves(e: HydratableEntry): readonly JsonLeaf[] | null {
  const answer = readBodyJson(e.step)
  if (answer.kind === 'unread') return null
  return answer.kind === 'parsed' ? idempotencyLeaves(answer.value) : []
}

/**
 * Whether an answer says, in a header or a JSON member, that it is a replay. It then answers another request whatever
 * key its own sent, also under a name no reader tells (`X-Request-Id`). An unread plane says nothing here.
 */
function declaresReplay(e: HydratableEntry): boolean {
  const said = [...(idempotencyLeaves(e.step.responseHeaders) ?? []), ...(answeredLeaves(e) ?? [])]
  return said.some(x => speaksOfReplay(x.path) && !isBenignIdempotencyEntry(x, null))
}

/**
 * Whether a body {@link decodedBody} cannot read is plain text: no encoding or escape hides what it spells. A backslash
 * escape, any character or entity reference (`&amp;`, `&#111;`, one a DTD declares), and a CDATA section, comment or
 * processing instruction that may split a word all may.
 */
function isPlainText(sealed: string, h: Headers): boolean {
  const [type = '', ...params] = contentType(h),
    format = declaredBodyFormat(type),
    markup = format === 'xml' || format === 'ndjson' || format === 'multipart'
  return (
    (markup || type === 'text/plain') &&
    params.every(p => !p.startsWith('charset') || p === 'charset=utf-8') &&
    headerValues(h, 'content-encoding').every(v => lower(String(v)) === 'identity') &&
    decodeRecordedBody(sealed).kind === 'text' &&
    !sealed.includes('\\') &&
    !sealed.includes('&') &&
    !sealed.includes('<!') &&
    !sealed.includes('<?')
  )
}

/**
 * Whether an idempotency value is nothing but bare or quoted keys of letters, digits, `-` and `_`, so it compares whole:
 * `run-1-control` is another key than `run-1`. Any other spelling (`token k`, `k;v=1`, an escape) may wrap a key.
 */
const isBareKeys = (value: string): boolean =>
  value.split(',').every(part => {
    const k = lower(part),
      bare = k.length > 1 && k.startsWith('"') && k.endsWith('"') ? k.slice(1, -1) : k
    return [...bare].every(
      c => (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c === '-' || c === '_',
    )
  })

/** The item of a structured key without its parameters (RFC 8941): `k` for `k;v=1`. */
const keyItem = (key: string): string => (key.split(';')[0] ?? '').trim()

/**
 * What a request sends, its body read once. `named`: the keys under names that speak of idempotency, which compare whole.
 * `other`: its path, every name and every value but the {@link isBareKeys} ones `named` holds. `rawBody`: a plain text
 * body no decoder reads. `null`: a plane is unread, or the sealed view does not hold the body whole (cut in transit),
 * whatever its prefix spells.
 */
function earlierRequestPlanes(
  e: HydratableEntry,
  t: SealedTranscriptReader,
): { named: ReadonlySet<string>; other: readonly string[]; rawBody: string | null } | null {
  const { requestHeaders: headers, pathAndQuery, route } = e.step,
    target = pathAndQuery ?? route,
    sealed = stepRequestBody(e)
  if (target === undefined || sealed === null || !headers) return null
  if (sealed !== '' && t.requestText(e) === null) return null
  const body = decodedBody(sealed, headers)
  if (body === null && !isPlainText(sealed, headers)) return null
  const query = pairReadings(queryText(target))
  if (query === null) return null
  const named = new Set<string>(),
    other = [basePath(target), ...target.split('#').slice(1), ...(body?.numerals ?? [])]
  const names = leafVisitor(() => undefined, { onEntry: k => (other.push(k), 'descend') })
  for (const plane of [headers, ...query, ...(body?.sent ?? [])]) {
    const leaves = collectJsonLeavesBounded(plane)
    if (leaves.kind !== 'ok' || walkJsonBounded(plane, names).kind !== 'complete') return null
    for (const { path, value } of leaves.value) {
      const text = String(value),
        keyed = namesIdempotency(path)
      if (keyed) for (const key of keysIn(text)) named.add(key)
      if (!keyed || !isBareKeys(text)) other.push(text)
    }
  }
  return { named, other, rawBody: body === null ? sealed : null }
}

/**
 * kernel-r305-qa-recall-337b09-4194cb44cd5c-p0-9c043c5bfb: whether `e` may have bound a key of `own`. A server may take
 * the key under an alias no name tells, so `e` also binds a key its answer names, and the arm's own header key `sent`
 * wherever its request holds it, also inside a longer text (a path segment, a cookie pair, `token k`). The other keys of
 * `own` may be mere flags (`idempotent: true`), so they count by name, or anywhere in a body that tells no names.
 *
 * Either side may wrap the key: `sent` counts without its parameters too ({@link keyItem}), an answer may hold it inside
 * a longer value, and a `sent` that is no bare key (`token k`, `op%2D1`) may itself hold a key `e` names. Stated limit:
 * two unlike wrappings of one key other than by parameters (`token k`, `key=k`) read as two keys.
 */
function mayHaveBound(
  e: HydratableEntry,
  own: ReadonlySet<string>,
  sent: string | null,
  t: SealedTranscriptReader,
): boolean {
  const asked = earlierRequestPlanes(e, t),
    answered = answeredLeaves(e),
    headers = e.step.responseHeaders
  if (asked === null || answered === null || !headers) return true
  const said = [...idempotencyHeaders(headers), ...answered.map(x => x.value)].map(String),
    { named, other, rawBody } = asked,
    held = [...named, ...said.flatMap(keysIn)],
    texts = [...other, ...said.filter(v => !isBareKeys(v)), ...(rawBody === null ? [] : [rawBody])]
  if (sent !== null && !isBareKeys(sent)) {
    const items = held.map(keyItem).filter(Boolean)
    if (items.some(k => carriesAtAlnumEdge(sent, k))) return true
  }
  return (
    held.some(k => own.has(k)) ||
    (rawBody !== null && [...own].some(k => carriesAtAlnumEdge(rawBody, k))) ||
    (sent !== null &&
      keysIn(sent).some(k =>
        [k, keyItem(k)].some(key => texts.some(text => carriesAtAlnumEdge(text, key))),
      ))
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
    const planes = earlierRequestPlanes(arm, transcript),
      own = planes?.rawBody === null ? planes.named : null,
      { requestHeaders, responseHeaders } = arm.step,
      sent = soleIdempotencyKey(requestHeaders)
    if (declaresReplay(arm)) return false
    // No key in sight to share. A key header beside an unread plane still counts: the binder may read a body custody
    // could not render as no body.
    if (!differ && !own?.size && idempotencyHeaders(requestHeaders).length === 0) return true
    if (own === null || headersMayDeclareReplay(requestHeaders, responseHeaders)) return false
    if (!answeredLeaves(arm)?.every(x => isBenignIdempotencyEntry(x, sent))) return false
    return transcript.entries.every(e => {
      if (e.exchangeId === arm.exchangeId || before(arm, e)) return true
      // A refusal never replays as the batch's success, so a control sharing the batch's key does not prime it. A batch
      // not known to follow the control may have bound that key, and the control be refused for its unlike body alone.
      if (!differ && arm === batch && e.exchangeId === control.exchangeId) return true
      return !mayHaveBound(e, own, sent, transcript)
    })
  }
  if (!live(control) || !live(batch)) return 'reused'
  return differ ? 'fresh' : undefined
}

/**
 * recall-c8f4727227: for two fresh keys, the arms agree on every header but their `Idempotency-Key`, and the control's
 * refusal is its own: its observed response declares no idempotent replay, and neither key spells a tenant or record id.
 */
function freshIdempotencyKeyBound(
  c: BindingStep,
  b: BindingStep,
  ids: BatchControlIds,
  tenants: ReadonlySet<string>,
): boolean {
  const [kc, kb] = [soleIdempotencyKey(c.requestHeaders), soleIdempotencyKey(b.requestHeaders)]
  if (kc === null || kb === null || kc === kb) return false
  if (headersMayDeclareReplay(c.requestHeaders, c.responseHeaders)) return false
  const scoped = [...tenants, ids.own, ids.foreign].map(lower).filter(Boolean)
  if ([kc, kb].some(key => scoped.some(id => key.toLowerCase().includes(id)))) return false
  const masked = ({ requestHeaders: h }: BindingStep) => {
    const kept = Object.entries(h ?? {}).filter(([k]) => lower(k) !== IDEMPOTENCY_KEY)
    return { step: { requestHeaders: Object.fromEntries(kept) } }
  }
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
  if (!headersBound && controlKey !== 'fresh') return false
  if (!headersBound && !freshIdempotencyKeyBound(c, b, ids, tenants)) return false
  const [bodyC, bodyB] = [bodyPlane(c), bodyPlane(b)]
  if (!bodyC || !bodyB || bodyC.kind !== bodyB.kind) return false
  const plane = (s: BindingStep, body: BodyPlane): Record<string, unknown> | null => {
    const query = queryPlane(targetOf(s))
    return query === null ? null : { query, body: body.value }
  }
  const [pc, pb] = [plane(c, bodyC), plane(b, bodyB)]
  // The depth-bounded canonical text also bounds every recursive walk below: an over-deep request binds nothing.
  const text = pb ? stableCanonicalJson(pb) : null
  if (!pc || !pb || text === null || stableCanonicalJson(pc) === null) return false
  const narrowed = narrowedCarriers(pb, pc, ids)
  // An identical pair must show the foreign id on the wire: a body custody could not render reads here as no body. Two
  // requests differing only in their `Idempotency-Key` never bind: that key is then the whole differential.
  if (narrowed === 0)
    return (
      headersBound &&
      `${basePath(targetOf(b))}${text}`.includes(JSON.stringify(ids.foreign).slice(1, -1))
    )
  // An app may also zip lists across the query and the body, so the plane that is not narrowed holds no list.
  return narrowed === 1 && !Object.entries(pb).some(m => same(m[1], pc[m[0]]) && holdsList(m))
}
