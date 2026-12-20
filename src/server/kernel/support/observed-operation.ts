/**
 * BH87 observed-operation leaf (pure kernel support): the ONE "two recorded requests name the same observed operation"
 * implementation. `bindEvidence`'s `operation` dimension (`evidence-binding.ts`) and the v8 family files (which cannot
 * import `evidence-binding.ts`: it reaches them through `composite-terminal.ts`, a runtime cycle) both decode and agree
 * through it. Pure and synchronous.
 */
import {
  decodeMultipartEnvelope,
  decodeProtocolRequest,
  type DecodedRequest,
} from '../../protocol/operation-ir.ts'
import { OVERSIZED_OP_ID } from '../../protocol/operation-key-serializer.ts'
import { parseQueryPairs } from '../evidence-view/wire-completeness.ts'
import { protocolOperationsAgree } from './protocol-operation-agree.ts'
import { normalizeHttpOrigin } from '../support/host-exchange-witness.ts'
import { repeatsJsonKey } from './json-leaves.ts'
import type { RecordedRequest } from '../ir/transcript-entry.ts'

/**
 * Codec sentinel opIds that name no observed operation: over-budget / ambiguous GraphQL documents, unidentified
 * persisted queries, unframeable or binary-only Engine.IO packets, opaque WebSocket frames, and batch overflow tails (GraphQL, JSON-RPC, Socket.IO). Two requests sharing one never bind.
 * Pinned against the live decoder in `tests/evidence-binding-matrix.test.ts`.
 */
const OPAQUE_OPERATION_MARKERS: readonly string[] = [
  'gql:truncated',
  'gql:persisted:unknown',
  'gql:persisted:invalid',
  ']:overflow',
  ',+overflow',
  'engineio:malformed',
  'engineio:oversized',
  'engineio:binary',
  'msg:unknown',
]
const isOpaqueOperation = (opId: string): boolean =>
  opId === OVERSIZED_OP_ID || OPAQUE_OPERATION_MARKERS.some(marker => opId.includes(marker))

export type { RecordedRequest }

/** A recorded request on the wire: what the codec decodes (`codecBody`) and the wire text the repeat checks read. */
interface WireRequest {
  readonly origin: string
  readonly method: string
  readonly target: string
  readonly headers: Readonly<Record<string, string>> | undefined
  readonly codecBody: unknown
  readonly wireBody: unknown
}
type WirePair = readonly [string, string]

/**
 * Every JSON-bearing text the codecs may parse from a recorded request: the raw wire body, each part of any multipart
 * envelope a declared content type frames (a superset of the codec's fields, e.g. a GraphQL `operations` envelope), and
 * each decoded query value (GET GraphQL `extensions`, tRPC `input`).
 */
function jsonCarriers(w: WireRequest): unknown[] {
  const q = w.target.indexOf('?'),
    bodyText = typeof w.wireBody === 'string' ? w.wireBody : undefined
  const parts = Object.entries(w.headers ?? {})
    .filter(([k, v]) => k.trim().toLowerCase() === 'content-type' && typeof v === 'string')
    .flatMap(([, ct]) => decodeMultipartEnvelope(ct, bodyText)?.parts ?? [])
  const query = q >= 0 ? [...new URLSearchParams(w.target.slice(q + 1).split('#')[0])] : []
  return [w.wireBody, ...parts.map(p => p.rawBody), ...query.map(([, v]) => v)]
}

/** First-wins and last-wins folds of ordered pairs whose (normalised) key repeats; `null` when no key repeats. */
function keyFolds(pairs: readonly WirePair[], norm: (k: string) => string): WirePair[][] | null {
  const keys = pairs.map(([k]) => norm(k))
  if (new Set(keys).size === keys.length) return null
  const keep = (at: (k: string) => number) => pairs.filter((_, i) => at(keys[i]!) === i)
  return [keep(k => keys.indexOf(k)), keep(k => keys.lastIndexOf(k))]
}
/**
 * Decoded pairs of a urlencoded text; `null` when a key never decodes (a lenient fold may hide a repeated key). A value
 * that never decodes (a stray `%`) names no key, so it reads as the lenient (WHATWG) decoding the codec applies.
 */
const urlPairs = (text: string): readonly WirePair[] | null => {
  const parsed = parseQueryPairs(`?${text}`)
  if (parsed.kind === 'parsed') return parsed.pairs
  const keys = text.split('&').map(s => s.split('=', 1)[0]!)
  return parseQueryPairs(`?${keys.join('&')}`).kind === 'parsed'
    ? [...new URLSearchParams(text)]
    : null
}
const urlencoded = (pairs: readonly WirePair[]): string =>
  new URLSearchParams(pairs.map(([k, v]) => [k, v])).toString()
const isUrlencodedType = ([k, v]: WirePair): boolean =>
  k.trim().toLowerCase() === 'content-type' &&
  v.split(';', 1)[0]!.trim().toLowerCase() === 'application/x-www-form-urlencoded'

/**
 * QA-0B992CAB0 n9: every reading of `w` a server may act on. Each repeated query key, (case-insensitive) header name and
 * urlencoded body key reads first-wins and last-wins (the codec folds one copy, a server may keep the other);
 * `null` when the query or urlencoded body never decodes losslessly.
 */
function wireReadings(w: WireRequest): WireRequest[] | null {
  const target = w.target.split('#', 1)[0]!,
    at = target.indexOf('?')
  const query = at < 0 ? [] : urlPairs(target.slice(at + 1))
  const headerPairs = Object.entries(w.headers ?? {}).filter(
    (h): h is [string, string] => typeof h[1] === 'string',
  )
  const form =
    typeof w.codecBody === 'string' && headerPairs.some(isUrlencodedType)
      ? urlPairs(w.codecBody)
      : []
  if (query === null || form === null) return null
  const qf = keyFolds(query, k => k),
    hf = keyFolds(headerPairs, k => k.trim().toLowerCase()),
    bf = keyFolds(form, k => k)
  const path = at < 0 ? target : target.slice(0, at)
  const targets = qf?.map(p => (p.length > 0 ? `${path}?${urlencoded(p)}` : path)) ?? [w.target]
  const headerSets = hf?.map(p => Object.fromEntries(p)) ?? [w.headers]
  const bodies = bf?.map(urlencoded) ?? [w.codecBody]
  return targets.flatMap(t =>
    headerSets.flatMap(headers =>
      bodies.map(codecBody => ({ ...w, target: t, headers, codecBody })),
    ),
  )
}

const codecDecode = (w: WireRequest): DecodedRequest =>
  decodeProtocolRequest({
    origin: w.origin,
    method: w.method,
    path: w.target,
    headers: w.headers,
    body: w.codecBody,
  })

/**
 * The decoded request; `null` (unobserved) when any carrier of the wire text repeats a JSON key, on every transport (a
 * first-wins server may route on, or act on, the value the codec's last-wins fold shadowed), or when the wire readings of
 * a repeated query key, header name or urlencoded body key name different operations (QA-0B992CAB0 n9).
 */
function observe(w: WireRequest): DecodedRequest | null {
  if (jsonCarriers(w).some(repeatsJsonKey)) return null
  const readings = wireReadings(w)
  if (readings === null) return null
  const decoded = codecDecode(w)
  if (readings.length === 1) return decoded
  return readings.every(r => operationsAgree(codecDecode(r), decoded)) ? decoded : null
}

/** Decode a host-recorded request whose `requestBody` is its wire body. */
export const requestOperation = (ex: RecordedRequest): DecodedRequest | null => {
  const body = ex.requestBody
  return observe({
    origin: ex.origin,
    method: ex.method,
    target: ex.pathAndQuery,
    headers: ex.requestHeaders ?? undefined,
    codecBody: body,
    wireBody: body,
  })
}

/** A transcript entry's recorded request: its origin plus the step's method, target, headers and bodies. */
export interface RecordedStepEntry {
  readonly origin?: string | null | undefined
  readonly step: {
    readonly method: string
    readonly route?: string | null | undefined
    readonly pathAndQuery?: string | null | undefined
    readonly requestHeaders?: Readonly<Record<string, string>> | null | undefined
    readonly requestJson?: unknown
    readonly requestBody?: unknown
  }
}

/**
 * Decode a transcript entry: the decoded body (`requestJson ?? requestBody`) feeds the codec, while the repeated-key
 * check reads the wire text, which the host records in `requestBody` beside the folded `requestJson` exactly when it
 * repeats a key (BH67).
 */
export const entryOperation = ({ origin, step }: RecordedStepEntry): DecodedRequest | null => {
  const { requestJson, requestBody } = step
  return observe({
    origin: origin ?? '',
    method: step.method,
    target: step.pathAndQuery ?? step.route ?? '/',
    headers: step.requestHeaders ?? undefined,
    codecBody: requestJson ?? requestBody,
    wireBody: typeof requestBody === 'string' ? requestBody : requestJson,
  })
}

/** A decoded request names an observed operation: it decoded and its opId is no codec sentinel. */
export const isObservedOperation = (d: DecodedRequest | null): d is DecodedRequest =>
  d !== null && !isOpaqueOperation(d.opId)

/** One origin: equal text, or equal after RFC 6454 normalisation (scheme / host case, default port). */
const originOf = (o: string): string => normalizeHttpOrigin(o) ?? o

/** Two observed operations agree: one transport, canonical operation key (REST: method + path template) and origin. */
export function operationsAgree(a: DecodedRequest, b: DecodedRequest): boolean {
  if (!protocolOperationsAgree(a, b)) return false
  return (
    a.transport === b.transport &&
    a.operationKey === b.operationKey &&
    originOf(a.key.origin) === originOf(b.key.origin)
  )
}

/** A cited host-recorded request names the claim's observed operation ({@link isObservedOperation}, {@link operationsAgree}). */
export function bindOperationPair(citation: RecordedRequest, claim: RecordedRequest): boolean {
  const c = requestOperation(claim),
    d = requestOperation(citation)
  return isObservedOperation(c) && isObservedOperation(d) && operationsAgree(c, d)
}

/** Two transcript entries name one observed operation ({@link isObservedOperation} and {@link operationsAgree}). */
export function sameEntryOperation(a: RecordedStepEntry, b: RecordedStepEntry): boolean {
  const x = entryOperation(a),
    y = entryOperation(b)
  return isObservedOperation(x) && isObservedOperation(y) && operationsAgree(x, y)
}

/** A host-signed v8 record; an unrecorded method takes the codec's default method. */
export type RecordOperation = Omit<RecordedStepEntry['step'], 'method'> & {
  readonly origin?: string | undefined
  readonly method?: string | undefined
}
const recordEntry = ({ origin, method, ...step }: RecordOperation): RecordedStepEntry => ({
  origin,
  step: { ...step, method: method ?? '' },
})
/** {@link sameEntryOperation} over two host-signed records. */
export const sameRecordOperation = (a: RecordOperation, b: RecordOperation): boolean =>
  sameEntryOperation(recordEntry(a), recordEntry(b))

/** One JSON value, a repeated key keeping its FIRST value (the reading a first-wins server acts on). Throws on bad JSON. */
function parseFirstWins(s: string): unknown {
  let i = 0
  const take = (re: RegExp): string => {
    re.lastIndex = i
    const m = re.exec(s)
    if (!m) throw new SyntaxError('json')
    i = re.lastIndex
    return m[0]
  }
  const value = (): unknown => {
    take(/\s*/y)
    const open = s[i]
    if (open !== '{' && open !== '[') return JSON.parse(take(/"(?:[^"\\]|\\.)*"|[-+.\w]+/y))
    i += 1
    const close = open === '{' ? '}' : ']',
      obj = new Map<string, unknown>(),
      arr: unknown[] = []
    take(/\s*/y)
    if (s[i] === close) i += 1
    else
      for (let sep = ','; sep !== close; sep = take(/\s*[,\]}]/y).trim()) {
        if (sep !== ',') throw new SyntaxError('json')
        if (open === '[') arr.push(value())
        else {
          const key = JSON.parse(take(/\s*"(?:[^"\\]|\\.)*"/y)) as string
          take(/\s*:/y)
          const v = value()
          if (!obj.has(key)) obj.set(key, v)
        }
      }
    return open === '{' ? Object.fromEntries(obj) : arr
  }
  const v = value()
  take(/\s*/y)
  if (i !== s.length) throw new SyntaxError('json')
  return v
}

/**
 * The parser readings of a wire body: a JSON text that repeats a key reads as its last-wins (`JSON.parse`) and its
 * first-wins re-serialisation, neither of which repeats a key; any other body (or undecodable text) is its own only
 * reading. A caller whose differential under test is the repeated key binds every reading through
 * {@link sameRecordOperation}, so the operation must not depend on which copy a parser keeps.
 */
export function parserReadings<T extends { readonly requestBody?: unknown }>(r: T): T[] {
  const body = r.requestBody
  if (typeof body !== 'string' || !repeatsJsonKey(body)) return [r]
  try {
    const last = JSON.stringify(JSON.parse(body)),
      first = JSON.stringify(parseFirstWins(body))
    return [last, first].map(requestBody => ({ ...r, requestBody }))
  } catch {
    // Undecodable text: the only reading is the raw body, which still repeats a key, so it binds nothing.
    return [r]
  }
}
