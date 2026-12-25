/**
 * THE JSON-RPC reply-id reconciliation, shared by the HTTP and WebSocket reply codecs (`jsonrpc-ws.ts`): a reply answers
 * a call / batch only when its item ids equal the request's non-notification ids as a multiset. A short batch reply or
 * a foreign-id single reply fails closed (`error`) on both transports. Beside it, the JSON-RPC call-identity reading
 * ({@link readJsonRpcCalls}): the `(method, params)` calls a raw request carries and whether a raw batch reply serves or
 * refuses every one of them (the kernel's batch-item role premise reads it). Pure, synchronous, zero I/O.
 */
import { canonicalJsonValue, parseWireJsonText } from '../../core/json/wire-json.ts'
import type { CodecResponseDecode, FailedCallInputScrub } from '../operation-types.ts'
import { classifyTypedDenialEnvelope } from '../typed-denial-envelope.ts'
import { isRecord } from './rest.ts'

const hasOwn = Object.prototype.hasOwnProperty

/**
 * The key-order-free JSON text of a decoded JSON value: every object's own keys in sorted (UTF-16 code unit) order, so
 * two readings of one JSON value (RFC 8259: an object is an unordered member set) serialize identically whatever member
 * order their wire text or stored copy spelled. An own `__proto__` key stays an own data key (`Object.fromEntries`).
 */
export function sortedKeyJsonText(value: unknown): string {
  return JSON.stringify(value, (_k, v: unknown) =>
    isRecord(v)
      ? Object.fromEntries(
          Object.keys(v)
            .sort()
            .map(k => [k, v[k]]),
        )
      : v,
  )
}

/** Stable JSON-RPC id key for batch correlation (`''` = notification, i.e. no `id` member). */
export function rpcIdKey(v: unknown): string {
  return isRecord(v) && 'id' in v ? JSON.stringify(v.id ?? null) : ''
}

/**
 * JSON-RPC 2.0 framing of a record frame: a `reply` (no `method`), a `push` (a server-sent request / notification
 * carrying a `method`: control traffic in the reply direction, never a reply), or `none` without the framing.
 */
export function rpcFraming(frame: Record<string, unknown>): 'reply' | 'push' | 'none' {
  if (frame.jsonrpc !== '2.0') return 'none'
  return 'method' in frame ? 'push' : 'reply'
}

/**
 * The reply items one JSON-RPC exchange reconciles. `idShaped`: the reply is batch-shaped or carries a non-null `id`
 * member, so a refusal reading is still held to the request ids (a bare id-less refusal envelope keeps its decode).
 * SL-1BA9-A: a single `"id": null` reply is JSON-RPC 2.0's unattributed error form (the server could not read or would
 * not attribute the call id), so it reconciles like an id-less envelope: a refusal keeps its decode, an `ok` still
 * fails closed (its `null` key never equals a call id).
 */
interface RpcReplyItems {
  readonly items: readonly unknown[]
  readonly idShaped: boolean
}

/** A record carries an attributed reply id: an `id` member that is not JSON-RPC's unattributed `null`. */
function hasAttributedId(frame: Record<string, unknown>): boolean {
  return hasOwn.call(frame, 'id') && frame.id !== null
}

/** An HTTP JSON-RPC body is exactly one reply: a batch array (its members) or one item. */
export function httpRpcReplyItems(json: unknown): RpcReplyItems {
  return Array.isArray(json)
    ? { items: json, idShaped: true }
    : { items: [json], idShaped: isRecord(json) && hasAttributedId(json) }
}

/**
 * A WebSocket reply direction's JSON-RPC items, frame by frame: an array frame is a batch reply (every member), a record
 * frame is a reply when it carries an `id` member or JSON-RPC reply framing. Id-less chatter (`{type:"ka"}`) and
 * server pushes answer no call; an empty direction answers nothing (an id-carrying call then fails closed).
 */
export function wsRpcReplyItems(frames: readonly unknown[]): RpcReplyItems {
  const items: unknown[] = []
  let idShaped = false
  for (const frame of frames) {
    if (Array.isArray(frame)) {
      items.push(...frame)
      idShaped = true
    } else if (isRecord(frame) && rpcFraming(frame) !== 'push') {
      if (hasOwn.call(frame, 'id') || rpcFraming(frame) === 'reply') items.push(frame)
      idShaped ||= hasAttributedId(frame)
    }
  }
  return { items, idShaped }
}

/**
 * SL4-05 / c60-ba7be991d9: reply ids != the request's non-notification ids (as a multiset) fail closed (`error`). An
 * id-less, non-batch-shaped refusal keeps its decode; an id-less `ok` fails closed. R3-05: the failure keeps
 * `hasSubstantiveData` so an id-mismatched anon reply still feeds the public-route veto.
 */
export function reconcileRpcReplyIds(
  rpcIds: readonly string[] | undefined,
  reply: RpcReplyItems,
  body: CodecResponseDecode,
): CodecResponseDecode {
  if (rpcIds === undefined || rpcIds.length === 0) return body
  if (!reply.idShaped && body.outcome !== 'ok') return body
  const want = rpcIds.filter(id => id !== '').sort()
  const got = reply.items.map(rpcIdKey).sort()
  return want.length === got.length && want.every((id, i) => id === got[i])
    ? body
    : { outcome: 'error', hasSubstantiveData: body.hasSubstantiveData }
}

/**
 * THE JSON-RPC 2.0 call-identity reading over raw HTTP wire text (pure, synchronous, zero I/O, zero wordlist): which
 * `(method, params)` calls a request body carries, and whether a batch reply serves every one of them.
 *
 * A call's identity is its `method` string and its `params` member exactly as decoded from the wire (an absent `params`
 * never equals `params: null` or `[]`), serialized once by {@link sortedKeyJsonText} of the lossless reading: two calls
 * share an identity only when their method and params are the same JSON value (object member order never counts). The JSON-RPC `id` is correlation, never identity.
 * Every ambiguity fails closed as `unreadable`: a repeated object key, a numeral the IEEE-754 double cannot carry, a
 * malformed / cut text, a call member outside the JSON-RPC request grammar, a notification (no attributed `id`), or two
 * batch items sharing one `id` (a reply could not be paired).
 */
export type JsonRpcCallReading =
  /** One non-batch call. */
  | { readonly kind: 'call'; readonly identity: string }
  /** A batch: every item's identity in wire order and its attributed id key (pairwise distinct). */
  | {
      readonly kind: 'batch'
      readonly identities: readonly string[]
      readonly ids: readonly string[]
    }
  /** The body is no JSON-RPC 2.0 request at all. */
  | { readonly kind: 'none' }
  /** JSON-RPC shaped, but not exactly readable (fail closed). */
  | { readonly kind: 'unreadable' }

// @syntactic-regex: wire-grammar JSON-RPC 2.0 §4 — request object member names, not a semantic wordlist
const REQUEST_MEMBERS: ReadonlySet<string> = new Set(['jsonrpc', 'method', 'params', 'id'])
// @syntactic-regex: wire-grammar JSON-RPC 2.0 §5 — success response object member names, not a semantic wordlist
const REPLY_MEMBERS: ReadonlySet<string> = new Set(['jsonrpc', 'id', 'result'])
// @syntactic-regex: wire-grammar JSON-RPC 2.0 §5 — error response object member names, not a semantic wordlist
const REFUSAL_MEMBERS: ReadonlySet<string> = new Set(['jsonrpc', 'id', 'error'])
const UNREADABLE: JsonRpcCallReading = Object.freeze({ kind: 'unreadable' })
const NONE: JsonRpcCallReading = Object.freeze({ kind: 'none' })

/** The lossless reading of a complete wire text (`null`: repeated key, inexact numeral, malformed or cut). */
function exactJson(raw: string): { readonly value: unknown } | null {
  const wire = parseWireJsonText(raw)
  return wire.kind === 'unique' && wire.exactNumerals.size === 0 ? { value: wire.value } : null
}

/** One attributed JSON-RPC 2.0 call: its identity and id key (`null`: any other shape). */
function callOf(v: unknown): { readonly identity: string; readonly id: string } | null {
  if (!isRecord(v) || v.jsonrpc !== '2.0' || typeof v.method !== 'string') return null
  if (!Object.keys(v).every(k => REQUEST_MEMBERS.has(k))) return null
  if (!hasOwn.call(v, 'id') || v.id === null) return null
  const params = hasOwn.call(v, 'params') ? [v.params] : []
  return { identity: sortedKeyJsonText([v.method, params]), id: rpcIdKey(v) }
}

/**
 * The `params` member of every call of one decoded JSON-RPC body (single or batch), in wire order: the call arguments
 * alone, never the correlation `id` (an absent `params` reads `undefined`; a non-record member contributes nothing).
 */
export function jsonRpcCallParams(json: unknown): readonly unknown[] {
  const calls = Array.isArray(json) ? json : [json]
  return calls.flatMap(c => (isRecord(c) ? [c.params] : []))
}

/** The calls one raw request body carries. */
export function readJsonRpcCalls(rawRequest: string): JsonRpcCallReading {
  const doc = exactJson(rawRequest)
  if (doc === null) return UNREADABLE
  const v = doc.value
  if (isRecord(v)) {
    const call = callOf(v)
    if (call !== null) return Object.freeze({ kind: 'call', identity: call.identity })
    return hasOwn.call(v, 'jsonrpc') ? UNREADABLE : NONE
  }
  if (!Array.isArray(v)) return NONE
  const calls = v.map(callOf)
  if (calls.every(c => c === null))
    return v.some(x => isRecord(x) && hasOwn.call(x, 'jsonrpc')) ? UNREADABLE : NONE
  if (calls.some(c => c === null)) return UNREADABLE
  const ids = calls.map(c => c!.id)
  if (new Set(ids).size !== ids.length) return UNREADABLE
  return Object.freeze({ kind: 'batch', identities: calls.map(c => c!.identity), ids })
}

/** One reply item of `want` ids, exactly a served result (`served`) or a typed authorization refusal (`refused`). */
function replyIs(r: unknown, shape: 'served' | 'refused'): string | null {
  const members = shape === 'served' ? REPLY_MEMBERS : REFUSAL_MEMBERS
  if (!isRecord(r) || r.jsonrpc !== '2.0' || !Object.keys(r).every(k => members.has(k))) return null
  const ok =
    shape === 'served'
      ? hasOwn.call(r, 'result') && r.result !== null && r.result !== undefined
      : classifyTypedDenialEnvelope('jsonrpc', r).kind === 'clean_denial'
  return ok ? rpcIdKey(r) : null
}

/** Every reply item of a batch has `shape`, the reply ids the call ids one to one (no partial, extra or foreign reply). */
function batchReplyAll(
  batch: Extract<JsonRpcCallReading, { readonly kind: 'batch' }>,
  rawResponse: string,
  shape: 'served' | 'refused',
): boolean {
  const doc = exactJson(rawResponse)
  if (doc === null || !Array.isArray(doc.value) || doc.value.length !== batch.ids.length)
    return false
  const want = new Set(batch.ids)
  const seen = new Set<string>()
  for (const r of doc.value) {
    const id = replyIs(r, shape)
    if (id === null || !want.has(id) || seen.has(id)) return false
    seen.add(id)
  }
  return seen.size === want.size
}

/**
 * Whether a batch reply serves EVERY call of `batch`: one reply per call, each exactly `{ jsonrpc: "2.0", id, result }`
 * with a non-null `result` and no `error` member. A mixed reply (any error item), a partial or extra reply, a foreign
 * or repeated id, or a null result is never served.
 */
export function jsonRpcBatchAllServed(
  batch: Extract<JsonRpcCallReading, { readonly kind: 'batch' }>,
  rawResponse: string,
): boolean {
  return batchReplyAll(batch, rawResponse, 'served')
}

/**
 * Whether a `2xx` reply refuses EVERY call of `reading` with a clean typed denial (`classifyTypedDenialEnvelope`: every
 * error a structured denial code, never a bare implementation-defined server code): a single call's reply exactly
 * `{ jsonrpc: "2.0", id?, error }`, or one such refusal per batch call (ids one to one).
 */
export function jsonRpcAllAuthRefused(reading: JsonRpcCallReading, rawResponse: string): boolean {
  switch (reading.kind) {
    case 'call': {
      const doc = exactJson(rawResponse)
      return (
        doc !== null &&
        isRecord(doc.value) &&
        replyIs({ id: null, ...doc.value }, 'refused') !== null
      )
    }
    case 'batch':
      return batchReplyAll(reading, rawResponse, 'refused')
    case 'none':
    case 'unreadable':
      return false
    default:
      return assertNeverReading(reading)
  }
}

/** One call of an exactly correlated JSON-RPC batch: its identity and its one paired reply. */
export interface CorrelatedJsonRpcCall {
  readonly identity: string
  /** The call's `[method, params?]` exactly as its identity serializes it (lossless request reading). */
  readonly call: readonly unknown[]
  readonly reply:
    | { readonly kind: 'served'; readonly result: unknown }
    | { readonly kind: 'errored'; readonly error: Readonly<Record<string, unknown>> }
}

/** An exactly correlated JSON-RPC batch exchange: its calls in wire order and the reply's one lossless reading. */
export interface CorrelatedJsonRpcBatch {
  readonly calls: readonly CorrelatedJsonRpcCall[]
  readonly reply: unknown
}

/** One reply item exactly `{ jsonrpc: "2.0", id, result }` (non-null `result`) or `{ jsonrpc: "2.0", id, error }`. */
function correlatedReplyOf(r: unknown): [string, CorrelatedJsonRpcCall['reply']] | null {
  const id = replyIs(r, 'served')
  if (id !== null) return [id, { kind: 'served', result: (r as { result: unknown }).result }]
  if (!isRecord(r) || r.jsonrpc !== '2.0' || !isRecord(r.error) || !hasAttributedId(r)) return null
  if (!Object.keys(r).every(k => REFUSAL_MEMBERS.has(k))) return null
  return [rpcIdKey(r), { kind: 'errored', error: r.error }]
}

/**
 * recall-f31f77a32d (B): pair every call of a batch request with its one reply item by `id` (never by index). `null`
 * (fail closed) unless the request reads as a {@link readJsonRpcCalls} `batch` (every call attributed, ids pairwise
 * distinct) and the reply is one lossless JSON array holding exactly one item per call id (no partial, extra, foreign
 * or repeated id), each item exactly a served `{ jsonrpc, id, result }` (non-null `result`) or an error-only
 * `{ jsonrpc, id, error }` record. Any other item (a `result` beside an `error`, a null result) fails closed; what an
 * `error` means is the caller's typed-code reading.
 */
export function correlateJsonRpcBatch(
  rawRequest: string,
  rawResponse: string,
): CorrelatedJsonRpcBatch | null {
  const batch = readJsonRpcCalls(rawRequest)
  const request = exactJson(rawRequest)
  if (batch.kind !== 'batch' || request === null || !Array.isArray(request.value)) return null
  const doc = exactJson(rawResponse)
  if (doc === null || !Array.isArray(doc.value) || doc.value.length !== batch.ids.length)
    return null
  const replies = new Map<string, CorrelatedJsonRpcCall['reply']>()
  for (const r of doc.value) {
    const pair = correlatedReplyOf(r)
    if (pair === null || replies.has(pair[0])) return null
    replies.set(pair[0], Object.freeze(pair[1]))
  }
  const calls: CorrelatedJsonRpcCall[] = []
  for (const [i, id] of batch.ids.entries()) {
    const reply = replies.get(id)
    if (reply === undefined) return null
    const c = request.value[i] as Record<string, unknown>
    const call = Object.freeze([c.method, ...(hasOwn.call(c, 'params') ? [c.params] : [])])
    calls.push(Object.freeze({ identity: batch.identities[i]!, call, reply }))
  }
  return Object.freeze({ calls: Object.freeze(calls), reply: doc.value })
}

/**
 * recall-992d87b2df (public-veto links only): the batch request body with every errored call removed, read
 * off {@link correlateJsonRpcBatch}; an errored call served nothing, so its own `params` are no public sighting. `null`
 * (keep the whole request) unless the batch correlates exactly, the request is a canonical JSON text
 * ({@link canonicalJsonValue}) and >= 1 call errored.
 */
export function jsonRpcRequestWithoutErroredCalls(
  rawRequest: string | null,
  rawResponse: string,
): FailedCallInputScrub | null {
  const batch = rawRequest === null ? null : correlateJsonRpcBatch(rawRequest, rawResponse),
    calls = rawRequest === null ? undefined : canonicalJsonValue(rawRequest)?.value
  if (batch === null || !Array.isArray(calls) || calls.length !== batch.calls.length) return null
  if (!batch.calls.some(c => c.reply.kind === 'errored')) return null
  const kept = calls.filter((_, i) => batch.calls[i]!.reply.kind === 'served')
  return { kind: 'body', requestBody: JSON.stringify(kept) }
}

function assertNeverReading(r: never): never {
  throw new TypeError(`unknown JSON-RPC call reading ${JSON.stringify(r)}`)
}
