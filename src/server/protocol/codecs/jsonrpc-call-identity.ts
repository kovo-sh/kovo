/**
 * The ONE JSON-RPC 2.0 call-identity reading over raw HTTP wire text (pure, synchronous, zero I/O, zero wordlist): which
 * `(method, params)` calls a request body carries, and whether a batch reply serves every one of them.
 *
 * A call's identity is its `method` string and its `params` member exactly as decoded from the wire (an absent `params`
 * never equals `params: null` or `[]`), serialized once by `JSON.stringify` of the lossless reading: two calls share an
 * identity only when their method and params are the same JSON value. The JSON-RPC `id` is correlation, never identity.
 * Every ambiguity fails closed as `unreadable`: a repeated object key, a numeral the IEEE-754 double cannot carry, a
 * malformed / cut text, a call member outside the JSON-RPC request grammar, a notification (no attributed `id`), or two
 * batch items sharing one `id` (a reply could not be paired).
 */
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { rpcIdKey } from './jsonrpc-reply-ids.ts'
import { isRecord } from './rest.ts'
import { classifyTypedDenialEnvelope } from '../typed-denial-envelope.ts'

export type JsonRpcCallReading =
  /** One non-batch call. */
  | { readonly kind: 'call'; readonly identity: string }
  /** A batch: every item's identity in wire order and its attributed id key (pairwise distinct). */
  | { readonly kind: 'batch'; readonly identities: readonly string[]; readonly ids: readonly string[] }
  /** The body is no JSON-RPC 2.0 request at all. */
  | { readonly kind: 'none' }
  /** JSON-RPC shaped, but not exactly readable (fail closed). */
  | { readonly kind: 'unreadable' }

const hasOwn = Object.prototype.hasOwnProperty
// @syntactic-regex: wire-grammar JSON-RPC 2.0 §4 / §5 — request and response object member names, not a semantic wordlist
const REQUEST_MEMBERS: ReadonlySet<string> = new Set(['jsonrpc', 'method', 'params', 'id'])
const REPLY_MEMBERS: ReadonlySet<string> = new Set(['jsonrpc', 'id', 'result'])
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
  return { identity: JSON.stringify([v.method, params]), id: rpcIdKey(v) }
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
  if (calls.every(c => c === null)) return v.some(x => isRecord(x) && hasOwn.call(x, 'jsonrpc')) ? UNREADABLE : NONE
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
  if (doc === null || !Array.isArray(doc.value) || doc.value.length !== batch.ids.length) return false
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
      return doc !== null && isRecord(doc.value) && replyIs({ id: null, ...doc.value }, 'refused') !== null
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

function assertNeverReading(r: never): never {
  throw new TypeError(`unknown JSON-RPC call reading ${JSON.stringify(r)}`)
}
