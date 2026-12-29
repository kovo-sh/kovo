/**
 * V10-P1 Universal Operation IR — a language-agnostic decode of one HTTP / WS exchange into a canonical
 * logical operation (`OperationKey`) and a semantic outcome (`SemanticOutcome`), independent of the
 * backend stack and of the transport envelope (per-transport key shapes: `operation-key.ts`). Multiplexed endpoints
 * (`/graphql`, `/api/trpc/*`, several Server Actions on one page, a JSON-RPC dispatcher) never share
 * negative-cache / dedup / route state across distinct operations, and
 * `200 + errors[]` authorization denials decode as `denied`, never as a succeeding read or mutation.
 *
 * Defensive QA framing: outcomes are triage labels for control vs. variant differentials, never verdicts.
 * Pure, synchronous, zero I/O, zero external dependencies — importable by the confirmation kernel.
 */
import {
  OVERSIZED_OP_ID,
  operationKeySuffixOf,
  serializeOperationKey,
  type CanonicalOperationKey,
} from './operation-key-serializer.ts'
import {
  decodeGraphqlRequest,
  decodeGraphqlResponse,
  graphqlOverlapSets,
  graphqlResponseHasTypedTargetDenial,
  inspectGraphqlRequestView,
  type GraphqlSlotInfo,
  type GraphqlSlotSelection,
} from './codecs/graphql.ts'
import { decodeGraphqlWsFrame, decodeGraphqlWsResponse } from './codecs/graphql-ws.ts'
import {
  decodeJsonRpcRequest,
  readRpcEventStream,
  rpcCallOpId,
  rpcIdKey,
  rpcStreamServesBeside,
  type RpcEventStream,
} from './codecs/jsonrpc.ts'
import { decodeNextActionRequest, decodeNextActionResponse } from './codecs/next-action.ts'
import { decodeSocketIoRequest, decodeSocketIoResponse } from './codecs/socketio.ts'
import {
  decodeRestRequest,
  decodeRestResponse,
  isSubstantive,
  parseMultipartFields,
  restEnvelopeServesRecord,
} from './codecs/rest.ts'
import {
  decodeTrpcRequest,
  decodeTrpcResponse,
  isTrpcResponseEnvelope,
  numericCodeOutcome,
  trpcErrorFacts,
  unwrapSuperJson,
} from './codecs/trpc.ts'
import {
  decodeJsonRpcResponse,
  decodeWsRequest,
  decodeWsResponse,
  errorSignals,
  isWebSocketRequest,
  type WsRefusedCallSplit,
  wsRefusedCallSplit,
} from './codecs/ws.ts'
import { hasMediaType } from '../core/http/header-read.ts'
import { decodeHtmlCharRefs } from '../core/http/html-char-refs.ts'
import { carriesBrokerCutMark } from '../core/http/stream-horizon.ts'
import { lowerHeaders, toRequestView, TRPC_QUERY_ALLOWED } from './operation-args.ts'
import {
  classifyErrorObject,
  classifyTypedDenialEnvelope,
  httpPreamble,
  isRecord,
  worstFacts,
} from './wire-error.ts'
import { multiplexedEnvelopeHasPartialData } from './wire-outcome-control.ts'
import { bodyTextOf, jsonReadingsOf, textRepeatsJsonKey, wireBodyOf } from './wire-payload.ts'
export type { GraphqlSlotInfo, GraphqlSlotSelection }
/** Codecs stay internal to `./codecs/*`: the multipart envelope + WS frame primitives are reached only through here. */
export {
  classifyErrorEnvelope,
  decodeFormFields,
  decodeMultipartEnvelope,
  type MultipartEnvelope,
  type MultipartPart,
} from './codecs/rest.ts'
export {
  correlateJsonRpcBatch,
  isEventStream,
  jsonRpcRequestWithoutErroredCalls,
  readJsonRpcCalls,
  rpcStreamServesBeside,
  sortedKeyJsonText,
  type CorrelatedJsonRpcBatch,
  type CorrelatedJsonRpcCall,
  type JsonRpcCallReading,
} from './codecs/jsonrpc.ts'
export { trpcRequestWithoutFailedInputs } from './codecs/trpc.ts'
export { classifyTypedDenialEnvelope } from './wire-error.ts'
export { encodeWsFramesJson, joinWsFrameTexts } from './codecs/ws.ts'
export { MAX_JSON_PARSE_CHARS } from './wire-payload.ts'
export { dataBesideError, ENVELOPE_SLOT_FOLD, isErrorMember } from './codecs/rest-envelope.ts'
export {
  canonicalArgShape,
  decodeRequestArgsMeta,
  extractSelectorPlanes,
  extractSelectorValues,
} from './operation-args.ts'

export type {
  ArgSlot,
  CodecRequestMatch,
  CodecResponseDecode,
  DecodedOperation,
  DecodedRequest,
  DecodedResponse,
  DenialEvidence,
  FailedCallInputScrub,
  GraphqlWsOperation,
  OperationFidelity,
  OperationKey,
  ProtocolRequestInput,
  ProtocolRequestView,
  ProtocolResponseInput,
  ProtocolResponseView,
  ProtocolTransport,
  SemanticOutcome,
} from './operation-types.ts'
import type {
  CodecRequestMatch,
  CodecResponseDecode,
  DecodedOperation,
  DecodedRequest,
  DecodedResponse,
  EnvelopeDataState,
  OperationFidelity,
  OperationKey,
  ProtocolRequestInput,
  ProtocolRequestView,
  ProtocolResponseEnvelope,
  ProtocolResponseInput,
  ProtocolResponseView,
  ProtocolTransport,
  WsTypeCandidates,
} from './operation-types.ts'

/**
 * The ONE protocol framing header table: request headers that select or frame a protocol operation (Next.js Server
 * Action / RSC routing, tRPC / Apollo transport markers). They are wire grammar, never credentials, tenant context, or
 * mutable entity slots: the slot codec keeps them immutable and the credential vocabulary never promotes them to a
 * principal. Exact lowercase wire names.
 */
// @syntactic-regex: wire-grammar `RFC_SHAPING_REQUEST_HEADERS` — exact RPC / RSC framing request-header names, never a credential
export const PROTOCOL_FRAMING_HEADERS: readonly string[] = Object.freeze([
  'next-action',
  'next-router-state-tree',
  'next-router-prefetch',
  'next-url',
  'rsc',
  'x-trpc-source',
  'apollo-require-preflight',
])

/** The reply's lossless envelope; a caller's pre-parsed `json` outranks the text it was read from. */
function toResponseEnvelope(res: ProtocolResponseInput): ProtocolResponseEnvelope {
  return {
    status: res.status,
    headers: lowerHeaders(res.headers),
    body:
      res.json !== undefined ? { kind: 'pre_parsed_lossy', value: res.json } : wireBodyOf(res.body),
  }
}

/**
 * One codec view per JSON reading of the reply (a repeated key has two; a body that is no JSON keeps its text). The
 * trusted reply of a JSON-RPC event stream reads as the JSON body it stands for (WCC-03).
 */
function toResponseViews(
  res: ProtocolResponseInput,
  { status, headers, body }: ProtocolResponseEnvelope,
  op: DecodedOperation,
): readonly ProtocolResponseView[] {
  const text = typeof res.body === 'string' ? res.body : bodyTextOf(body)
  const base = { status, headers, ...(text !== undefined ? { bodyText: text } : {}) }
  const readings = jsonReadingsOf(body)
  if (readings.length > 0) return readings.map(json => ({ ...base, json }))
  const stream = op.transport === 'jsonrpc' ? readRpcEventStream(base, op) : null
  return [stream?.kind === 'reply' ? { ...base, json: stream.json } : base]
}

/** WCC-03: the event-stream reading of a JSON-RPC reply; `none` for another transport or a body with a JSON reading. */
export function rpcEventStreamOf(op: DecodedOperation, res: ProtocolResponseInput): RpcEventStream {
  const { headers, body } = toResponseEnvelope(res)
  const bodyText = bodyTextOf(body)
  if (op.transport !== 'jsonrpc' || bodyText === undefined || jsonReadingsOf(body).length > 0)
    return { kind: 'none' }
  return readRpcEventStream({ headers, bodyText }, op)
}

/** Canonical string form (origin excluded): REST/tRPC `METHOD /path`, multiplexed `METHOD /path#<opId>`, `socketio:` prefixed. */
export function formatOperationKey(key: OperationKey): CanonicalOperationKey {
  return serializeOperationKey(
    key.method,
    key.pathTemplate,
    operationKeySuffixOf(key.transport, key.opId),
    key.transport === 'socketio',
  )
}

function matchTransport(view: ProtocolRequestView): CodecRequestMatch {
  const framed = decodeNextActionRequest(view) ?? decodeSocketIoRequest(view)
  if (framed) return framed
  if (isWebSocketRequest(view)) {
    const graphqlWs = decodeGraphqlWsFrame(view)
    const match = decodeWsRequest(view)
    if (!graphqlWs) return match
    const { typeCandidates } = match.framing
    return { ...match, framing: { kind: 'graphql_ws', graphqlWs, typeCandidates } }
  }
  if (view.body.kind === 'json_oversized')
    return {
      transport: 'rest',
      bodyRead: { kind: 'unread', reason: 'oversized' },
      fidelity: { kind: 'opaque', reason: 'oversized_body' },
      opId: OVERSIZED_OP_ID,
      isReadOperation: false,
      args: {},
      argSlots: [],
    }
  return (
    decodeTrpcRequest(view) ??
    decodeGraphqlRequest(view) ??
    decodeJsonRpcRequest(view) ??
    decodeRestRequest(view)
  )
}

/**
 * Some JSON text the operation was read from repeats a key, so a first-wins server may run another one: the body on
 * every transport, plus the GraphQL / tRPC query members and multipart parts that carry the operation itself.
 */
function carrierRepeatsKey(view: ProtocolRequestView, transport: ProtocolTransport): boolean {
  if (view.body.kind === 'json_duplicate_key') return true
  if (transport !== 'graphql' && transport !== 'trpc') return false
  return [...view.query.pairs, ...(parseMultipartFields(view) ?? [])].some(([, text]) =>
    textRepeatsJsonKey(text),
  )
}

/** The transport-blind batch view of a {@link DecodedRequest}. */
function batchViewOf(op: CodecRequestMatch): Pick<DecodedRequest, 'isBatch' | 'subOperations'> {
  switch (op.transport) {
    case 'jsonrpc':
      return op.isBatch ? { subOperations: op.calls.map(rpcCallOpId) } : {}
    case 'ws':
      return op.framing.kind === 'jsonrpc_ws' && op.framing.batchIntegrity !== 'single'
        ? { isBatch: true, subOperations: op.framing.calls.map(rpcCallOpId) }
        : {}
    case 'rest':
    case 'next-action':
    case 'graphql':
    case 'trpc':
    case 'socketio':
      return {}
    default:
      return assertNever(op)
  }
}

/** Decode a request into its canonical logical operation. Pure; never throws on malformed bodies (falls back to REST). */
export function decodeProtocolRequest(req: ProtocolRequestInput): DecodedRequest {
  const view = toRequestView(req)
  const { method, pathTemplate, ...match } = matchTransport(view)
  const key: OperationKey = {
    origin: view.origin,
    transport: match.transport,
    method: method ?? view.method,
    pathTemplate: pathTemplate ?? view.pathTemplate,
    opId: match.opId,
  }
  const repeats = carrierRepeatsKey(view, match.transport)
  const fidelity: OperationFidelity = repeats
    ? { kind: 'opaque', reason: 'json_duplicate_key' }
    : match.fidelity
  return {
    ...match,
    ...batchViewOf(match),
    fidelity,
    // Only a GraphQL read is read off the document itself; every other read is its HTTP method.
    isReadOperation: match.isReadOperation && !(repeats && match.transport === 'graphql'),
    operationKey: formatOperationKey(key),
    key,
  }
}

function isDecodedRequest(req: ProtocolRequestInput | DecodedRequest): req is DecodedRequest {
  return (
    typeof (req as DecodedRequest).operationKey === 'string' &&
    typeof (req as DecodedRequest).transport === 'string'
  )
}

/**
 * Classify a response against its (raw or already-decoded) request. Fail-closed per transport: GraphQL / tRPC /
 * JSON-RPC / WS error envelopes and Next.js auth-denial Flight frames are never `ok`, whatever the HTTP status.
 */
export function decodeProtocolResponse(
  req: ProtocolRequestInput | DecodedRequest,
  res: ProtocolResponseInput,
): DecodedResponse {
  const decoded = isDecodedRequest(req) ? req : decodeProtocolRequest(req)
  const rawHeaders = isDecodedRequest(req) ? {} : lowerHeaders(req.headers)
  const envelope = toResponseEnvelope(res)
  const views = toResponseViews(res, envelope, decoded)
  if (views.length === 1) return decodeReading(decoded, views[0]!, rawHeaders)
  return mergeReadings(
    views.map(v => decodeReading(decoded, v, rawHeaders)),
    decodeReading(decoded, { status: envelope.status, headers: envelope.headers }, rawHeaders),
    httpPreamble(envelope) !== null,
  )
}

/**
 * The one decode of a reply whose repeated key leaves two readings (first-wins, then last-wins). What the status line
 * and headers alone decide (a 403, a login redirect) stands, and so does an outcome both readings state. When they
 * disagree no refusal is credited: a last-wins `ok` stays `ok`, because the kernel's publicness vetoes read `ok` as
 * "may have been served" and an earlier shadowed error must never lift them; anything else is an `error`
 * (`duplicate_key`). Data in either reading keeps its veto; there is never one clean typed refusal or one payload.
 */
function mergeReadings(
  readings: readonly DecodedResponse[],
  wire: DecodedResponse,
  wireDecides: boolean,
): DecodedResponse {
  const { transport } = wire
  const hasSubstantiveData = readings.some(r => r.hasSubstantiveData)
  const has = (state: EnvelopeDataState): boolean => readings.some(r => r.dataState === state)
  const dataState = DATA_STATES_BY_VETO.find(has) ?? 'none'
  const besideError = dataState === 'none' ? 'none' : 'partial_beside_error'
  if (wireDecides || wire.outcome === 'denied')
    return { ...wire, hasSubstantiveData, dataState: besideError }
  // A repeated-key body was parsed, so no reading is past a host ceiling; one that is would leave the reply unread.
  const unread = readings.find(r => r.outcome === 'host_ceiling')
  if (unread) return { ...unread, hasSubstantiveData, dataState: besideError }
  const facts = worstFacts(readings.filter(r => r.outcome !== 'host_ceiling'))
  const agree = readings.every(r => r.outcome === facts.outcome)
  if (!agree && readings.at(-1)?.outcome === 'ok')
    return { transport, outcome: 'ok', hasSubstantiveData, dataState: besideError }
  if (!agree || facts.outcome === 'error')
    return {
      transport,
      outcome: 'error',
      errorCause: 'duplicate_key',
      hasSubstantiveData,
      dataState: besideError,
    }
  if (facts.outcome !== 'denied') return { ...facts, transport, hasSubstantiveData, dataState }
  return { ...facts, transport, hasSubstantiveData, dataState, cleanTypedEnvelope: false }
}

/** Data states of several readings, the strongest veto first. */
const DATA_STATES_BY_VETO = [
  'served_beside_refusal',
  'partial_beside_error',
  'clean',
] as const satisfies readonly EnvelopeDataState[]

/** `207 Multi-Status` (RFC 4918) and `208 Already Reported` (RFC 5842): 2xx whose outcomes live per item in the body. */
export const HTTP_MULTI_STATUS: ReadonlySet<number | null> = new Set([207, 208])
const isAny2xx = (status: number): boolean => status >= 200 && status < 300

/**
 * A status whose body may be ONE typed refusal envelope: a whole-request `2xx` (the `isWholeOkStatus` reading: never a
 * per-item `207` / `208`), or the `101` of a WebSocket exchange. The status alone credits nothing: a bare `101` has no
 * body and a multi-frame reply is an array envelope, so the envelope classifier must still read one refusing record.
 */
export function isEnvelopedDenialStatus(transport: ProtocolTransport, status: number): boolean {
  if (status === 101) return transport === 'ws'
  return isAny2xx(status) && !HTTP_MULTI_STATUS.has(status)
}

/** Decode one JSON reading of a reply against its operation. */
function decodeReading(
  decoded: DecodedOperation,
  view: ProtocolResponseView,
  rawHeaders: Readonly<Record<string, string>>,
): DecodedResponse {
  const isOk = isAny2xx(view.status)
  // F5: a custom-mount tRPC request the codec could not pin (`input` / `batch` query) is settled by its 2xx tRPC envelope
  // (non-2xx keeps REST status semantics: a 3xx auth redirect stays `denied`).
  const wireTrpc =
    decoded.transport === 'rest' &&
    isOk &&
    isTrpcResponseEnvelope(view.json) &&
    decoded.argSlots.some(sl => sl.location === 'query' && TRPC_QUERY_ALLOWED.has(sl.name))
  const transport: ProtocolTransport = wireTrpc ? 'trpc' : decoded.transport
  const body = wireTrpc
    ? decodeTrpcResponse(view, Array.isArray(view.json))
    : guardBatchArity(decoded, view.json, decodeByTransport(decoded, view, rawHeaders))
  const dataState: EnvelopeDataState =
    decoded.transport === 'rest' && isOk && restEnvelopeServesRecord(view.json)
      ? 'served_beside_refusal'
      : multiplexedEnvelopeHasPartialData(transport, view.json)
        ? 'partial_beside_error'
        : body.hasSubstantiveData
          ? 'clean'
          : 'none'
  if (body.outcome !== 'denied') return { ...body, transport, dataState }
  const cleanTypedEnvelope =
    isEnvelopedDenialStatus(transport, view.status) &&
    classifyTypedDenialEnvelope(transport, view.json).kind === 'clean_denial'
  return { ...body, transport, dataState, cleanTypedEnvelope }
}

function decodeByTransport(
  op: DecodedOperation,
  view: ProtocolResponseView,
  rawHeaders: Readonly<Record<string, string>>,
): CodecResponseDecode {
  switch (op.transport) {
    case 'graphql':
      return decodeGraphqlResponse(view)
    case 'trpc':
      return decodeTrpcResponse(view, op.isBatch)
    case 'jsonrpc':
      return decodeJsonRpcResponse(view, op)
    case 'ws':
      return op.framing.kind === 'graphql_ws'
        ? decodeGraphqlWsResponse(view, op.framing.graphqlWs)
        : decodeWsResponse(view, op.framing)
    case 'socketio':
      return decodeSocketIoResponse(view, op)
    case 'next-action':
      return decodeNextActionResponse(
        { actionId: op.actionId, origin: op.key.origin, headers: rawHeaders },
        view,
      )
    case 'rest':
      return decodeRestResponse(view, op)
    default:
      return assertNever(op)
  }
}

function assertNever(op: never): never {
  throw new TypeError(`unhandled protocol operation ${JSON.stringify(op)}`)
}

const DIGIT_KEY_RE = /^\d+$/
/**
 * SL4-05: GraphQL / tRPC batch under-arity fails closed (`error`); a non-batch-shaped `ok` fails closed. JSON-RPC reply
 * ids reconcile inside the HTTP and WS codecs (`reconcileRpcReplyIds`). R3-05: the failure keeps `hasSubstantiveData`.
 */
function guardBatchArity(
  op: DecodedOperation,
  json: unknown,
  body: CodecResponseDecode,
): CodecResponseDecode {
  if (json === undefined || (op.transport !== 'graphql' && op.transport !== 'trpc')) return body
  if (!op.isBatch) return body
  const failed: CodecResponseDecode = {
    outcome: 'error',
    errorCause: 'batch_arity',
    hasSubstantiveData: body.hasSubstantiveData,
  }
  const digitKeys =
    op.transport === 'trpc' && isRecord(json)
      ? Object.keys(json).filter(k => DIGIT_KEY_RE.test(k)).length
      : 0
  const items = Array.isArray(json) ? json.length : digitKeys > 0 ? digitKeys : null
  if (items === null) return body.outcome === 'ok' ? failed : body
  return items < op.subOperations.length ? failed : body
}

/** One request carries several operations (a batch envelope, or a WebSocket conversation holding a JSON-RPC batch). */
export function isBatchOperation(op: DecodedOperation): boolean {
  switch (op.transport) {
    case 'graphql':
    case 'trpc':
    case 'jsonrpc':
    case 'socketio':
      return op.isBatch
    case 'ws':
      return op.framing.kind === 'jsonrpc_ws' && op.framing.batchIntegrity !== 'single'
    case 'rest':
    case 'next-action':
      return false
    default:
      return assertNever(op)
  }
}

/** The procedure a single exact tRPC / JSON-RPC call names; `null` for a batch, an opaque request or another transport. */
export function soleProcedureOf(op: DecodedOperation): string | null {
  if (op.fidelity.kind !== 'exact') return null
  if (op.transport === 'trpc') return op.isBatch ? null : (op.procedures[0] ?? null)
  if (op.transport !== 'jsonrpc' || op.isBatch) return null
  const call = op.calls[0]
  return call?.kind === 'call' ? call.method : null
}

/**
 * The refusal one structured error object states through a typed code of its own transport; `null` for any other error.
 * The `-3200x` numbers are tRPC codes. On JSON-RPC they are implementation-defined (`-32003`: "transaction rejected" on
 * some servers), so there one counts only when the whole message spells a table code with the same outcome. Message
 * text alone is never a typed code.
 */
export function typedErrorOutcome(
  transport: ProtocolTransport,
  error: unknown,
): 'denied' | 'not_found' | null {
  if (!isRecord(error)) return null
  const hit = classifyErrorObject(error)
  const read =
    transport === 'trpc'
      ? trpcErrorFacts(error)
      : hit && { facts: { outcome: hit.outcome }, basis: hit.basis }
  const outcome = read?.facts.outcome
  if (!read || (outcome !== 'denied' && outcome !== 'not_found')) return null
  if (read.basis === 'code') return outcome
  return transport === 'jsonrpc' && numericCodeOutcome(error.code) === outcome ? outcome : null
}

export function isSemanticDenial(decoded: Pick<DecodedResponse, 'outcome'>): boolean {
  return decoded.outcome === 'denied'
}
export function isSemanticSuccess(decoded: Pick<DecodedResponse, 'outcome'>): boolean {
  return decoded.outcome === 'ok'
}
export function isProtocolReadOperation(decoded: Pick<DecodedRequest, 'isReadOperation'>): boolean {
  return decoded.isReadOperation
}

/** Per-slot GraphQL inspection (resolved fragments, per-slot query/persisted-hash canonical signature). */
export function inspectGraphqlRequestSlots(req: ProtocolRequestInput): GraphqlSlotInfo[] | null {
  return inspectGraphqlRequestView(toRequestView(req))
}

/** B3: True iff every target GraphQL slot/root-field carries a typed denial error bound to that field (`path[0]`, or pathless ONLY when it is the sole root field). */
export function graphqlHasTypedTargetDenial(
  ctrlReqInput: ProtocolRequestInput,
  ctrlResJson: unknown,
  isTypedError: (err: unknown) => boolean,
  probeResJson?: unknown,
): boolean {
  return graphqlResponseHasTypedTargetDenial(
    inspectGraphqlRequestView(toRequestView(ctrlReqInput)),
    ctrlResJson,
    isTypedError,
    probeResJson,
  )
}

type RpcOperation = Extract<DecodedOperation, { readonly transport: 'trpc' | 'jsonrpc' }>

/** One tRPC / JSON-RPC reply item serves data: a substantive result and no signalling `error`. */
function rpcItemServes(transport: RpcOperation['transport'], item: unknown): boolean {
  if (!isRecord(item) || errorSignals(item.error)) return false
  if (transport === 'jsonrpc') return isSubstantive(item.result)
  return isRecord(item.result) && isSubstantive(unwrapSuperJson(item.result.data))
}

const rpcOpIds = (op: RpcOperation): readonly string[] =>
  op.transport === 'trpc' ? op.subOperations : op.calls.map(rpcCallOpId)

/** The reply items of an RPC operation, by position (a tRPC v10 streaming batch `{"0":..}` by its digit keys). */
function rpcReplyItems(op: RpcOperation, json: unknown): readonly unknown[] | 'ambiguous_keys' {
  if (Array.isArray(json)) return json
  if (op.transport !== 'trpc' || !op.isBatch || !isRecord(json)) return [json]
  const keys = Object.keys(json)
  if (!keys.some(k => DIGIT_KEY_RE.test(k))) return [json]
  if (!keys.every(k => /^(?:0|[1-9]\d*)$/.test(k))) return 'ambiguous_keys'
  return op.subOperations.map((_, i) => json[i])
}

/** Sub-operations whose own reply item serves data; an ambiguous pairing credits every candidate (`anon`) or none. */
function rpcServedOperations(
  op: RpcOperation,
  json: unknown,
  creditAmbiguous: boolean,
): ReadonlySet<string> {
  const ops = rpcOpIds(op)
  const items = rpcReplyItems(op, json)
  if (items === 'ambiguous_keys') return new Set(creditAmbiguous ? ops : [])
  // JSON-RPC replies may reorder / omit notifications: correlate by `id`, never index. A repeated id is ambiguous: anon
  // credits every candidate (fail-closed veto), the probe none.
  const ids = op.transport === 'jsonrpc' && op.isBatch ? op.calls.map(c => c.rpcIdKey) : undefined
  const out = new Set<string>()
  for (const [i, name] of ops.entries()) {
    const id = ids?.[i]
    const cands = ids ? (id ? items.filter(x => rpcIdKey(x) === id) : []) : [items[i]]
    const ambiguous = ids && id && (cands.length > 1 || ids.indexOf(id) !== ids.lastIndexOf(id))
    if (ambiguous && !creditAmbiguous) continue
    if (cands.some(item => rpcItemServes(op.transport, item))) out.add(name)
  }
  return out
}

/**
 * Public-route veto (B4): an anon data-bearing operation overlaps a probe data-bearing operation / root field. Batches
 * split into sub-operations and GraphQL fragments resolve; disjoint operations (`__typename` vs `getRecord`) never alias.
 * An `opaque` operation on either arm (overflow, undecodable member, truncation, repeated key) is known only in part, so
 * on the same endpoint it overlaps fail-closed. A reply with two JSON readings is judged by each, even when the caller
 * also parsed one fold of its text. WCC-03: an anonymous event stream with no trusted reply (cut, trailing fragment,
 * repeated key, foreign id) that may have served data overlaps on the same endpoint; data beside a trusted reply counts
 * as served by the calls it answers. Two transports on one path overlap: the probe picks its own framing, so a member
 * only it declares (`jsonrpc`, `query`) never drops an anonymous sighting. Only the server's own replies tell them
 * apart ({@link plainGetServesNoneOf}).
 */
export function protocolOperationsOverlapForPublicVeto(
  anonReqInput: ProtocolRequestInput,
  anonResInput: ProtocolResponseInput,
  probeReqInput: ProtocolRequestInput,
  probeResInput: ProtocolResponseInput,
): boolean {
  const anon = decodeProtocolRequest(anonReqInput),
    probe = decodeProtocolRequest(probeReqInput)
  const samePath = anon.key.pathTemplate === probe.key.pathTemplate
  if (anon.transport !== probe.transport)
    return (
      samePath &&
      !plainGetServesNoneOf(
        { op: anon, req: anonReqInput, res: anonResInput },
        { op: probe, req: probeReqInput, res: probeResInput },
      )
    )
  if (probe.transport === 'rest') return true
  const opaque = opaqueReasonOf(anon) !== null || opaqueReasonOf(probe) !== null
  if (probe.transport === 'next-action') return anon.operationKey === probe.operationKey
  if (anon.transport === 'ws' && probe.transport === 'ws')
    return (
      anon.operationKey === probe.operationKey ||
      (samePath &&
        (opaque || wsCandidatesMeet(anon.framing.typeCandidates, probe.framing.typeCandidates)))
    )
  if (probe.transport === 'socketio') return samePath && (opaque || subOperationsMeet(anon, probe))
  const stream = rpcEventStreamOf(anon, anonResInput)
  if (samePath && rpcStreamServesBeside(stream)) {
    if (stream.kind === 'flawed' || opaque) return true
    if (subOperationsMeet(anon, probe)) return true
  }
  const probeReplies = replyViews(probe, probeResInput)
  return replyViews(anon, anonResInput).some(({ json: anonJson }) =>
    probeReplies.some(({ json: probeJson }) => {
      if (probe.transport === 'graphql')
        return (
          samePath &&
          graphqlOperationsOverlap(anonReqInput, anonJson, probeReqInput, probeJson, opaque)
        )
      return (
        anon.transport === probe.transport &&
        (anon.transport === 'trpc' || anon.transport === 'jsonrpc') &&
        (probe.transport === 'trpc' || probe.transport === 'jsonrpc') &&
        rpcOperationsOverlap(anon, anonJson, probe, probeJson, opaque)
      )
    }),
  )
}

interface DecodedExchange {
  readonly op: DecodedRequest
  readonly req: ProtocolRequestInput
  readonly res: ProtocolResponseInput
}

/**
 * An anonymous plain `GET` names no operation, and its whole 2xx served none of the GraphQL read the probe ran at
 * another method of the path. Both halves rest on replies, never on the probe's framing: the server ran the probe's
 * document (every `data` member of every reading is a root field it selects, one with a value), and the anonymous reply
 * is a whole HTML document or a JSON object that shows no value the probe was served and names none of its root fields.
 * Any other reply, a probe value no text can be searched for, or an operation known only in part, overlaps.
 */
function plainGetServesNoneOf(anon: DecodedExchange, probe: DecodedExchange): boolean {
  if (anon.op.transport !== 'rest' || probe.op.transport !== 'graphql') return false
  const [anonMethod, probeMethod] = [anon, probe].map(x => toRequestView(x.req).method)
  if (anonMethod !== 'GET' || probeMethod === 'GET') return false
  if (!isAny2xx(anon.res.status) || HTTP_MULTI_STATUS.has(anon.res.status)) return false
  if (carriesBrokerCutMark(anon.res.headers) || !probe.op.isReadOperation) return false
  if (opaqueReasonOf(anon.op) !== null || opaqueReasonOf(probe.op) !== null) return false
  const slots = inspectGraphqlRequestSlots(probe.req) ?? []
  const selected = slots.map(slot => new Set(slot.rootSelections.map(sel => sel.responseKey)))
  const ran = replyReadings(probe.res).map(reply => {
    const results = Array.isArray(reply) ? reply : [reply]
    return (
      results.length === selected.length &&
      selected.every((keys, i) => {
        const data: unknown = isRecord(results[i]) ? results[i].data : undefined
        if (!isRecord(data)) return false
        const members = Object.keys(data).filter(k => k !== '__typename')
        return members.every(k => keys.has(k)) && members.some(k => isSubstantive(data[k]))
      })
    )
  })
  if (ran.length === 0 || ran.includes(false)) return false
  const probed = replyReadings(probe.res).flatMap(reply =>
    (Array.isArray(reply) ? reply : [reply]).map(r => servedLeaves(isRecord(r) ? r.data : r)),
  )
  if (probed.some(p => p.isLossy)) return false
  const values = [...new Set(probed.flatMap(p => p.values))]
    .map(foldedReadings)
    .filter(readings => readings.length > 0)
  if (values.length === 0) return false
  // The recorded text, even beside a caller's parse of it.
  const text = bodyTextOf(wireBodyOf(anon.res.body)) ?? ''
  const showsValue = (shown: string): boolean => {
    const page = foldedReadings(shown)
    return values.some(readings => readings.some(v => page.some(t => t.includes(v))))
  }
  const served = replyReadings(anon.res)
  if (served.length === 0)
    return (
      hasMediaType(lowerHeaders(anon.res.headers), 'text/html') &&
      text.toLowerCase().includes('</html') &&
      !showsValue(text)
    )
  const fields = new Set(
    slots.flatMap(s => s.rootSelections.flatMap(r => [r.field, r.responseKey])),
  )
  return served.every(v => {
    if (!isRecord(v)) return false
    const { values: shown, members } = servedLeaves(v)
    const names = members.map(([name]) => name)
    // The wire text too: a number past the safe integers keeps its digits only there.
    return (
      !members.some(([name, held]) => fields.has(name) && isSubstantive(held)) &&
      !showsValue([text, ...names, ...shown].join('\n'))
    )
  })
}

interface ServedLeaves {
  /** Every object member at any depth. */
  readonly members: readonly (readonly [string, unknown])[]
  /** Every string and number, but a `__typename` (schema, not data). */
  readonly values: readonly string[]
  /** Some number whose parsed digits need not be the ones on the wire, or JSON text too large to read. */
  readonly isLossy: boolean
}

/** A fraction a double holds as written. */
const isExactFraction = (n: number): boolean =>
  Number.isFinite(n) &&
  !Number.isInteger(n) &&
  Number(n.toPrecision(15)) === n &&
  !String(n).includes('e')

/**
 * What a JSON value holds, whatever envelope wraps it (explicit stack: no depth bound). A string that is itself JSON (a
 * `JSON` scalar, a decimal such as `"1234.50"`) also holds what it spells, beside the string as written.
 */
function servedLeaves(root: unknown): ServedLeaves {
  const members: (readonly [string, unknown])[] = []
  const values: string[] = []
  let isLossy = false
  const stack: unknown[] = [root]
  while (stack.length > 0) {
    const node = stack.pop()
    if (typeof node === 'string') {
      values.push(node)
      const inner = wireBodyOf(node)
      isLossy ||= inner.kind === 'json_oversized'
      for (const v of jsonReadingsOf(inner))
        // The string keeps the digits a parse would lose.
        if (typeof v !== 'number' || Number.isSafeInteger(v) || isExactFraction(v)) stack.push(v)
    } else if (typeof node === 'number') {
      values.push(String(node))
      isLossy ||= !Number.isSafeInteger(node) && !isExactFraction(node)
    } else if (Array.isArray(node)) for (const item of node) stack.push(item)
    else if (isRecord(node))
      for (const member of Object.entries(node)) {
        members.push(member)
        if (member[0] !== '__typename') stack.push(member[1])
      }
  }
  return { members, values, isLossy }
}

const unescapeScript = (text: string): string =>
  text.replace(
    // @syntactic-regex: lexer ECMA-262 §12.9.4 — string escape sequences
    /\\(?:u([0-9a-f]{4})|x([0-9a-f]{2})|([nrtbf])|([^]))/gi,
    (_, u?: string, x?: string, blank?: string, other?: string) =>
      blank ? ' ' : (other ?? String.fromCharCode(parseInt(u ?? x ?? '', 16))),
  )
const unescapePercent = (text: string): string =>
  // @syntactic-regex: rfc RFC 3986 §2.1 — a run of percent-encoded octets
  text.replace(/(?:%[0-9a-f]{2})+/gi, run =>
    Buffer.from(run.replaceAll('%', ''), 'hex').toString('utf8'),
  )
const withoutTags = (text: string): string =>
  // @syntactic-regex: lexer WHATWG HTML §13.2.5 — one tag
  text.replace(/<[^<>]*>/g, '')
const lettersAndNumbers = (text: string): string =>
  // @syntactic-regex: wire-grammar Unicode general categories — everything but letters and numbers
  text.replace(/[^\p{L}\p{N}]+/gu, '')

/**
 * The letters and digits a text may show a reader, so neither layout (`1,234.50`, `<b>`) nor an escape hides a value: as
 * written and without its tags, each also with character references, up to two levels of script escapes (JSON inside a
 * script string) and percent escapes undone. Empty for a text of punctuation alone.
 */
function foldedReadings(text: string): readonly string[] {
  const readings = [text, withoutTags(text)].flatMap(t => {
    const plain = decodeHtmlCharRefs(t, 'text')
    const script = unescapeScript(plain)
    return [t, plain, script, unescapeScript(script), unescapePercent(plain)]
  })
  const folded = [...new Set(readings)].map(t =>
    lettersAndNumbers(t.normalize('NFKC').toLowerCase()),
  )
  return [...new Set(folded)].filter(t => t !== '')
}

/**
 * The JSON-RPC calls of one socket conversation that the probe was served and the anonymous caller was refused, apart
 * from everything else either was sent ({@link wsRefusedCallSplit}); `null` when either window is not known in full,
 * or when the two were opened on different targets (a templated path or a query may name another object).
 */
export function wsCallsRefusedToAnon(
  anonReqInput: ProtocolRequestInput,
  anonResInput: ProtocolResponseInput,
  probeReqInput: ProtocolRequestInput,
  probeResInput: ProtocolResponseInput,
): WsRefusedCallSplit | null {
  const anon = decodeProtocolRequest(anonReqInput),
    probe = decodeProtocolRequest(probeReqInput)
  if (anon.transport !== 'ws' || probe.transport !== 'ws') return null
  if (anonReqInput.origin !== probeReqInput.origin || anonReqInput.path !== probeReqInput.path)
    return null
  if (opaqueReasonOf(anon) !== null || opaqueReasonOf(probe) !== null) return null
  if (carriesBrokerCutMark(anonResInput.headers) || carriesBrokerCutMark(probeResInput.headers))
    return null
  return wsRefusedCallSplit(
    {
      framing: anon.framing,
      request: wireBodyOf(anonReqInput.body),
      replies: replyViews(anon, anonResInput),
    },
    {
      framing: probe.framing,
      request: wireBodyOf(probeReqInput.body),
      replies: replyViews(probe, probeResInput),
    },
    error => typedErrorOutcome('jsonrpc', error) !== null,
  )
}

/** Every JSON reading of a reply, a caller's pre-parsed fold beside both readings of a text that repeats a key. */
const replyReadings = (res: ProtocolResponseInput): readonly unknown[] => [
  ...jsonReadingsOf(toResponseEnvelope(res).body),
  ...(res.json === undefined ? [] : repeatedKeyReadings(res.body)),
]

/** One codec view per JSON reading of a reply: {@link toResponseViews} beside both readings of a text a caller folded. */
function replyViews(
  op: DecodedOperation,
  res: ProtocolResponseInput,
): readonly ProtocolResponseView[] {
  const views = toResponseViews(res, toResponseEnvelope(res), op)
  const folded = res.json === undefined ? [] : repeatedKeyReadings(res.body)
  return [...views, ...folded.map(json => ({ ...views[0]!, json }))]
}

/** Both JSON readings of a recorded text that repeats a key; none for any other body. */
function repeatedKeyReadings(body: ProtocolResponseInput['body']): readonly unknown[] {
  const wire = wireBodyOf(body)
  return wire.kind === 'json_duplicate_key' ? jsonReadingsOf(wire) : []
}

const opaqueReasonOf = ({ fidelity }: DecodedOperation) =>
  fidelity.kind === 'opaque' ? fidelity.reason : null

/** The op ids each frame may route by: candidate keys are `<frame>.<member>`, or a bare member for a lone frame. */
function wsFrameCandidates(candidates: WsTypeCandidates): ReadonlyMap<string, ReadonlySet<string>> {
  const frames = new Map<string, Set<string>>()
  for (const [key, opId] of candidates) {
    const frame = key.slice(0, key.indexOf('.') + 1)
    frames.set(frame, (frames.get(frame) ?? new Set()).add(opId))
  }
  return frames
}

/**
 * Two WebSocket directions may run one operation: frame by frame, some candidate op id is shared, so a decoy routing
 * member never hides the one the server reads, while a handshake frame two conversations share is not enough.
 */
function wsCandidatesMeet(anon: WsTypeCandidates, probe: WsTypeCandidates): boolean {
  const a = wsFrameCandidates(anon),
    p = wsFrameCandidates(probe)
  return (
    p.size > 0 &&
    a.size === p.size &&
    [...p].every(([frame, ops]) => [...ops].some(op => a.get(frame)?.has(op)))
  )
}

/** Distinct Socket.IO namespaces / events never alias. */
function subOperationsMeet(anon: DecodedRequest, probe: DecodedRequest): boolean {
  const anonOps = new Set(anon.subOperations ?? [anon.opId])
  return (probe.subOperations ?? [probe.opId]).some(op => anonOps.has(op))
}

function graphqlOperationsOverlap(
  anonReq: ProtocolRequestInput,
  anonJson: unknown,
  probeReq: ProtocolRequestInput,
  probeJson: unknown,
  opaque: boolean,
): boolean {
  const anonSlots = inspectGraphqlRequestView(toRequestView(anonReq)) ?? [],
    probeSlots = inspectGraphqlRequestView(toRequestView(probeReq)) ?? []
  const a = graphqlOverlapSets(anonSlots, anonJson, 'public_candidate'),
    p = graphqlOverlapSets(probeSlots, probeJson, 'probe')
  // Fail closed on parser / fragment-depth truncation: a padded or >MAX_FRAG_DEPTH query cannot evade the veto.
  if (opaque && a.typed.size + a.anyField.size + a.persisted.size > 0) return true
  for (const tok of p.typed) if (a.typed.has(tok)) return true
  for (const h of p.persisted) if (a.persisted.has(h)) return true
  if (a.persisted.size > 0 || p.persisted.size > 0)
    for (const f of p.anyField) if (a.anyField.has(f)) return true
  return false
}

function rpcOperationsOverlap(
  anon: RpcOperation,
  anonJson: unknown,
  probe: RpcOperation,
  probeJson: unknown,
  opaque: boolean,
): boolean {
  // One tRPC router = one codec-decoded mount; a batch and a single call on it overlap by sub-operation below.
  const sameEndpoint =
    anon.transport === 'trpc' && probe.transport === 'trpc'
      ? anon.routerMount === probe.routerMount
      : anon.key.pathTemplate === probe.key.pathTemplate
  if (!sameEndpoint) return false
  if (opaque) {
    const items = Array.isArray(anonJson)
      ? anonJson
      : isRecord(anonJson)
        ? [anonJson, ...Object.values(anonJson)]
        : []
    return items.some(item => rpcItemServes(anon.transport, item))
  }
  const anonOps = rpcServedOperations(anon, anonJson, true)
  const served = rpcServedOperations(probe, probeJson, false)
  return [...(served.size > 0 ? served : rpcOpIds(probe))].some(op => anonOps.has(op))
}
