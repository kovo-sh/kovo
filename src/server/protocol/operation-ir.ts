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
  decodeJsonRpcResponse,
  decodeWsRequest,
  decodeWsResponse,
  errorSignals,
  isWebSocketRequest,
} from './codecs/jsonrpc-ws.ts'
import { rpcIdKey } from './codecs/jsonrpc-reply-ids.ts'
import { decodeNextActionRequest, decodeNextActionResponse } from './codecs/next-action.ts'
import {
  decodeSocketIoRequest,
  decodeSocketIoResponse,
  isSocketIoDecodeFailure,
  isSocketIoOverflow,
} from './codecs/socketio.ts'
import {
  decodeRestRequest,
  decodeRestResponse,
  denialKindOfReason,
  isRecord,
  isSubstantive,
  parseJsonLoose,
  restEnvelopeServesRecord,
} from './codecs/rest.ts'
import {
  decodeTrpcRequest,
  decodeTrpcResponse,
  isTrpcResponseEnvelope,
  trpcRouterMountOf,
} from './codecs/trpc.ts'
import { lowerHeaders, toRequestView, TRPC_QUERY_ALLOWED } from './operation-args.ts'
export type { GraphqlSlotInfo, GraphqlSlotSelection }
/** Codecs stay internal to `./codecs/*`: the multipart envelope + WS frame primitives are reached only through here. */
export {
  classifyErrorEnvelope,
  decodeMultipartEnvelope,
  MAX_JSON_PARSE_CHARS,
  type MultipartEnvelope,
  type MultipartPart,
} from './codecs/rest.ts'
export { encodeWsFramesJson, joinWsFrameTexts } from './codecs/jsonrpc-ws.ts'
export { ENVELOPE_SLOT_FOLD } from './codecs/rest-envelope.ts'
export {
  canonicalArgShape,
  decodeRequestArgsMeta,
  extractSelectorPlanes,
  extractSelectorValues,
  graphqlCollectionSelectionMatches,
} from './operation-args.ts'

export type {
  ArgSlot,
  CodecRequestMatch,
  CodecResponseDecode,
  DecodedRequest,
  DecodedResponse,
  GraphqlWsOperation,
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
  DecodedRequest,
  DecodedResponse,
  OperationKey,
  ProtocolRequestInput,
  ProtocolRequestView,
  ProtocolResponseInput,
  ProtocolResponseView,
  ProtocolTransport,
  SemanticOutcome,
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

function toResponseView(res: ProtocolResponseInput): ProtocolResponseView {
  const json = res.json !== undefined ? res.json : parseJsonLoose(res.body)
  return {
    status: res.status,
    headers: lowerHeaders(res.headers),
    ...(typeof res.body === 'string' ? { bodyText: res.body } : {}),
    ...(json !== undefined ? { json } : {}),
  }
}

/**
 * QA-5A51-A (c60-d2fd53434a): a 2xx REST response whose decoded refusal (`denied` / `not_found`) comes from an error
 * member beside a served record (`{ id, error: { code: 'FORBIDDEN' } }`). {@link decodeProtocolResponse} keeps the
 * refusal (veto polarity: never `ok` or partial data); the kernel's typed fold reads it as a non-refusal `error`.
 */
export function restResponseServesRecord(
  req: ProtocolRequestInput | DecodedRequest,
  res: ProtocolResponseInput,
): boolean {
  const decoded = isDecodedRequest(req) ? req : decodeProtocolRequest(req)
  const view = toResponseView(res)
  return (
    decoded.transport === 'rest' &&
    view.status >= 200 &&
    view.status < 300 &&
    restEnvelopeServesRecord(view.json)
  )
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

function matchTransport(view: ProtocolRequestView): {
  transport: ProtocolTransport
  match: CodecRequestMatch
} {
  const nextAction = decodeNextActionRequest(view)
  if (nextAction) return { transport: 'next-action', match: nextAction }
  const socketio = decodeSocketIoRequest(view)
  if (socketio) return { transport: 'socketio', match: socketio }
  if (isWebSocketRequest(view)) {
    const graphqlWs = decodeGraphqlWsFrame(view)
    const match = decodeWsRequest(view)
    return { transport: 'ws', match: graphqlWs ? { ...match, graphqlWs } : match }
  }
  if (view.oversizedBody)
    return {
      transport: 'rest',
      match: { opId: OVERSIZED_OP_ID, isReadOperation: false, args: {}, argSlots: [] },
    }
  const trpc = decodeTrpcRequest(view)
  if (trpc) return { transport: 'trpc', match: trpc }
  const graphql = decodeGraphqlRequest(view)
  if (graphql) return { transport: 'graphql', match: graphql }
  const jsonrpc = decodeJsonRpcRequest(view)
  if (jsonrpc) return { transport: 'jsonrpc', match: jsonrpc }
  return { transport: 'rest', match: decodeRestRequest(view) }
}

/** Decode a request into its canonical logical operation. Pure; never throws on malformed bodies (falls back to REST). */
export function decodeProtocolRequest(req: ProtocolRequestInput): DecodedRequest {
  const view = toRequestView(req)
  const { transport, match } = matchTransport(view)
  const key: OperationKey = {
    origin: view.origin,
    transport,
    method: match.method ?? view.method,
    pathTemplate: match.pathTemplate ?? view.pathTemplate,
    opId: match.opId,
  }
  return {
    transport,
    opId: match.opId,
    operationKey: formatOperationKey(key),
    key,
    isReadOperation: match.isReadOperation,
    ...(match.isBatch ? { isBatch: true } : {}),
    ...(match.subOperations ? { subOperations: [...match.subOperations] } : {}),
    ...(match.rpcIds ? { rpcIds: [...match.rpcIds] } : {}),
    ...(match.graphqlWs ? { graphqlWs: match.graphqlWs } : {}),
    args: match.args,
    argSlots: match.argSlots,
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
  const view = toResponseView(res)
  let body: CodecResponseDecode
  // F5: a custom-mount tRPC request the codec could not pin (`input` / `batch` query) is settled by its 2xx tRPC envelope
  // (non-2xx keeps REST status semantics: a 3xx auth redirect stays `denied`).
  const wireTrpc =
    decoded.transport === 'rest' &&
    view.status >= 200 &&
    view.status < 300 &&
    isTrpcResponseEnvelope(view.json) &&
    decoded.argSlots.some(sl => sl.location === 'query' && TRPC_QUERY_ALLOWED.has(sl.name))
  const transport: ProtocolTransport = wireTrpc ? 'trpc' : decoded.transport
  switch (transport) {
    case 'graphql':
      body = decodeGraphqlResponse(view)
      break
    case 'trpc':
      body = decodeTrpcResponse(
        view,
        wireTrpc ? Array.isArray(view.json) : decoded.isBatch === true,
      )
      break
    case 'jsonrpc':
      body = decodeJsonRpcResponse(view, decoded)
      break
    case 'ws':
      body = decoded.graphqlWs
        ? decodeGraphqlWsResponse(view, decoded.graphqlWs)
        : decodeWsResponse(view, decoded)
      break
    case 'socketio':
      body = decodeSocketIoResponse(view, decoded)
      break
    case 'next-action': {
      // The decoded action id is authoritative (header or no-JS `$ACTION_ID_` form field) for the Flight classifier.
      const headers = {
        ...(isDecodedRequest(req) ? {} : lowerHeaders(req.headers)),
        'next-action': decoded.opId.slice('next-action:'.length),
      }
      body = decodeNextActionResponse(
        {
          origin: decoded.key.origin,
          method: decoded.key.method,
          pathTemplate: decoded.key.pathTemplate,
          query: {},
          headers,
        },
        view,
      )
      break
    }
    default:
      body = decodeRestResponse(view, decoded)
  }
  return { transport, ...guardBatchArity(transport, decoded, view.json, body) }
}

const DIGIT_KEY_RE = /^\d+$/
/**
 * SL4-05: GraphQL / tRPC batch under-arity fails closed (`error`); a non-batch-shaped `ok` fails closed. JSON-RPC reply
 * ids reconcile inside the HTTP and WS codecs (`reconcileRpcReplyIds`). R3-05: the failure keeps `hasSubstantiveData`.
 */
function guardBatchArity(
  transport: ProtocolTransport,
  decoded: DecodedRequest,
  json: unknown,
  body: CodecResponseDecode,
): CodecResponseDecode {
  if (json === undefined) return body
  const failed: CodecResponseDecode = {
    outcome: 'error',
    hasSubstantiveData: body.hasSubstantiveData,
  }
  const expected =
    decoded.isBatch === true && (transport === 'graphql' || transport === 'trpc')
      ? (decoded.subOperations?.length ?? 0)
      : 0
  if (expected === 0) return body
  const digitKeys =
    transport === 'trpc' && isRecord(json)
      ? Object.keys(json).filter(k => DIGIT_KEY_RE.test(k)).length
      : 0
  const items = Array.isArray(json) ? json.length : digitKeys > 0 ? digitKeys : null
  if (items === null) return body.outcome === 'ok' ? failed : body
  return items < expected ? failed : body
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

/**
 * QA-CF0E-A: a tRPC `result.data`, unwrapped from its SuperJSON frame only when the frame is exact (an own `json` plus at
 * most an own `meta`, the codec's envelope rule). A record that merely has a `json` field (`{ json, title }`) is the data.
 */
function trpcResultData(result: Record<string, unknown>): unknown {
  const data = result.data
  const framed =
    isRecord(data) &&
    Object.hasOwn(data, 'json') &&
    Object.keys(data).every(k => k === 'json' || k === 'meta')
  return framed ? data.json : data
}

function batchSubOpsWithData(
  dReq: DecodedRequest,
  resJson: unknown,
  requireSubstantive: boolean,
  creditAmbiguous: boolean,
): Set<string> {
  const ops = dReq.subOperations ?? [dReq.opId]
  // tRPC v10 streaming batch `{"0":..}` indexes like decodeTrpcResponse; non-canonical/mixed keys: anon credits all, probe none.
  const keys =
    dReq.transport === 'trpc' && dReq.isBatch && isRecord(resJson) ? Object.keys(resJson) : []
  const streamed = keys.some(k => /^\d+$/.test(k))
  if (streamed && !keys.every(k => /^(?:0|[1-9]\d*)$/.test(k)))
    return new Set(creditAmbiguous ? ops : [])
  const items = streamed
    ? ops.map((_, i) => (resJson as Record<string, unknown>)[i])
    : Array.isArray(resJson)
      ? resJson
      : [resJson]
  const out = new Set<string>()
  // JSON-RPC replies may reorder / omit notifications: correlate by `id`, never index. A repeated id is ambiguous: anon
  // credits every candidate (fail-closed veto), the probe none.
  const ids = dReq.transport === 'jsonrpc' && dReq.isBatch ? (dReq.rpcIds ?? []) : undefined
  for (let i = 0; i < ops.length; i += 1) {
    const id = ids?.[i]
    const cands = ids ? (id ? items.filter(x => rpcIdKey(x) === id) : []) : [items[i]]
    if (ids && !creditAmbiguous && (cands.length > 1 || ids.indexOf(id!) !== ids.lastIndexOf(id!)))
      continue
    const hasData = (raw: unknown): boolean => {
      const it = isRecord(raw) ? raw : undefined
      const hasErr = it !== undefined && errorSignals(it.error)
      const dataVal =
        dReq.transport === 'trpc'
          ? it && isRecord(it.result)
            ? trpcResultData(it.result)
            : undefined
          : it
            ? it.result
            : undefined
      return !hasErr && (!requireSubstantive || isSubstantive(dataVal))
    }
    if (cands.some(hasData)) out.add(ops[i]!)
  }
  return out
}

/**
 * Public-route veto (B4): an anon data-bearing operation overlaps a probe data-bearing operation / root field. Batches
 * split into sub-operations and GraphQL fragments resolve; disjoint operations (`__typename` vs `getRecord`) never alias.
 */
export function protocolOperationsOverlapForPublicVeto(
  anonReqInput: ProtocolRequestInput,
  anonResInput: ProtocolResponseInput,
  probeReqInput: ProtocolRequestInput,
  probeResInput: ProtocolResponseInput,
): boolean {
  const anonView = toRequestView(anonReqInput),
    probeView = toRequestView(probeReqInput)
  const anonReq = decodeProtocolRequest(anonReqInput),
    probeReq = decodeProtocolRequest(probeReqInput)
  if (anonReq.transport !== probeReq.transport) return false
  if (probeReq.transport === 'rest') return true
  if (probeReq.transport === 'next-action' || probeReq.transport === 'ws')
    return anonReq.operationKey === probeReq.operationKey
  if (probeReq.transport === 'socketio') return socketIoOperationsOverlap(anonReq, probeReq)
  const anonResView = toResponseView(anonResInput),
    probeResView = toResponseView(probeResInput)
  if (probeReq.transport === 'graphql') {
    if (anonReq.key.pathTemplate !== probeReq.key.pathTemplate) return false
    const aSlots = inspectGraphqlRequestView(anonView),
      pSlots = inspectGraphqlRequestView(probeView)
    if (!aSlots || !pSlots) return anonReq.operationKey === probeReq.operationKey
    const a = graphqlOverlapSets(aSlots, anonResView.json, 'anon'),
      p = graphqlOverlapSets(pSlots, probeResView.json, 'probe')
    const anonHasSubstantiveField = a.typed.size > 0 || a.anyField.size > 0 || a.persisted.size > 0
    // Fail closed on parser / fragment-depth truncation: a padded or >MAX_FRAG_DEPTH query cannot evade the veto.
    if (anonHasSubstantiveField && (pSlots.some(s => s.truncated) || aSlots.some(s => s.truncated)))
      return true
    for (const tok of p.typed) if (a.typed.has(tok)) return true
    for (const h of p.persisted) if (a.persisted.has(h)) return true
    if (a.persisted.size > 0 || p.persisted.size > 0)
      for (const f of p.anyField) if (a.anyField.has(f)) return true
    return false
  }
  if (probeReq.transport === 'trpc') {
    // One router = one codec-decoded mount; a batch and a single call on it overlap by sub-operation below.
    const anonMount = trpcRouterMountOf(anonView),
      probeMount = trpcRouterMountOf(probeView)
    if (anonMount === null || probeMount === null) return true
    if (anonMount !== probeMount) return false
  } else if (anonReq.key.pathTemplate !== probeReq.key.pathTemplate) {
    return false
  }
  const aOps = batchSubOpsWithData(anonReq, anonResView.json, true, true)
  const pDataOps = batchSubOpsWithData(probeReq, probeResView.json, true, false)
  const pOps = pDataOps.size > 0 ? pDataOps : new Set(probeReq.subOperations ?? [probeReq.opId])
  for (const op of pOps) if (aOps.has(op)) return true
  return false
}

/**
 * Socket.IO public-veto overlap: same mount path and at least one shared `ns:<namespace>|<kind>[:<event>]` sub-operation.
 * Distinct namespaces / events never alias; an undecodable (malformed / oversized) payload or a packet-count `+overflow`
 * (c60-d5ed36487f, incl. a control-only prefix, c60-8cc1a83ec1) on EITHER arm overlaps fail-closed: its sub-operations
 * are unknown or only a decoded prefix, so an event past the bound could be the shared operation.
 */
function socketIoOperationsOverlap(anonReq: DecodedRequest, probeReq: DecodedRequest): boolean {
  if (anonReq.key.pathTemplate !== probeReq.key.pathTemplate) return false
  for (const opId of [anonReq.opId, probeReq.opId])
    if (isSocketIoDecodeFailure(opId) || isSocketIoOverflow(opId)) return true
  const anonOps = new Set(anonReq.subOperations ?? [anonReq.opId])
  return (probeReq.subOperations ?? [probeReq.opId]).some(op => anonOps.has(op))
}

/** True when a codec denial reason names an unauthenticated (rather than forbidden) denial (structural, no prose scan). */
export function isUnauthenticatedDenialReason(reason: string | null | undefined): boolean {
  return denialKindOfReason(reason) === 'unauthenticated'
}
