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
import {
  decodeJsonRpcRequest,
  decodeJsonRpcResponse,
  decodeWsRequest,
  decodeWsResponse,
  isWebSocketRequest,
  rpcIdKey,
} from './codecs/jsonrpc-ws.ts'
import { decodeNextActionRequest, decodeNextActionResponse } from './codecs/next-action.ts'
import {
  decodeSocketIoRequest,
  decodeSocketIoResponse,
  isSocketIoDecodeFailure,
} from './codecs/socketio.ts'
import {
  decodeRestRequest,
  decodeRestResponse,
  isRecord,
  isSubstantive,
  parseJsonLoose,
} from './codecs/rest.ts'
import { decodeTrpcRequest, decodeTrpcResponse, isTrpcResponseEnvelope } from './codecs/trpc.ts'
import { lowerHeaders, toRequestView, TRPC_QUERY_ALLOWED } from './operation-args.ts'
export type { GraphqlSlotInfo, GraphqlSlotSelection }
/** Codecs stay internal to `./codecs/*`: the multipart envelope + WS frame primitives are reached only through here. */
export {
  decodeMultipartEnvelope,
  type MultipartEnvelope,
  type MultipartPart,
} from './codecs/rest.ts'
export { encodeWsFramesJson, joinWsFrameTexts } from './codecs/jsonrpc-ws.ts'
export {
  canonicalArgShape,
  decodeRequestArgsMeta,
  extractSelectorValues,
  graphqlCollectionSelectionMatches,
} from './operation-args.ts'

export type ProtocolTransport =
  | 'rest'
  | 'graphql'
  | 'trpc'
  | 'next-action'
  | 'jsonrpc'
  | 'ws'
  | 'socketio'
export type SemanticOutcome = 'ok' | 'denied' | 'not_found' | 'invalid' | 'error'

/** Canonical logical operation identity. `origin` is carried for routing but excluded from {@link formatOperationKey}. */
export interface OperationKey {
  readonly origin: string
  readonly transport: ProtocolTransport
  readonly method: string
  readonly pathTemplate: string
  readonly opId: string
}

export interface ArgSlot {
  readonly name: string
  readonly location: 'path' | 'query' | 'body' | 'header'
  readonly valueType: string
}

export interface DecodedRequest {
  readonly transport: ProtocolTransport
  readonly opId: string
  /** Canonical serialized key ({@link formatOperationKey}); never contains the origin or concrete id values. */
  readonly operationKey: CanonicalOperationKey
  readonly key: OperationKey
  readonly isReadOperation: boolean
  readonly isBatch?: boolean
  readonly subOperations?: string[]
  /** JSON-RPC per-call id keys in request order (`''` = notification) for id-based batch response correlation. */
  readonly rpcIds?: readonly string[]
  readonly args: Record<string, unknown>
  readonly argSlots: ArgSlot[]
}

export interface DecodedResponse {
  readonly transport: ProtocolTransport
  readonly outcome: SemanticOutcome
  readonly denialReason?: string
  readonly hasSubstantiveData: boolean
  readonly dataPayload?: unknown
}

/** Raw request as investigators / brokers record it (`path` may carry a query string; `body` text or parsed JSON). */
export interface ProtocolRequestInput {
  readonly origin?: string | undefined
  readonly method?: string
  readonly path: string
  readonly query?: Readonly<Record<string, string>>
  readonly headers?: Readonly<Record<string, string>> | undefined
  readonly body?: unknown
}

export interface ProtocolResponseInput {
  readonly status: number
  readonly headers?: Readonly<Record<string, string>> | undefined
  readonly body?: string | undefined
  readonly json?: unknown
}

/** Normalized request view handed to codecs (lowercased headers, merged query, parsed JSON body). */
export interface ProtocolRequestView {
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
  readonly query: Readonly<Record<string, string>>
  readonly headers: Readonly<Record<string, string>>
  readonly hasDuplicateQueryKey?: boolean
  /** JSON-looking body over the parse bound: decoded as an explicit `#oversized_body` operation, never a silent REST fallback. */
  readonly oversizedBody?: boolean
  readonly bodyText?: string | undefined
  readonly bodyJson?: unknown
}

export interface ProtocolResponseView {
  readonly status: number
  readonly headers: Readonly<Record<string, string>>
  readonly bodyText?: string
  readonly json?: unknown
}

/** Codec request decode before the IR assembles the {@link OperationKey}; `method`/`pathTemplate` override the wire values. */
export interface CodecRequestMatch {
  readonly opId: string
  readonly isReadOperation: boolean
  readonly isBatch?: boolean
  readonly subOperations?: string[]
  readonly rpcIds?: readonly string[]
  readonly args: Record<string, unknown>
  readonly argSlots: ArgSlot[]
  readonly method?: string
  readonly pathTemplate?: string
}

export type CodecResponseDecode = Omit<DecodedResponse, 'transport'>

const hasOwn = Object.prototype.hasOwnProperty

function toResponseView(res: ProtocolResponseInput): ProtocolResponseView {
  const json = res.json !== undefined ? res.json : parseJsonLoose(res.body)
  return {
    status: res.status,
    headers: lowerHeaders(res.headers),
    ...(typeof res.body === 'string' ? { bodyText: res.body } : {}),
    ...(json !== undefined ? { json } : {}),
  }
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
  if (isWebSocketRequest(view)) return { transport: 'ws', match: decodeWsRequest(view) }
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
      body = decodeWsResponse(view)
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
      body = decodeRestResponse(view)
  }
  return { transport, ...guardBatchArity(transport, decoded, view.json, body) }
}

const DIGIT_KEY_RE = /^\d+$/
/**
 * SL4-05: GraphQL / tRPC batch under-arity or JSON-RPC response ids != request ids fail closed (`error`). A
 * non-batch-shaped refusal without a JSON-RPC `id` keeps its decode; a non-batch-shaped `ok` fails closed.
 * R3-05: the failure keeps `hasSubstantiveData` so an id-mismatched anon reply still feeds the public-route veto.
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
  if (transport === 'jsonrpc' && decoded.rpcIds !== undefined && decoded.rpcIds.length > 0) {
    if (
      !Array.isArray(json) &&
      !(isRecord(json) && hasOwn.call(json, 'id')) &&
      body.outcome !== 'ok'
    )
      return body
    const want = decoded.rpcIds.filter(id => id !== '').sort(),
      got = (Array.isArray(json) ? json : [json]).map(rpcIdKey).sort()
    return want.length === got.length && want.every((id, i) => id === got[i]) ? body : failed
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

function trpcPrefix(pathTemplate: string): string {
  const segs = pathTemplate.split('/').filter(Boolean)
  const idx = segs.lastIndexOf('trpc')
  return idx >= 0 ? `/${segs.slice(0, idx + 1).join('/')}` : pathTemplate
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
      const hasErr = it !== undefined && it.error !== undefined && it.error !== null
      const dataVal =
        dReq.transport === 'trpc'
          ? it && isRecord(it.result)
            ? isRecord(it.result.data) && 'json' in it.result.data
              ? it.result.data.json
              : it.result.data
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
    if (trpcPrefix(anonReq.key.pathTemplate) !== trpcPrefix(probeReq.key.pathTemplate)) return false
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
 * Distinct namespaces / events never alias; an undecodable (malformed / oversized) anon payload overlaps fail-closed.
 */
function socketIoOperationsOverlap(anonReq: DecodedRequest, probeReq: DecodedRequest): boolean {
  if (anonReq.key.pathTemplate !== probeReq.key.pathTemplate) return false
  if (isSocketIoDecodeFailure(anonReq.opId)) return true
  const anonOps = new Set(anonReq.subOperations ?? [anonReq.opId])
  return (probeReq.subOperations ?? [probeReq.opId]).some(op => anonOps.has(op))
}

/**
 * Structured denial-reason tokens that mean "the caller is not authenticated" (vs. authenticated-but-forbidden).
 * Reasons are codec-produced codes (`UNAUTHENTICATED`, `http_401`, `status_401`, `auth_redirect`, ...); matching is
 * exact over `[A-Z0-9]` tokens — a unigram, an adjacent bigram, or a trailing `401` status token — never prose.
 */
const UNAUTH_TOKENS: ReadonlySet<string> = new Set([
  'UNAUTHENTICATED',
  'UNAUTHORIZED',
  'UNAUTHORISED',
  'LOGIN',
])
const UNAUTH_BIGRAMS: ReadonlySet<string> = new Set([
  'AUTH REQUIRED',
  'AUTH REDIRECT',
  'NOT AUTHENTICATED',
  'AUTHENTICATION REQUIRED',
  'SESSION EXPIRED',
])
const UNAUTH_STATUS_TOKEN = '401'
const REASON_TOKEN_SPLIT_RE = /[^A-Z0-9]+/
const MAX_REASON_CHARS = 256
/** True when a codec denial reason names an unauthenticated (rather than forbidden) denial. */
export function isUnauthenticatedDenialReason(reason: string | null | undefined): boolean {
  if (typeof reason !== 'string' || reason.length === 0) return false
  const tokens = reason
    .slice(0, MAX_REASON_CHARS)
    .toUpperCase()
    .split(REASON_TOKEN_SPLIT_RE)
    .filter(t => t.length > 0)
  for (let i = 0; i < tokens.length; i += 1) {
    const t = tokens[i]!
    if (UNAUTH_TOKENS.has(t)) return true
    if (i > 0 && (t === UNAUTH_STATUS_TOKEN || UNAUTH_BIGRAMS.has(`${tokens[i - 1]} ${t}`)))
      return true
  }
  return false
}
