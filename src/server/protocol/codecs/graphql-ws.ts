/**
 * R3-05 GraphQL-over-WebSocket codec: the two GraphQL WS subprotocols, `graphql-transport-ws` (`subscribe` / `next` /
 * `error` / `complete`) and the legacy `subscriptions-transport-ws` (`start` / `data` / `error` / `connection_error`).
 *
 * Request side: {@link decodeGraphqlWsFrame} recognizes a recorded client direction (one frame, or a multi-frame
 * conversation) whose every frame is a client message of exactly ONE subprotocol and that opens >= 1 GraphQL operation.
 * It yields the subprotocol and the opened operation ids, which ride on the canonical `ws` OperationIR (the operation key
 * itself stays minted by the WS codec, so keys never fork).
 *
 * Response side: {@link decodeGraphqlWsResponse} classifies the server direction by that subprotocol's grammar. Every
 * `next` / `data` payload is a GraphQL ExecutionResult decoded by the GraphQL codec, and every `error` /
 * `connection_error` payload is a GraphQL error list decoded the same way (typed `errors[]` codes -> `denied`), never `ok`.
 * Connection chatter (`connection_ack`, `ping`, `pong`, `ka`) and `complete` are never data. A reply frame for an id the
 * request never opened is never `ok` and keeps its data visible (fail closed in both directions). An unknown frame is
 * `error`, and so is a conversation where an opened operation never got a result frame (the socket closed first).
 *
 * Wire / protocol grammar only: no app vocabulary, no message-text heuristics beyond the shared GraphQL codec.
 * Defensive QA framing; pure, synchronous, zero I/O.
 */
import type {
  CodecResponseDecode,
  GraphqlWsOperation,
  GraphqlWsSubprotocol,
  ProtocolRequestView,
  ProtocolResponseView,
} from '../operation-types.ts'
import { decodeGraphqlResponse } from './graphql.ts'
import { decodeWsResponse, encodeWsFramesJson, wsTextFramesOf } from './jsonrpc-ws.ts'
import { headerCI, isRecord, worstOutcome } from './rest.ts'

export type { GraphqlWsOperation, GraphqlWsSubprotocol }

interface Grammar {
  /** `Sec-WebSocket-Protocol` token the subprotocol negotiates. */
  readonly wireName: string
  readonly clientTypes: ReadonlySet<string>
  /** Client message that opens an operation. */
  readonly operationType: string
  /** Server connection chatter: never operation data. */
  readonly controlTypes: ReadonlySet<string>
  /** Server message carrying one GraphQL ExecutionResult. */
  readonly resultType: string
  /** Server connection-level refusal (binds every operation), `null` when the subprotocol has none. */
  readonly connectionErrorType: string | null
}

const GRAMMARS: Readonly<Record<GraphqlWsSubprotocol, Grammar>> = Object.freeze({
  'graphql-transport-ws': {
    wireName: 'graphql-transport-ws',
    clientTypes: new Set(['connection_init', 'ping', 'pong', 'subscribe', 'complete']),
    operationType: 'subscribe',
    controlTypes: new Set(['connection_ack', 'ping', 'pong']),
    resultType: 'next',
    connectionErrorType: null,
  },
  'subscriptions-transport-ws': {
    wireName: 'graphql-ws',
    clientTypes: new Set(['connection_init', 'start', 'stop', 'connection_terminate']),
    operationType: 'start',
    controlTypes: new Set(['connection_ack', 'ka']),
    resultType: 'data',
    connectionErrorType: 'connection_error',
  },
})
const SUBPROTOCOLS = Object.keys(GRAMMARS) as GraphqlWsSubprotocol[]
const ERROR_TYPE = 'error'
const COMPLETE_TYPE = 'complete'

const isFramesEnvelope = (v: unknown): v is { frames: readonly unknown[] } =>
  isRecord(v) && Array.isArray(v.frames) && Object.keys(v).length === 1

/**
 * One recorded WS direction as JSON frame values, via the shared WS wire encoding (`encodeWsFramesJson`): `[]` for an
 * empty direction, `null` when any frame is not JSON.
 */
function directionFrames(json: unknown, text: string | undefined): readonly unknown[] | null {
  const texts = wsTextFramesOf(json)
  const encoded =
    texts !== null
      ? encodeWsFramesJson(texts)
      : json !== undefined
        ? json
        : typeof text === 'string' && text.trim() !== ''
          ? encodeWsFramesJson([text])
          : undefined
  if (encoded === undefined) return typeof text === 'string' && text.trim() !== '' ? null : []
  if (isFramesEnvelope(encoded)) return encoded.frames
  return wsTextFramesOf(encoded) === null ? [encoded] : null
}

const frameTypeOf = (frame: unknown): string | null =>
  isRecord(frame) && typeof frame.type === 'string' ? frame.type : null

/** An operation-opening frame: string id and a GraphQL request payload (document or persisted-query extensions). */
function isOperationFrame(frame: unknown): frame is { id: string } {
  return (
    isRecord(frame) &&
    typeof frame.id === 'string' &&
    frame.id !== '' &&
    isRecord(frame.payload) &&
    (typeof frame.payload.query === 'string' || isRecord(frame.payload.extensions))
  )
}

/** Declared subprotocol tokens; an absent header constrains nothing. */
function declaredSubprotocols(req: ProtocolRequestView): readonly string[] | null {
  const raw = headerCI(req.headers, 'sec-websocket-protocol').trim()
  return raw === '' ? null : raw.split(',').map(t => t.trim().toLowerCase())
}

/**
 * Decode a recorded WS client direction as a GraphQL-over-WS conversation; `null` unless every frame is a client message
 * of exactly one subprotocol (consistent with a declared `Sec-WebSocket-Protocol`) and >= 1 frame opens an operation.
 */
export function decodeGraphqlWsFrame(req: ProtocolRequestView): GraphqlWsOperation | null {
  const frames = directionFrames(req.bodyJson, req.bodyText)
  if (frames === null || frames.length === 0) return null
  const types = frames.map(frameTypeOf)
  const opened = SUBPROTOCOLS.filter(p => types.includes(GRAMMARS[p].operationType))
  if (opened.length !== 1) return null
  const subprotocol = opened[0]!
  const g = GRAMMARS[subprotocol]
  if (!types.every(t => t !== null && g.clientTypes.has(t))) return null
  const declared = declaredSubprotocols(req)
  if (declared !== null && !declared.includes(g.wireName)) return null
  const ids: string[] = []
  for (const frame of frames) {
    if (frameTypeOf(frame) !== g.operationType) continue
    if (!isOperationFrame(frame)) return null
    if (!ids.includes(frame.id)) ids.push(frame.id)
  }
  return { subprotocol, operationIds: ids }
}

const UNRECOGNIZED: CodecResponseDecode = { outcome: 'error', hasSubstantiveData: false }

const executionResult = (payload: unknown): CodecResponseDecode =>
  decodeGraphqlResponse({ status: 200, headers: {}, json: payload })

/** A GraphQL error list (`[GraphQLError]`, or one legacy error object): typed codes -> `denied`; never `ok`. */
function errorListDecode(payload: unknown): CodecResponseDecode {
  const errors = Array.isArray(payload) ? payload : payload == null ? [] : [payload]
  const d = executionResult({ errors })
  // `error` floor: an error frame never decodes `ok`, whatever the GraphQL codec makes of its payload.
  return {
    outcome: worstOutcome([d.outcome, 'error']),
    ...(d.denialReason ? { denialReason: d.denialReason } : {}),
    hasSubstantiveData: false,
  }
}

/** One server frame; `null` for frames that carry no operation outcome (chatter, own-operation `complete`). */
function replyFrameDecode(
  frame: unknown,
  g: Grammar,
  ids: ReadonlySet<string>,
): CodecResponseDecode | null {
  const type = frameTypeOf(frame)
  if (type === null || !isRecord(frame)) return UNRECOGNIZED
  if (g.controlTypes.has(type)) return null
  if (type === g.connectionErrorType) return errorListDecode(frame.payload)
  if (type !== g.resultType && type !== ERROR_TYPE && type !== COMPLETE_TYPE) return UNRECOGNIZED
  if (typeof frame.id !== 'string' || !ids.has(frame.id)) {
    // A reply for an operation this request never opened: never `ok`, its data stays visible.
    const foreign = type === g.resultType ? executionResult(frame.payload) : null
    return { outcome: 'error', hasSubstantiveData: foreign?.hasSubstantiveData ?? false }
  }
  if (type === COMPLETE_TYPE) return null
  return type === g.resultType ? executionResult(frame.payload) : errorListDecode(frame.payload)
}

/**
 * Whether `frame` answers the opened operation `id`: its result / `error` frame, or a connection-level refusal (which
 * binds every operation). Chatter and a bare `complete` never answer.
 */
function answers(frame: unknown, g: Grammar, id: string): boolean {
  const type = frameTypeOf(frame)
  if (type === null || !isRecord(frame)) return false
  if (type === g.connectionErrorType) return true
  return (type === g.resultType || type === ERROR_TYPE) && frame.id === id
}

/**
 * An accepted upgrade where some opened operation never got a result frame: the recorded direction ends before the
 * operation was answered (e.g. the server closed the socket with an auth / error close code after `connection_init`, a
 * close code this view never carries). The `101` handshake alone is no operation outcome, so this is never `ok`.
 */
const UNANSWERED: CodecResponseDecode = { outcome: 'error', hasSubstantiveData: false }

/**
 * Classify a GraphQL-over-WS server direction against its decoded request facts. The WS codec owns the upgrade: the
 * frameless handshake (a refused / auth-redirected upgrade keeps its HTTP classification, an accepted `101` is `ok`, a
 * non-upgraded reply is `error`) floors every frame outcome, and every opened operation needs its own result / `error`
 * frame (or a connection-level refusal): an empty or closed-early conversation is `error`, never `ok`.
 */
export function decodeGraphqlWsResponse(
  res: ProtocolResponseView,
  op: GraphqlWsOperation,
): CodecResponseDecode {
  const handshake = decodeWsResponse({ status: res.status, headers: res.headers }, {})
  const frames = directionFrames(res.json, res.bodyText)
  const g = GRAMMARS[op.subprotocol]
  const ids = new Set(op.operationIds)
  const decoded = [
    handshake,
    ...(frames === null
      ? [UNRECOGNIZED]
      : [
          ...frames
            .map(frame => replyFrameDecode(frame, g, ids))
            .filter((d): d is CodecResponseDecode => d !== null),
          ...(op.operationIds.every(id => frames.some(f => answers(f, g, id))) ? [] : [UNANSWERED]),
        ]),
  ]
  const outcome = worstOutcome(decoded.map(d => d.outcome))
  const reason = decoded.find(d => d.outcome === outcome)?.denialReason
  return {
    outcome,
    ...(outcome === 'denied' ? { denialReason: reason ?? 'graphql_error' } : {}),
    hasSubstantiveData: decoded.some(d => d.hasSubstantiveData),
    dataPayload: res.json ?? { frames: frames ?? [] },
  }
}
