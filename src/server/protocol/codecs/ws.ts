/**
 * WebSocket JSON-frame codec: `WS /ws#msg:<type|event|action|op>`, JSON-RPC and GraphQL calls inside frames, multi-frame
 * conversations, and THE per-frame reducer every WebSocket and JSON-RPC reply item reads through.
 *
 * Response classification: JSON-RPC `error` objects map by structured code / message (`-32600`, `-32602`, `-32700`,
 * `-32601` -> `invalid`, server-defined auth codes -> `denied`); WS error frames map by code / type / message. The
 * JSON-RPC-over-HTTP reply ({@link decodeJsonRpcResponse}) folds here because its items are the same frames. Fail-closed:
 * a 2xx body without a `result` or a recognizable frame is `error`, never `ok`. Imports `jsonrpc.ts`, never the reverse.
 * Pure, synchronous, zero I/O.
 */
import { headerCI } from '../../core/http/header-read.ts'
import { GENERIC_FAILURE_TOKEN_RE } from '../../core/http/wire-failure-token.ts'
import type {
  ArgSlot,
  CodecRequestMatch,
  CodecResponseDecode,
  ProtocolRequestView,
  ProtocolResponseView,
  SemanticOutcome,
} from '../operation-types.ts'
import {
  authRedirectDecode,
  classifyErrorObject,
  codeOutcomeOfSegments,
  type EnvelopeHit,
  httpPreamble,
  isRecord,
  outcomeFromHttpStatus,
  statusFailureDecode,
  worstErrorHit,
} from '../wire-error.ts'
import { decodeGraphqlRequest } from './graphql.ts'
import {
  decodeJsonRpcRequest,
  httpRpcReplyItems,
  jsonRpcArgsDecodable,
  MAX_BATCH,
  METHOD_RE,
  paramSlots,
  reconcileRpcReplyIds,
  RPC_BATCH_PREFIX,
  RPC_CALL_PREFIX,
  rpcBatchRefused,
  rpcFraming,
  splitEscapedList,
  type WireOpId,
  wireOpId,
  wsRpcReplyItems,
} from './jsonrpc.ts'
import { envelopeFailureOf } from './rest-envelope.ts'
import {
  assignArgs,
  classifyErrorEnvelope,
  decodeErrorEnvelope,
  isSubstantive,
  parseJsonLoose,
  setArg,
  slotsFromRecord,
} from './rest.ts'
import {
  decodeWsArrayReplyFrame,
  foldWsMemberOutcomes,
  wsArrayFrameArgs,
  type WsFrameEnvelope,
  type WsMemberOutcome,
} from './ws-array-frame.ts'
import { socketIoEventFrame } from './socketio-packet.ts'

const INVALID_RPC_CODES: ReadonlySet<number> = new Set([-32600, -32601, -32602, -32700])
const WS_TYPE_KEYS = ['type', 'event', 'action', 'op'] as const
const camelToSnake = (t: string): string => t.replace(/([a-z\d])([A-Z])/g, '$1_$2')

const WS_OP_PREFIX = 'msg:'
const WS_CONVERSATION_PREFIX = `${WS_OP_PREFIX}[`

/**
 * The JSON-RPC op ids a WebSocket request op id carries ({@link wireOpId}`.inWs`): its own `msg:jsonrpc:...` op, or each
 * conversation frame's (`msg:[...]`, members unescaped), in order. Every wire token is escaped, so no frame type, event
 * or namespace spells a bare `msg:jsonrpc:` member.
 */
function wsRpcOpIds(opId: string): string[] {
  const members =
    opId.startsWith(WS_CONVERSATION_PREFIX) && opId.endsWith(']')
      ? splitEscapedList(opId.slice(WS_CONVERSATION_PREFIX.length, -1))
      : [opId]
  return members
    .filter(m => m.startsWith(`${WS_OP_PREFIX}${RPC_CALL_PREFIX}`))
    .map(m => m.slice(WS_OP_PREFIX.length))
}

const UNRECOGNIZED_RPC_MEMBER: WsMemberOutcome = Object.freeze({
  envelope: Object.freeze({ outcome: 'error' }),
  substantive: false,
})

/**
 * THE reading of a frame / reply `error` member: it signals a failure unless absent, `null`, or the literal `false`
 * (`{ error: false, data }` / `{ result, error: false }` are success shapes); the public-route veto reads batch items
 * through it too. Fail closed: any other value (`0`, `""`, `{}`) signals an error.
 */
export function errorSignals(err: unknown): boolean {
  return err !== undefined && err !== null && err !== false
}

/** A JSON-RPC reply answers its call: a `result` member (even `null`) or an `error` member that signals a failure. */
function rpcAnswered(item: Record<string, unknown>): boolean {
  return 'result' in item || errorSignals(item.error)
}

/**
 * One JSON-RPC response item: an answered item reduces through the one frame reducer, else `error` (a non-record, or a
 * record carrying neither a `result` nor a signalling `error`, e.g. `{ id, error: false }`).
 */
function rpcResponseMember(item: unknown): WsMemberOutcome {
  return isRecord(item) && rpcAnswered(item) ? decodeWsFrameOutcome(item) : UNRECOGNIZED_RPC_MEMBER
}

/**
 * THE fold of one JSON-RPC reply (HTTP body or WS frame): every item through {@link rpcResponseMember}; a refused or
 * over-bound batch adds an `error` member (no success credit); a served item stays veto substance (c60-0a80a4e2f2).
 */
function foldRpcReply(items: readonly unknown[], refused: boolean): WsMemberOutcome {
  const overBound = refused || items.length > MAX_BATCH ? [UNRECOGNIZED_RPC_MEMBER] : []
  return foldWsMemberOutcomes([...items.map(rpcResponseMember), ...overBound], 'any_member')
}

/** Request facts the JSON-RPC response classifier needs (all-notification batches, batch overflow). */
export interface JsonRpcRequestFacts {
  readonly opId?: string
  readonly rpcIds?: readonly string[]
}

/**
 * Classify a JSON-RPC response (single or batch), fail-closed on bodies without `result` and on reply ids that are not
 * the request's ids ({@link reconcileRpcReplyIds}).
 */
export function decodeJsonRpcResponse(
  res: ProtocolResponseView,
  req: JsonRpcRequestFacts = {},
): CodecResponseDecode {
  const body = classifyJsonRpcReply(res, req)
  return res.json === undefined
    ? body
    : reconcileRpcReplyIds(req.rpcIds, httpRpcReplyItems(res.json), body)
}

function classifyJsonRpcReply(
  res: ProtocolResponseView,
  req: JsonRpcRequestFacts,
): CodecResponseDecode {
  const base = outcomeFromHttpStatus(res.status)
  const redirect = authRedirectDecode(res)
  if (redirect) return redirect
  const notificationsOnly = (req.rpcIds?.length ?? 0) > 0 && req.rpcIds!.every(id => id === '')
  if (
    notificationsOnly &&
    base === 'ok' &&
    res.status < 300 &&
    !(res.bodyText ?? '').trim() &&
    res.json === undefined
  ) {
    return { outcome: 'ok', hasSubstantiveData: false }
  }
  if (base === 'denied' || res.json === undefined) return statusFailureDecode(res.status)
  const items = Array.isArray(res.json) ? res.json : [res.json]
  const fold = foldRpcReply(items, req.opId !== undefined && rpcBatchRefused(req.opId))
  return { ...toCodecDecode(fold, 'rpc_error'), dataPayload: res.json }
}

/** A reduced reading as a codec decode: the transport's denial label backs a reason-less `denied`. */
function toCodecDecode(o: WsMemberOutcome, fallbackReason: string): CodecResponseDecode {
  const { outcome, denialReason } = o.envelope
  return {
    outcome,
    ...(outcome === 'denied' ? { denialReason: denialReason ?? fallbackReason } : {}),
    hasSubstantiveData: o.substantive,
  }
}

function frameType(frame: unknown): string | null {
  if (!isRecord(frame)) return null
  for (const k of WS_TYPE_KEYS) {
    const v = frame[k]
    if (typeof v === 'string' && METHOD_RE.test(v.trim())) return v.trim()
  }
  return null
}

/**
 * Socket.IO `42[/ns,][ack]["evt", ...args]` -> `{ opId, args }` (`/ns:evt`); `null` for any other text. The frame is read
 * by THE Socket.IO packet grammar (`socketio-packet.ts`, shared with the Socket.IO codec): the namespace runs to the
 * first `,` (any length the grammar admits, a `[` included, its `?query` dropped), the root namespace `/` is no namespace,
 * and the ack id is no identity. The namespace and the event escape `\` and `:` (QA lossy-identity-keys; {@link wireOpId}),
 * so the one bare `:` ends the namespace: `42/a:b,["c"]` (`/a\:b:c`) never aliases `42/a,["b:c"]` (`/a:b\:c`). An event
 * always starts with a letter or `_` (`METHOD_RE`), never a namespace's `/`.
 */
function socketIoEvent(
  text: string | undefined,
): { opId: WireOpId; args: readonly unknown[] } | null {
  const p = typeof text === 'string' ? socketIoEventFrame(text.trim()) : null
  if (p === null || !METHOD_RE.test(p.event)) return null
  return {
    opId: wireOpId.socketIo(p.namespace === '/' ? null : p.namespace, p.event),
    args: p.args,
  }
}

/** GraphQL-over-WS `subscribe` / `start` frame -> `msg:<type>|gql:<op>` (`|` is no type char) with variables as args; `null` when not GraphQL. */
function wsGraphqlOp(
  req: ProtocolRequestView,
  typed: WireOpId | null,
  payload: unknown,
): CodecRequestMatch | null {
  if (
    typed === null ||
    !isRecord(payload) ||
    (typeof payload.query !== 'string' && !isRecord(payload.extensions))
  )
    return null
  const gql = decodeGraphqlRequest({
    ...req,
    method: 'POST',
    query: {},
    headers: {},
    bodyText: undefined,
    bodyJson: payload,
  })
  return gql
    ? { ...gql, opId: wireOpId.wsGraphql(typed, gql.opId), isReadOperation: false, method: 'WS' }
    : null
}

/** True for a WebSocket exchange: pseudo-method `WS`, or an `Upgrade: websocket` handshake. */
export function isWebSocketRequest(req: ProtocolRequestView): boolean {
  return req.method === 'WS' || headerCI(req.headers, 'upgrade').toLowerCase() === 'websocket'
}

/** Multi-frame WS envelope `{ frames: [...] }`: one JSON value per message / NDJSON line, in order. */
interface WsFramesEnvelope {
  readonly frames: readonly unknown[]
}

/** A JSON document frame (object / array / string): bare scalars (Engine.IO `2` / `40` packets) are never frames. */
function parseJsonFrame(text: string | undefined): unknown {
  const first = (text ?? '').trimStart()[0]
  return first === '{' || first === '[' || first === '"' ? parseJsonLoose(text) : undefined
}

export const isWsFramesEnvelope = (v: unknown): v is WsFramesEnvelope =>
  isRecord(v) && Array.isArray(v.frames) && v.frames.length > 0 && Object.keys(v).length === 1

/** Separator of the raw recorded WS body: one direction's frame texts in order, newline-joined. */
const WS_FRAME_JOIN = '\n'

/** The raw recorded body of one WS direction (both recorders): frame texts newline-joined, in order. */
export function joinWsFrameTexts(texts: readonly string[]): string {
  return texts.join(WS_FRAME_JOIN)
}

/** Inverse of {@link joinWsFrameTexts} for a body without its frame array (at most `limit` parts). */
export function splitWsFrameText(text: string, limit: number): string[] {
  return text.split(WS_FRAME_JOIN, limit)
}

/**
 * Raw per-frame texts of a WS direction that is not all JSON: the `{ textFrames: [...] }` envelope (>= 1 string frame,
 * no other member), else `null`. Frame boundaries ride in the array, never in a newline a frame may itself contain.
 */
export function wsTextFramesOf(v: unknown): readonly string[] | null {
  if (!isRecord(v) || Object.keys(v).length !== 1 || !Array.isArray(v.textFrames)) return null
  const frames: readonly unknown[] = v.textFrames
  return frames.length > 0 && frames.every(f => typeof f === 'string') ? (frames as string[]) : null
}

/**
 * The ONE multi-frame WebSocket wire encoding (`kovo.ws` recorder and every decoder agree on it). One direction's frame
 * texts: a lone JSON frame -> its value. Otherwise, when every frame is one JSON document or a run of newline-delimited
 * JSON lines -> `{ frames: [...] }` (per message / line, in order: separate messages, never one joined document). Any
 * other direction whose newline-joined body would hide frame boundaries (several frames, or a lone frame carrying its
 * own newline) -> `{ textFrames: [...] }` (every raw frame text, in order; {@link wsTextFramesOf}); a lone newline-free
 * non-JSON frame -> `undefined` (its raw text is unambiguous).
 */
export function encodeWsFramesJson(texts: readonly string[]): unknown {
  if (texts.length === 0) return undefined
  if (texts.length === 1) {
    const lone = parseJsonFrame(texts[0])
    // A lone frame shaped like the text envelope stays its own raw frame: the encoding is injective.
    if (lone !== undefined)
      return wsTextFramesOf(lone) === null ? lone : { textFrames: [texts[0]!] }
  }
  const ambiguousJoin = texts.length > 1 || texts[0]!.includes(WS_FRAME_JOIN)
  const notAllJson = ambiguousJoin ? { textFrames: [...texts] } : undefined
  const values: unknown[] = []
  for (const text of texts) {
    const whole = parseJsonFrame(text)
    if (whole !== undefined) {
      values.push(whole)
      continue
    }
    const lines = text.split('\n').filter(line => line.trim().length > 0)
    if (lines.length === 0) return notAllJson
    for (const line of lines) {
      const value = parseJsonFrame(line)
      if (value === undefined) return notAllJson
      values.push(value)
    }
  }
  return { frames: values }
}

/** Newline-joined text of a `{ textFrames }` direction: this codec reads it exactly as the raw recorded body. */
function joinedTextFrames(json: unknown): string | null {
  const texts = wsTextFramesOf(json)
  return texts === null ? null : joinWsFrameTexts(texts)
}

/**
 * Per-frame values of a multi-frame WS direction: the `{ frames: [...] }` envelope (parsed JSON), or the same encoding
 * of a newline-joined frame text (the raw recorded body); `null` for a single frame.
 */
function wsFramesOf(json: unknown, text: string | undefined): readonly unknown[] | null {
  if (json !== undefined) return isWsFramesEnvelope(json) ? json.frames : null
  if (typeof text !== 'string' || !text.trim().includes('\n')) return null
  const encoded = encodeWsFramesJson([text])
  return isWsFramesEnvelope(encoded) ? encoded.frames : null
}

/**
 * WebSocket conversation -> non-read operation. A multi-frame conversation decodes EVERY frame on its own and keeps
 * each real sub-operation in order (`msg:[msg:connection_init,msg:subscribe|gql:<op>]`), its args prefixed by frame
 * index. `msg:[` is no single-frame opId and every `,` inside a frame opId is escaped, so a single JSON-RPC batch frame
 * (`[a, "msg:b"]`) never aliases the conversation `[[a], {type:"b"}]`, nor one frame split differently another.
 */
export function decodeWsRequest(wire: ProtocolRequestView): CodecRequestMatch {
  const { req, frames } = wsRequestFrames(wire)
  if (frames === null) return decodeWsFrame(req)
  const { bodyText: _joined, ...view } = req
  const subs = frames.map(frame => decodeWsFrame({ ...view, bodyJson: frame }))
  if (subs.length === 1) return subs[0]!
  const args: Record<string, unknown> = {}
  const argSlots: ArgSlot[] = []
  subs.forEach((sub, i) => {
    for (const [k, v] of Object.entries(sub.args)) setArg(args, `${i}.${k}`, v)
    for (const slot of sub.argSlots) argSlots.push({ ...slot, name: `${i}.${slot.name}` })
  })
  // Every JSON-RPC call frame's ids, in order: the reply direction answers them all ({@link reconcileRpcReplyIds}).
  const rpcIds = subs.flatMap(sub => sub.rpcIds ?? [])
  return {
    opId: wireOpId.conversation(subs.map(sub => sub.opId)),
    isReadOperation: false,
    args,
    argSlots,
    method: 'WS',
    ...(rpcIds.length > 0 ? { rpcIds } : {}),
  }
}

/** A WS request direction: the view (a `{ textFrames }` direction read as its joined text) and its frames (`null` = one). */
function wsRequestFrames(wire: ProtocolRequestView): {
  readonly req: ProtocolRequestView
  readonly frames: readonly unknown[] | null
} {
  const joined = joinedTextFrames(wire.bodyJson)
  const req =
    joined === null ? wire : { ...wire, bodyText: joined, bodyJson: parseJsonLoose(joined) }
  return { req, frames: wsFramesOf(req.bodyJson, req.bodyText) }
}

/** The JSON-RPC call decode of one WS frame: only a frame without a typed op (`type` / `event` / ...) is JSON-RPC. */
function wsFrameRpcCall(
  view: ProtocolRequestView,
  reduced: WsFrameOutcome,
): CodecRequestMatch | null {
  return reduced.opId === null ? decodeJsonRpcRequest(view) : null
}

/**
 * Argument-decode verdict of a WS request's JSON-RPC call frames, each read exactly as the same body over HTTP
 * ({@link jsonRpcArgsDecodable}); true when no frame is a JSON-RPC call.
 */
export function wsJsonRpcArgsDecodable(wire: ProtocolRequestView): boolean {
  const { req, frames } = wsRequestFrames(wire)
  return (frames ?? [req.bodyJson]).every(frame => {
    const view = { ...req, bodyJson: frame }
    return wsFrameRpcCall(view, decodeWsFrameOutcome(frame)) === null || jsonRpcArgsDecodable(frame)
  })
}

/**
 * One WebSocket frame -> distinct non-read sub-operation: `msg:jsonrpc:<method>`, `msg:subscribe|gql:<op>`, Socket.IO
 * `msg:<evt>`, else `msg:<type>` (`msg:handshake` for an empty upgrade body, `msg:unknown` for opaque frames). The
 * frame's type op and arg source come from the one reducer ({@link decodeWsFrameOutcome}).
 */
function decodeWsFrame(req: ProtocolRequestView): CodecRequestMatch {
  const frame = req.bodyJson
  const reduced = decodeWsFrameOutcome(frame)
  const rpc = wsFrameRpcCall(req, reduced)
  if (rpc)
    return {
      ...rpc,
      opId: wireOpId.inWs(rpc.opId as WireOpId),
      isReadOperation: false,
      method: 'WS',
    }
  const gql = reduced.kind === 'record' ? wsGraphqlOp(req, reduced.opId, reduced.payload) : null
  if (gql) return gql
  const args: Record<string, unknown> = {}
  const argSlots: ArgSlot[] = []
  const sio = frame === undefined ? socketIoEvent(req.bodyText) : null
  if (sio) {
    const [first] = sio.args
    if (sio.args.length === 1 && isRecord(first)) {
      assignArgs(args, first)
      argSlots.push(...slotsFromRecord(first, 'body'))
    } else argSlots.push(...paramSlots(sio.args, '$', args))
    return { opId: sio.opId, isReadOperation: false, args, argSlots, method: 'WS' }
  }
  if (reduced.kind === 'record') {
    assignArgs(args, reduced.argSource)
    argSlots.push(...slotsFromRecord(reduced.argSource, 'body'))
  } else if (Array.isArray(frame)) argSlots.push(...wsArrayFrameArgs(frame, args))
  const opId =
    reduced.opId ??
    ((req.bodyText ?? '').trim() === '' && frame === undefined
      ? wireOpId.handshake
      : wireOpId.unknown)
  return { opId, isReadOperation: false, args, argSlots, method: 'WS' }
}

/**
 * Classify a WebSocket reply (single frame, multi-frame envelope, or a rejected handshake), fail-closed, against its
 * request facts (`{}` for a frameless handshake). A request carrying a JSON-RPC batch reads every array reply frame as
 * that batch's reply ({@link foldRpcReply}, exactly as over HTTP), and a refused batch (`+invalid` / `+overflow`, in a
 * conversation too) fails the whole reply closed, and reply ids reconcile against the request's JSON-RPC call ids
 * ({@link reconcileRpcReplyIds}), so a WS call / batch never reads `ok` where the same exchange over HTTP is `error`.
 */
export function decodeWsResponse(
  wire: ProtocolResponseView,
  req: JsonRpcRequestFacts,
): CodecResponseDecode {
  const joined = joinedTextFrames(wire.json)
  const res = joined === null ? wire : { ...wire, bodyText: joined, json: parseJsonLoose(joined) }
  const frames = wsFramesOf(res.json, res.bodyText)
  const body = classifyWsReply(res, req, frames)
  const replyFrames = frames ?? (res.json === undefined ? [] : [res.json])
  return reconcileRpcReplyIds(req.rpcIds, wsRpcReplyItems(replyFrames), body)
}

function classifyWsReply(
  res: ProtocolResponseView,
  req: JsonRpcRequestFacts,
  frames: readonly unknown[] | null,
): CodecResponseDecode {
  const preamble = httpPreamble(res)
  if (preamble) return preamble
  const rpcOps = req.opId === undefined ? [] : wsRpcOpIds(req.opId)
  const refusal = rpcOps.some(rpcBatchRefused) ? [UNRECOGNIZED_RPC_MEMBER] : []
  const rpcBatch = rpcOps.some(op => op.startsWith(RPC_BATCH_PREFIX))
  const frameOutcome = (frame: unknown): WsMemberOutcome =>
    rpcBatch && Array.isArray(frame) ? foldRpcReply(frame, false) : decodeWsFrameOutcome(frame)
  // A multi-frame reply folds every frame's reduction: a refused subscription `error` frame after an `ack` is never `ok`.
  // A JSON-RPC batch keeps any served item as (veto) substance, exactly as the HTTP reply fold does.
  const substance = rpcBatch ? 'any_member' : 'ok_fold'
  if (frames !== null) {
    const fold = foldWsMemberOutcomes([...frames.map(frameOutcome), ...refusal], substance)
    return { ...toCodecDecode(fold, 'ws_error'), dataPayload: res.json ?? { frames } }
  }
  if (res.status === 101 && res.json === undefined && !res.bodyText)
    return { outcome: refusal.length > 0 ? 'error' : 'ok', hasSubstantiveData: false }
  const fold = foldWsMemberOutcomes([frameOutcome(res.json), ...refusal], substance)
  const one = toCodecDecode(fold, 'ws_error')
  return one.outcome === 'ok' ? { ...one, dataPayload: res.json } : one
}

/**
 * Failure a frame type token spells: an auth-denial table key (`SESSION_EXPIRED`, `error:unauthorized`) is `denied`; a
 * generic failure token (`subscribe_failed`) is its code-table outcome or `error`; `null` when it spells neither.
 */
function typeTokenFailure(type: string): SemanticOutcome | null {
  const coded = codeOutcomeOfSegments(type)
  if (coded === 'denied') return 'denied'
  return GENERIC_FAILURE_TOKEN_RE.test(camelToSnake(type)) ? (coded ?? 'error') : null
}
const WS_TUPLE_MEMBERS = Object.freeze({
  record: (member: Record<string, unknown>): WsMemberOutcome => decodeWsFrameOutcome(member),
  token: typeTokenFailure,
})

/**
 * One frame's reduction (request and reply paths read the same one). A record frame also yields its typed op
 * (`msg:<type>`, `null` when untyped), its GraphQL-over-WS `payload`, and its request arg source.
 */
type WsFrameOutcome =
  | (WsMemberOutcome & { readonly kind: 'tuple' | 'opaque'; readonly opId: null })
  | (WsMemberOutcome & {
      readonly kind: 'record'
      readonly opId: WireOpId | null
      readonly payload: unknown
      readonly argSource: Readonly<Record<string, unknown>>
    })

const OPAQUE_FRAME: WsFrameOutcome = Object.freeze({
  kind: 'opaque',
  envelope: Object.freeze({ outcome: 'error' }),
  substantive: false,
  opId: null,
})
const OK_ENVELOPE: WsFrameEnvelope = Object.freeze({ outcome: 'ok' })
const UNANSWERED_ENVELOPE: WsFrameEnvelope = Object.freeze({ outcome: 'error' })
const WS_TYPE_KEY_SET: ReadonlySet<string> = new Set(WS_TYPE_KEYS)
const withoutTypeKeys = (frame: Record<string, unknown>): Record<string, unknown> =>
  Object.fromEntries(Object.entries(frame).filter(([k]) => !WS_TYPE_KEY_SET.has(k)))

/**
 * A record member that is the frame's own outcome flag, never its data: a boolean `ok` / `success` or a non-signalling
 * `error` ({@link errorSignals}). The envelope grammar reads these same members as the frame's verdict, so an ack
 * `{ type: "subscribed", ok: true }` or `{ type: "reply", error: false }` is chatter, never a data-bearing reply.
 */
const isOutcomeFlag = (k: string, v: unknown): boolean =>
  k === 'error' ? !errorSignals(v) : (k === 'ok' || k === 'success') && typeof v === 'boolean'

/** A carrier-less record's data: the frame without its type keys and its outcome flags. */
const recordRemainder = (frame: Record<string, unknown>): Record<string, unknown> =>
  Object.fromEntries(
    Object.entries(frame).filter(([k, v]) => !WS_TYPE_KEY_SET.has(k) && !isOutcomeFlag(k, v)),
  )

/**
 * THE per-frame reducer: every entry point (single reply, multi-frame frame, tuple member, JSON-RPC batch item, request
 * frame) reads a frame only here, and this is the only place a frame's `payload` / `data` / `result` members are
 * weighed (`scripts/static-invariants/no-ws-frame-payload-bypass.mts`). A tuple folds member by member; a non-record,
 * non-array frame is undecodable (`error`). A record's data member is the first present of `payload` / `data` /
 * `result` (a present `null` member is no data), else the frame without its type keys: a bare `{type:"pong"}` is
 * chatter, never data. Substantive only on an `ok` reading.
 */
function decodeWsFrameOutcome(frame: unknown): WsFrameOutcome {
  if (Array.isArray(frame))
    return { kind: 'tuple', ...decodeWsArrayReplyFrame(frame, WS_TUPLE_MEMBERS), opId: null }
  if (!isRecord(frame)) return OPAQUE_FRAME
  const type = frameType(frame)
  const payload = frame.payload
  const data = frame.data
  const members = [payload, data, frame.result]
  const present = members.find(v => v !== undefined && v !== null)
  const carriesMember = 'payload' in frame || 'data' in frame || 'result' in frame
  // A JSON-RPC `reply` weighs only its `result` and answers nothing without a `result` or a signalling `error`
  // ({@link rpcAnswered}); a `push` is control traffic in the reply direction, never the reply's data.
  const rpc = rpcFraming(frame)
  const dataMember =
    rpc !== 'none' ? frame.result : (present ?? (carriesMember ? null : recordRemainder(frame)))
  const read = recordFrameEnvelope(frame, type ?? '', frame.error ?? payload ?? frame, [
    payload,
    data,
  ])
  const envelope =
    read.outcome === 'ok' && rpc === 'reply' && !rpcAnswered(frame) ? UNANSWERED_ENVELOPE : read
  return {
    kind: 'record',
    envelope,
    substantive: envelope.outcome === 'ok' && isSubstantive(dataMember),
    opId: type === null ? null : wireOpId.wsTyped(type),
    payload,
    argSource: isRecord(payload) ? payload : isRecord(data) ? data : withoutTypeKeys(frame),
  }
}

/** A frame `error` member carrying a JSON-RPC reserved request-error code (`-32600` .. `-32700`) -> `invalid`. */
function rpcInvalidCode(err: unknown): boolean {
  return isRecord(err) && typeof err.code === 'number' && INVALID_RPC_CODES.has(err.code)
}

/**
 * Outcome of one record frame, worst evidence first: a JSON-RPC reserved request-error code, the top-level error
 * envelope, an error member or a failure type token, an error envelope on a data carrier; else `ok`.
 */
function recordFrameEnvelope(
  frame: Record<string, unknown>,
  type: string,
  errSrc: unknown,
  carriers: readonly unknown[],
): WsFrameEnvelope {
  const err = frame.error
  if (rpcInvalidCode(err)) return { outcome: 'invalid' }
  const env = envelopeFailureOf(decodeErrorEnvelope(frame, 'frame'))
  if (env) return env
  // A frame type spelling an auth-denial table key (`SESSION_EXPIRED`, `error:unauthorized`) or a generic failure token
  // is an error frame; the denial kind is read off the code table, never an English rewrite of the type.
  if (typeTokenFailure(type) !== null || errorSignals(err)) {
    const errHit = Array.isArray(errSrc) ? worstErrorHit(errSrc) : classifyErrorObject(errSrc)
    const typeOutcome = codeOutcomeOfSegments(type)
    const hit =
      (errHit && errHit.outcome !== 'error' ? errHit : null) ??
      (typeOutcome ? { outcome: typeOutcome, reason: type } : null)
    return hitEnvelope(hit)
  }
  const carrierHit = carrierErrorHit(carriers)
  return carrierHit ? hitEnvelope(carrierHit) : OK_ENVELOPE
}

function hitEnvelope(
  hit: { readonly outcome: SemanticOutcome; readonly reason?: string | undefined } | null,
): WsFrameEnvelope {
  const outcome = hit?.outcome ?? 'error'
  return outcome === 'denied' && hit?.reason !== undefined
    ? { outcome, denialReason: hit.reason }
    : { outcome }
}

/** Error-shaped data carrier: GraphQL `errors[]` on `next` / `data` frames, or a REST error envelope. */
function carrierErrorHit(carriers: readonly unknown[]): EnvelopeHit | null {
  for (const p of carriers) {
    if (isRecord(p) && Array.isArray(p.errors) && p.errors.length > 0)
      return worstErrorHit(p.errors)
    const env = classifyErrorEnvelope(p)
    if (env) return env
  }
  return null
}
