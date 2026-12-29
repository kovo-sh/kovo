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
  JsonRpcDecodedCall,
  OperationFidelity,
  OutcomeFacts,
  ProtocolRequestView,
  ProtocolResponseView,
  TargetOutcome,
  TargetResponseDecode,
  WsBatchIntegrity,
  WsFraming,
  WsTypeCandidates,
} from '../operation-types.ts'
import {
  authRedirectDecode,
  classifyErrorObject,
  codeOutcomeOfSegments,
  frameTypeFacts,
  hitFacts,
  hostCeilingDecode,
  httpPreamble,
  isRecord,
  outcomeFromHttpStatus,
  statusFailureDecode,
  worstErrorHit,
} from '../wire-error.ts'
import {
  bodyJsonOf,
  bodyTextOf,
  jsonReadingsOf,
  jsonValueOf,
  PROTOCOL_DECODE_BUDGETS,
  queryPlaneOf,
  textRepeatsJsonKey,
  type WireBodyReading,
  wireBodyOf,
} from '../wire-payload.ts'
import { decodeGraphqlRequest } from './graphql.ts'
import {
  decodeJsonRpcRequest,
  httpRpcReplyItems,
  jsonRpcArgsDecodable,
  METHOD_RE,
  paramSlots,
  readRpcEventStream,
  reconcileRpcReplyIds,
  rpcBatchRefused,
  rpcFraming,
  rpcStreamServesBeside,
  rpcIdKey,
  sortedKeyJsonText,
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
  setArg,
  slotsFromRecord,
} from './rest.ts'
import {
  decodeWsArrayReplyFrame,
  foldWsMemberOutcomes,
  wsArrayFrameArgs,
  type WsMemberOutcome,
} from './ws-array-frame.ts'
import { socketIoEventFrame } from './socketio-packet.ts'

const EXACT: OperationFidelity = Object.freeze({ kind: 'exact' })
const NO_CANDIDATES: ReadonlyMap<string, string> = new Map()
const GENERIC: WsFraming = Object.freeze({ kind: 'generic', typeCandidates: NO_CANDIDATES })
const preParsed = (value: unknown): WireBodyReading => ({ kind: 'pre_parsed_lossy', value })
const INVALID_RPC_CODES: ReadonlySet<number> = new Set([-32600, -32601, -32602, -32700])
/**
 * Members a frame may route by. Residual Heuristic (Debt): a closed key list no grammar attests; delete it once every
 * WebSocket probe has a replayed anonymous twin to decide publicness.
 */
const WS_TYPE_KEYS = ['type', 'event', 'action', 'op'] as const
const camelToSnake = (t: string): string => t.replace(/([a-z\d])([A-Z])/g, '$1_$2')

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
  const overBound =
    refused || items.length > PROTOCOL_DECODE_BUDGETS.maxBatchItems ? [UNRECOGNIZED_RPC_MEMBER] : []
  return foldWsMemberOutcomes([...items.map(rpcResponseMember), ...overBound], 'any_member')
}

/** Request facts the JSON-RPC response classifier needs (all-notification batches, refused batches, reply ids). */
export type JsonRpcRequestFacts = Pick<CodecRequestMatch<'jsonrpc'>, 'calls' | 'overflowTotal'>

/**
 * Classify a JSON-RPC response (single or batch), fail-closed on bodies without `result` and on reply ids that are not
 * the request's ids ({@link reconcileRpcReplyIds}). WCC-03: a served event stream that is no `ok` reply keeps the data it
 * may have served beside it as veto substance ({@link rpcStreamServesBeside}); an `ok` reply counts its own data only.
 */
export function decodeJsonRpcResponse(
  res: ProtocolResponseView,
  req: JsonRpcRequestFacts,
): CodecResponseDecode {
  const read = classifyJsonRpcReply(res, req)
  const body =
    res.json === undefined
      ? read
      : reconcileRpcReplyIds(req.calls, httpRpcReplyItems(res.json), read)
  if (body.outcome === 'ok' || outcomeFromHttpStatus(res.status) !== 'ok') return body
  return rpcStreamServesBeside(readRpcEventStream(res, req))
    ? { ...body, hasSubstantiveData: true }
    : body
}

function classifyJsonRpcReply(
  res: ProtocolResponseView,
  req: JsonRpcRequestFacts,
): CodecResponseDecode {
  const base = outcomeFromHttpStatus(res.status)
  const redirect = authRedirectDecode(res)
  if (redirect) return redirect
  const ceiling = hostCeilingDecode(res)
  if (ceiling) return ceiling
  const notificationsOnly = req.calls.length > 0 && req.calls.every(c => c.rpcIdKey === '')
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
  return { ...toCodecDecode(foldRpcReply(items, rpcBatchRefused(req))), dataPayload: res.json }
}

const toCodecDecode = (o: WsMemberOutcome): TargetResponseDecode => ({
  ...o.envelope,
  hasSubstantiveData: o.substantive,
})

type WsTypeKey = (typeof WS_TYPE_KEYS)[number]
/** Every routing member a frame spells as a type token, in {@link WS_TYPE_KEYS} order; the first one names its op. */
function frameTypes(frame: Record<string, unknown>): readonly (readonly [WsTypeKey, string])[] {
  return WS_TYPE_KEYS.flatMap(k => {
    const v = frame[k]
    return typeof v === 'string' && METHOD_RE.test(v.trim()) ? [[k, v.trim()] as const] : []
  })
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
): { opId: WireOpId; args: readonly unknown[]; repeatsKey: boolean } | null {
  const p = typeof text === 'string' ? socketIoEventFrame(text.trim()) : null
  if (p === null || !METHOD_RE.test(p.event)) return null
  return {
    opId: wireOpId.socketIo(p.namespace === '/' ? null : p.namespace, p.event),
    args: p.args,
    repeatsKey: p.repeatsKey,
  }
}

/** GraphQL-over-WS `subscribe` / `start` frame -> `msg:<type>|gql:<op>` (`|` is no type char) with variables as args; `null` when not GraphQL. */
function wsGraphqlOp(
  req: ProtocolRequestView,
  typed: WireOpId | null,
  payload: unknown,
): CodecRequestMatch<'ws'> | null {
  if (
    typed === null ||
    !isRecord(payload) ||
    (typeof payload.query !== 'string' && !isRecord(payload.extensions))
  )
    return null
  const gql = decodeGraphqlRequest({
    ...req,
    method: 'POST',
    query: queryPlaneOf('exact', []),
    headers: {},
    body: preParsed(payload),
  })
  if (!gql) return null
  const { args, argSlots, fidelity } = gql
  return wsMatch(wireOpId.wsGraphql(typed, gql.opId), args, argSlots, fidelity)
}

/** One WebSocket operation: never a read (a frame's effect is opaque to the codec). */
const wsMatch = (
  opId: WireOpId,
  args: Readonly<Record<string, unknown>>,
  argSlots: readonly ArgSlot[],
  fidelity: OperationFidelity = EXACT,
  framing: WsFraming = GENERIC,
): CodecRequestMatch<'ws'> => ({
  transport: 'ws',
  framing,
  fidelity,
  opId,
  isReadOperation: false,
  args,
  argSlots,
  method: 'WS',
})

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
  return first === '{' || first === '[' || first === '"' ? jsonValueOf(text) : undefined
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
export function decodeWsRequest(wire: ProtocolRequestView): CodecRequestMatch<'ws'> {
  const { req, frames, repeatsKey } = wsRequestFrames(wire)
  const subs = (frames ?? [null]).map(frame =>
    decodeWsFrame(frames === null ? req : { ...req, body: preParsed(frame) }),
  )
  const fidelity: OperationFidelity = repeatsKey
    ? { kind: 'opaque', reason: 'json_duplicate_key' }
    : (subs.find(sub => sub.fidelity.kind === 'opaque')?.fidelity ?? EXACT)
  if (subs.length === 1) return { ...subs[0]!, fidelity }
  const args: Record<string, unknown> = {}
  const argSlots: ArgSlot[] = []
  subs.forEach((sub, i) => {
    for (const [k, v] of Object.entries(sub.args)) setArg(args, `${i}.${k}`, v)
    for (const slot of sub.argSlots) argSlots.push({ ...slot, name: `${i}.${slot.name}` })
  })
  // Every JSON-RPC call frame, in order: the reply direction answers them all ({@link reconcileRpcReplyIds}).
  const rpc = subs.flatMap(sub => (sub.framing.kind === 'jsonrpc_ws' ? [sub.framing] : []))
  const typeCandidates: WsTypeCandidates = new Map(
    subs.flatMap((sub, i) =>
      [...sub.framing.typeCandidates].map(([k, op]) => [`${i}.${k}`, op] as const),
    ),
  )
  const framing: WsFraming =
    rpc.length === 0
      ? { kind: 'generic', typeCandidates }
      : {
          kind: 'jsonrpc_ws',
          typeCandidates,
          calls: rpc.flatMap(f => f.calls),
          batchIntegrity: worstBatch(rpc.map(f => f.batchIntegrity)),
        }
  const opId = wireOpId.conversation(subs.map(sub => sub.opId))
  return wsMatch(opId, args, argSlots, fidelity, framing)
}

const worstBatch = (all: readonly WsBatchIntegrity[]): WsBatchIntegrity =>
  all.find(b => b === 'refused_batch') ?? all.find(b => b === 'valid_batch') ?? 'single'

/** A WS request direction: the view (a `{ textFrames }` direction read as its joined text) and its frames (`null` = one). */
function wsRequestFrames(wire: ProtocolRequestView): {
  readonly req: ProtocolRequestView
  readonly frames: readonly unknown[] | null
  /** Some frame text repeats an object key: its decoded value is only one reading. */
  readonly repeatsKey: boolean
} {
  const json = bodyJsonOf(wire.body)
  const texts = wsTextFramesOf(json)
  const req = texts === null ? wire : { ...wire, body: wireBodyOf(joinWsFrameTexts(texts)) }
  const text = bodyTextOf(req.body)
  return {
    req,
    frames: wsFramesOf(bodyJsonOf(req.body), text),
    repeatsKey: (texts ?? (text === undefined ? [] : [text])).some(t =>
      [t, ...t.split(WS_FRAME_JOIN)].some(textRepeatsJsonKey),
    ),
  }
}

/**
 * Argument-decode verdict of a WS request's JSON-RPC call frames, each read exactly as the same body over HTTP
 * ({@link jsonRpcArgsDecodable}); true when no frame is a JSON-RPC call.
 */
export function wsJsonRpcArgsDecodable(wire: ProtocolRequestView): boolean {
  const { req, frames } = wsRequestFrames(wire)
  return (frames ?? [bodyJsonOf(req.body)]).every(frame => {
    const view = { ...req, body: preParsed(frame) }
    return decodeJsonRpcRequest(view) === null || jsonRpcArgsDecodable(frame)
  })
}

/**
 * One WebSocket frame -> distinct non-read sub-operation: `msg:jsonrpc:<method>`, `msg:subscribe|gql:<op>`, Socket.IO
 * `msg:<evt>`, else `msg:<type>` (`msg:handshake` for an empty upgrade body, `msg:unknown` for opaque frames). The
 * frame's type op and arg source come from the one reducer ({@link decodeWsFrameOutcome}).
 */
function decodeWsFrame(req: ProtocolRequestView): CodecRequestMatch<'ws'> {
  const frame = bodyJsonOf(req.body)
  const reduced = decodeWsFrameOutcome(frame)
  const gql = reduced.kind === 'record' ? wsGraphqlOp(req, reduced.opId, reduced.payload) : null
  const candidates = new Map<string, string>(reduced.kind === 'record' ? reduced.typeOps : [])
  // The GraphQL operation refines the member that names the frame's op: two subscriptions never meet on `subscribe`.
  const [named] = candidates.keys()
  if (gql && named !== undefined) candidates.set(named, gql.opId)
  // JSON-RPC framing names the call whatever routing member rides beside it; that member stays a veto candidate.
  const rpc = decodeJsonRpcRequest(req)
  if (rpc) {
    const opId = wireOpId.inWs(rpc.opId as WireOpId)
    const fidelity = gql?.fidelity.kind === 'opaque' ? gql.fidelity : rpc.fidelity
    return wsMatch(opId, rpc.args, rpc.argSlots, fidelity, {
      kind: 'jsonrpc_ws',
      typeCandidates: candidates.set('jsonrpc', opId),
      calls: rpc.calls,
      batchIntegrity: !rpc.isBatch
        ? 'single'
        : rpcBatchRefused(rpc)
          ? 'refused_batch'
          : 'valid_batch',
    })
  }
  const framing: WsFraming = { kind: 'generic', typeCandidates: candidates }
  if (gql) return { ...gql, framing }
  const args: Record<string, unknown> = {}
  const argSlots: ArgSlot[] = []
  const sio = frame === undefined ? socketIoEvent(bodyTextOf(req.body)) : null
  if (sio) {
    const [first] = sio.args
    if (sio.args.length === 1 && isRecord(first)) {
      assignArgs(args, first)
      argSlots.push(...slotsFromRecord(first, 'body'))
    } else argSlots.push(...paramSlots(sio.args, '$', args))
    const fidelity: OperationFidelity = sio.repeatsKey
      ? { kind: 'opaque', reason: 'json_duplicate_key' }
      : EXACT
    return wsMatch(sio.opId, args, argSlots, fidelity)
  }
  if (reduced.kind === 'record') {
    assignArgs(args, reduced.argSource)
    argSlots.push(...slotsFromRecord(reduced.argSource, 'body'))
  } else if (Array.isArray(frame)) argSlots.push(...wsArrayFrameArgs(frame, args))
  if (reduced.opId !== null) return wsMatch(reduced.opId, args, argSlots, EXACT, framing)
  return (bodyTextOf(req.body) ?? '').trim() === '' && frame === undefined
    ? wsMatch(wireOpId.handshake, args, argSlots)
    : wsMatch(wireOpId.unknown, args, argSlots, { kind: 'opaque', reason: 'ws_unknown_frame' })
}

/**
 * Classify a WebSocket reply (single frame, multi-frame envelope, or a rejected handshake), fail-closed, against its
 * request framing (`generic` for a frameless handshake). A request carrying a JSON-RPC batch reads every array reply frame as
 * that batch's reply ({@link foldRpcReply}, exactly as over HTTP), and a refused batch (`+invalid` / `+overflow`, in a
 * conversation too) fails the whole reply closed, and reply ids reconcile against the request's JSON-RPC call ids
 * ({@link reconcileRpcReplyIds}), so a WS call / batch never reads `ok` where the same exchange over HTTP is `error`.
 */
export function decodeWsResponse(
  wire: ProtocolResponseView,
  framing: WsFraming,
): TargetResponseDecode {
  const texts = wsTextFramesOf(wire.json)
  const joined = texts === null ? null : joinWsFrameTexts(texts)
  const res = joined === null ? wire : { ...wire, bodyText: joined, json: jsonValueOf(joined) }
  const frames = wsFramesOf(res.json, res.bodyText)
  const body = classifyWsReply(res, framing, frames)
  if (framing.kind !== 'jsonrpc_ws') return body
  const replyFrames = frames ?? (res.json === undefined ? [] : [res.json])
  const reply = wsRpcReplyItems(replyFrames)
  const unread = res.json === undefined ? textRpcItems(texts ?? [res.bodyText ?? '']) : []
  const read = reconcileRpcReplyIds(framing.calls, reply, body)
  return read.outcome !== 'ok' &&
    outcomeFromHttpStatus(res.status) === 'ok' &&
    servesRpcCall(framing.calls, [...reply.items, ...unread])
    ? { ...read, hasSubstantiveData: true }
    : read
}

/**
 * R3-05 (veto polarity only): the reply items of a window that has no one JSON value, frame text by frame text (a joined
 * body line by line), in every JSON reading. One text frame (a keepalive) leaves such a window without a frame array.
 */
function textRpcItems(texts: readonly string[]): readonly unknown[] {
  const readings = (text: string): readonly unknown[] => jsonReadingsOf(wireBodyOf(text))
  const frames = texts.flatMap(text => {
    const whole = readings(text)
    return whole.length > 0 ? whole : text.split(WS_FRAME_JOIN).flatMap(readings)
  })
  return wsRpcReplyItems(frames).items
}

/**
 * R3-05: some reply item answers one of the request's calls by id with data. An unrelated frame of the same window (a
 * broadcast, another channel's error) may fail the whole reading, never hide that the call was served.
 */
function servesRpcCall(calls: readonly JsonRpcDecodedCall[], items: readonly unknown[]): boolean {
  const asked = new Set(calls.flatMap(c => (c.rpcIdKey === '' ? [] : [c.rpcIdKey])))
  return items.some(item => asked.has(rpcIdKey(item)) && decodeWsFrameOutcome(item).substantive)
}

/** Every frame one direction of a window holds, batch members apart, by its JSON value and by its frame texts. */
function wsWindowFrames({
  json,
  bodyText,
}: Pick<ProtocolResponseView, 'json' | 'bodyText'>): readonly unknown[] {
  const frames = wsFramesOf(json, bodyText) ?? (json === undefined ? [] : [json])
  const texts = wsTextFramesOf(json) ?? [bodyText ?? '']
  // A text with no JSON reading (whole, then line by line) stays its own frame.
  const readings = (text: string): readonly unknown[] => jsonReadingsOf(wireBodyOf(text))
  const textValues = texts
    .flatMap(text => (readings(text).length > 0 ? [text] : text.split(WS_FRAME_JOIN)))
    .flatMap(text => (readings(text).length > 0 ? readings(text) : [text]))
    .flatMap(value => (isWsFramesEnvelope(value) ? value.frames : [value]))
  return [...frames, ...textValues].flat()
}

/** One WebSocket exchange as the public-route veto reads it: its call frames and every JSON view of its reply. */
interface WsRpcExchange {
  readonly framing: WsFraming
  readonly request: WireBodyReading
  readonly replies: readonly ProtocolResponseView[]
}

/**
 * recall-886374b60c: the calls (their whole frame but its id, so another argument is another call) whose every copy in
 * the window gets a reply `answers` accepts, mapped to their ids. A call without an id, one that shares its id, and one no
 * item answers are left out.
 */
function rpcCallsAnswered(
  { framing, request, replies }: WsRpcExchange,
  answers: (item: unknown) => boolean,
): ReadonlyMap<string, readonly string[]> {
  if (framing.kind !== 'jsonrpc_ws') return new Map()
  const sent = sentFrames(request)
  const items = wsRpcReplyItems(replies.flatMap(wsWindowFrames)).items
  const idsByCall = new Map<string, string[]>()
  for (const { rpcIdKey: id } of framing.calls) {
    const texts = new Set(sent.filter(f => rpcIdKey(f) === id).map(callText))
    for (const text of texts) idsByCall.set(text, [...(idsByCall.get(text) ?? []), id])
  }
  const isAnswered = (id: string): boolean => {
    const own = items.filter(item => rpcIdKey(item) === id)
    const isSole = framing.calls.filter(c => c.rpcIdKey === id).length === 1
    return id !== '' && isSole && own.length > 0 && own.every(answers)
  }
  return new Map([...idsByCall].filter(([, ids]) => ids.every(isAnswered)))
}

const sentFrames = (request: WireBodyReading): readonly unknown[] =>
  wsWindowFrames({ json: bodyJsonOf(request), bodyText: bodyTextOf(request) })

/** One call frame without its id, key order aside. */
function callText(frame: unknown): string {
  if (!isRecord(frame)) return sortedKeyJsonText(frame)
  const { id: _id, ...call } = frame
  return sortedKeyJsonText(call)
}

/** What a probe's window holds beside an anonymous one of the same conversation, call by call. */
export interface WsRefusedCallSplit {
  /** The probe's replies to the calls it was served and the anonymous caller was refused (never empty). */
  readonly refused: readonly unknown[]
  /** Every other frame of the probe's window, and every frame the anonymous caller got. */
  readonly others: readonly unknown[]
}

/**
 * recall-886374b60c: splits off the JSON-RPC calls the probe was served and the anonymous caller was refused (a typed
 * refusal of the same call, under its own id, in every reading); `null` when there is none. An earlier frame may select
 * the object a later call reads, so both callers must have sent the same frames in order. A refused call alone makes
 * nothing private: the caller must show that the claim rests on `refused` and on nothing in `others`.
 */
export function wsRefusedCallSplit(
  anon: WsRpcExchange,
  probe: WsRpcExchange,
  isTypedRefusal: (error: unknown) => boolean,
): WsRefusedCallSplit | null {
  const [anonSent, probeSent] = [anon, probe].map(x => sentFrames(x.request).map(callText))
  if (JSON.stringify(anonSent) !== JSON.stringify(probeSent)) return null
  const refusedCalls = rpcCallsAnswered(
    anon,
    item =>
      isRecord(item) &&
      decodeWsFrameOutcome(item).envelope.outcome !== 'ok' &&
      isTypedRefusal(item.error),
  )
  const served = rpcCallsAnswered(probe, item => decodeWsFrameOutcome(item).substantive)
  const ids = new Set([...served].flatMap(([call, own]) => (refusedCalls.has(call) ? own : [])))
  if (ids.size === 0) return null
  const frames = probe.replies.flatMap(wsWindowFrames)
  const isRefused = (f: unknown): boolean =>
    isRecord(f) && rpcFraming(f) === 'reply' && ids.has(rpcIdKey(f))
  const refused = frames.filter(isRefused)
  return refused.length === 0
    ? null
    : {
        refused: refused.map(withoutRpcFraming),
        others: [...frames.filter(f => !isRefused(f)), ...anon.replies.flatMap(wsWindowFrames)].map(
          withoutRpcFraming,
        ),
      }
}

/** A reply without its `jsonrpc` / `id` framing, which echoes the request and discloses nothing. */
function withoutRpcFraming(frame: unknown): unknown {
  if (!isRecord(frame) || rpcFraming(frame) !== 'reply') return frame
  const { jsonrpc: _version, id: _id, ...said } = frame
  return said
}

function classifyWsReply(
  res: ProtocolResponseView,
  framing: WsFraming,
  frames: readonly unknown[] | null,
): TargetResponseDecode {
  const preamble = httpPreamble(res)
  if (preamble) return preamble
  const rpc = framing.kind === 'jsonrpc_ws' ? framing : null
  const refusal = rpc?.batchIntegrity === 'refused_batch' ? [UNRECOGNIZED_RPC_MEMBER] : []
  const rpcBatch = rpc !== null && rpc.batchIntegrity !== 'single'
  const frameOutcome = (frame: unknown): WsMemberOutcome =>
    rpcBatch && Array.isArray(frame) ? foldRpcReply(frame, false) : decodeWsFrameOutcome(frame)
  // A multi-frame reply folds every frame's reduction: a refused subscription `error` frame after an `ack` is never `ok`.
  // A JSON-RPC batch keeps any served item as (veto) substance, exactly as the HTTP reply fold does.
  const substance = rpcBatch ? 'any_member' : 'ok_fold'
  if (frames !== null) {
    const fold = foldWsMemberOutcomes([...frames.map(frameOutcome), ...refusal], substance)
    return { ...toCodecDecode(fold), dataPayload: res.json ?? { frames } }
  }
  if (res.status === 101 && res.json === undefined && !res.bodyText)
    return { outcome: refusal.length > 0 ? 'error' : 'ok', hasSubstantiveData: false }
  const fold = foldWsMemberOutcomes([frameOutcome(res.json), ...refusal], substance)
  const one = toCodecDecode(fold)
  return one.outcome === 'ok' ? { ...one, dataPayload: res.json } : one
}

/**
 * Failure a frame type token spells: an auth-denial table key (`SESSION_EXPIRED`, `error:unauthorized`) is `denied`; a
 * generic failure token (`subscribe_failed`) is its code-table outcome or `error`; `null` when it spells neither.
 */
function typeTokenFailure(type: string): TargetOutcome | null {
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
      /** Every routing member's op id ({@link frameTypes}); the first one is `opId`. */
      readonly typeOps: readonly (readonly [WsTypeKey, WireOpId])[]
      readonly payload: unknown
      readonly argSource: Readonly<Record<string, unknown>>
    })

const OPAQUE_FRAME: WsFrameOutcome = Object.freeze({
  kind: 'opaque',
  envelope: Object.freeze({ outcome: 'error' }),
  substantive: false,
  opId: null,
})
const OK_ENVELOPE: OutcomeFacts = Object.freeze({ outcome: 'ok' })
const UNANSWERED_ENVELOPE: OutcomeFacts = Object.freeze({ outcome: 'error' })
const WS_TYPE_KEY_SET: ReadonlySet<string> = new Set(WS_TYPE_KEYS)
/** An untyped-payload frame's args: all but the member that names its op, so a second routing member is never lost. */
const withoutNamingKey = (
  frame: Record<string, unknown>,
  naming: WsTypeKey | undefined,
): Record<string, unknown> =>
  Object.fromEntries(Object.entries(frame).filter(([k]) => k !== naming))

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
  const types = frameTypes(frame)
  const [namingKey, type = null] = types[0] ?? []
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
    typeOps: types.map(([k, t]) => [k, wireOpId.wsTyped(t)] as const),
    payload,
    argSource: isRecord(payload)
      ? payload
      : isRecord(data)
        ? data
        : withoutNamingKey(frame, namingKey),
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
): OutcomeFacts {
  const err = frame.error
  if (rpcInvalidCode(err)) return { outcome: 'invalid' }
  const env = envelopeFailureOf(decodeErrorEnvelope(frame, 'frame'))
  if (env) return env
  // A frame type spelling an auth-denial table key (`SESSION_EXPIRED`, `error:unauthorized`) or a generic failure token
  // is an error frame; the denial kind is read off the code table, never an English rewrite of the type.
  if (typeTokenFailure(type) !== null || errorSignals(err)) {
    const errHit = Array.isArray(errSrc) ? worstErrorHit(errSrc) : classifyErrorObject(errSrc)
    if (errHit && errHit.outcome !== 'error') return hitFacts(errHit)
    return frameTypeFacts(type) ?? { outcome: 'error' }
  }
  const carrierHit = carrierErrorHit(carriers)
  return carrierHit ?? OK_ENVELOPE
}

/** Error-shaped data carrier: GraphQL `errors[]` on `next` / `data` frames, or a REST error envelope. */
function carrierErrorHit(carriers: readonly unknown[]): OutcomeFacts | null {
  for (const p of carriers) {
    if (isRecord(p) && Array.isArray(p.errors) && p.errors.length > 0)
      return hitFacts(worstErrorHit(p.errors))
    const env = classifyErrorEnvelope(p)
    if (env) return hitFacts(env)
  }
  return null
}
