/**
 * V10-P1 JSON-RPC 2.0 + WebSocket JSON-frame codec — gives Python / Go / Rust / Ruby JSON-RPC and WS
 * backends first-class operation keys: `POST /rpc#jsonrpc:<method>` (batches as
 * `jsonrpc:batch:<ordered methods>`) and `WS /ws#msg:<type|event|action|op>`.
 *
 * Response classification: JSON-RPC `error` objects map by structured code / message (`-32600`,
 * `-32602`, `-32700`, `-32601` -> `invalid`, server-defined auth codes -> `denied`); WS error frames
 * map by code / type / message. Fail-closed: a 2xx body without a `result` or a recognizable frame is
 * `error`, never `ok`. Pure, synchronous, zero I/O.
 */
import type {
  ArgSlot,
  CodecRequestMatch,
  CodecResponseDecode,
  ProtocolRequestView,
  ProtocolResponseView,
  SemanticOutcome,
} from '../operation-types.ts'
import { decodeGraphqlRequest } from './graphql.ts'
import {
  assignArgs,
  classifyErrorEnvelope,
  classifyErrorObject,
  codeOutcomeOfSegments,
  GENERIC_FAILURE_TOKEN_RE,
  headerCI,
  isAuthRedirect,
  isRecord,
  isSubstantive,
  outcomeFromHttpStatus,
  parseJsonLoose,
  setArg,
  slotsFromRecord,
  valueTypeOf,
  worstErrorHit,
  worstOutcome,
} from './rest.ts'
import { decodeWsArrayReplyFrame, wsArrayFrameArgs } from './ws-array-frame.ts'
import { wsFrameEnvelopeFailure } from './ws-frame-outcome.ts'

const MAX_BATCH = 32
const METHOD_RE = /^[A-Za-z_][\w.:/-]{0,127}$/
/** Declared JSON-RPC media type (`application/json-rpc`, parameters ignored). */
const JSON_RPC_MEDIA_TYPE = 'application/json-rpc'
const INVALID_RPC_CODES: ReadonlySet<number> = new Set([-32600, -32601, -32602, -32700])
const WS_TYPE_KEYS = ['type', 'event', 'action', 'op'] as const
/** Socket.IO v4 EVENT packet: Engine.IO `4` + Socket.IO `2`, optional `/namespace,` and ack id, then a JSON array. */
const SOCKET_IO_EVENT_RE = /^42(?:(\/[^,[]{0,64}),)?\d{0,16}(\[[\s\S]*\])$/
const OVERFLOW_MARKER = '+overflow'
const camelToSnake = (t: string): string => t.replace(/([a-z\d])([A-Z])/g, '$1_$2')

/** Stable JSON-RPC id key for batch correlation (`''` = notification, i.e. no `id` member). */
export function rpcIdKey(v: unknown): string {
  return isRecord(v) && 'id' in v ? JSON.stringify(v.id ?? null) : ''
}

interface RpcCall {
  readonly method: string
  readonly params: unknown
}

/** The request declares the JSON-RPC media type (`Content-Type: application/json-rpc`). */
function declaresJsonRpc(req: ProtocolRequestView): boolean {
  const ct = headerCI(req.headers, 'content-type')
  return (ct.split(';', 1)[0] ?? '').trim().toLowerCase() === JSON_RPC_MEDIA_TYPE
}

/**
 * One JSON-RPC call, only under explicit protocol framing: the member `jsonrpc: "2.0"`, or (declared
 * `application/json-rpc` media type) a JSON-RPC 1.0 `{ method, params, id }` call. A REST body that merely carries
 * `id` / `method` members (`PUT /api/webhooks/42 {"id":42,"method":"get"}`) is never JSON-RPC.
 */
function asRpcCall(v: unknown, declared: boolean): RpcCall | null {
  if (!isRecord(v) || typeof v.method !== 'string' || !METHOD_RE.test(v.method)) return null
  if (v.jsonrpc !== '2.0' && !(declared && 'id' in v && 'params' in v)) return null
  return { method: v.method, params: v.params }
}

function paramSlots(params: unknown, prefix: string, args: Record<string, unknown>): ArgSlot[] {
  if (isRecord(params)) {
    for (const [k, v] of Object.entries(params)) setArg(args, `${prefix}${k}`, v)
    return slotsFromRecord(params, 'body', prefix)
  }
  if (!Array.isArray(params)) return []
  return params.slice(0, MAX_BATCH).map((v, i) => {
    setArg(args, `${prefix}${i}`, v)
    return { name: `${prefix}${i}`, location: 'body' as const, valueType: valueTypeOf(v) }
  })
}

/**
 * True when a JSON-RPC body carries more calls (batch) or positional params (any call) than the decoder keeps: the decoded
 * args are then a truncated prefix, so argument metadata must fail closed instead of reading it as the full call.
 */
export function jsonRpcArgsOverflow(bodyJson: unknown): boolean {
  const calls = Array.isArray(bodyJson) ? bodyJson : [bodyJson]
  return (
    calls.length > MAX_BATCH ||
    calls.some(c => isRecord(c) && Array.isArray(c.params) && c.params.length > MAX_BATCH)
  )
}

/**
 * Decode a JSON-RPC 2.0 request (single or batch); `null` when the body is not explicitly JSON-RPC framed. Never a read:
 * a body-carried procedure is opaque — neither its NAME nor a replay-safe HTTP method (`GET` + body) makes it a
 * readback. A batch over MAX_BATCH carries an overflow marker instead of silently dropping the tail calls.
 */
export function decodeJsonRpcRequest(req: ProtocolRequestView): CodecRequestMatch | null {
  const isBatch = Array.isArray(req.bodyJson)
  const all = isBatch ? (req.bodyJson as unknown[]) : [req.bodyJson]
  const overflow = all.length > MAX_BATCH
  const raw = all.slice(0, MAX_BATCH)
  const declared = declaresJsonRpc(req)
  const calls = raw.map(v => asRpcCall(v, declared))
  if (calls.length === 0 || calls.some(c => c === null)) return null
  const args: Record<string, unknown> = {}
  const argSlots = (calls as RpcCall[]).flatMap((c, i) =>
    paramSlots(c.params, isBatch ? `${i}.` : '', args),
  )
  const methods = (calls as RpcCall[]).map(c => c.method)
  const subOperations = methods.map(m => `jsonrpc:${m}`)
  const batchId = `jsonrpc:batch:${methods.join(',')}${overflow ? `,${OVERFLOW_MARKER}:${all.length}` : ''}`
  return {
    // Position-preserving batch opId so slot swaps never collide on operationKey.
    opId: isBatch ? batchId : subOperations[0]!,
    isReadOperation: false,
    ...(isBatch ? { isBatch: true, subOperations } : {}),
    args,
    argSlots,
    rpcIds: raw.map(rpcIdKey),
  }
}

function decodeRpcOne(item: unknown): {
  outcome: SemanticOutcome
  reason?: string
  substantive: boolean
} {
  if (!isRecord(item))
    return { outcome: 'error', reason: 'unrecognized_envelope', substantive: false }
  if (item.error !== undefined && item.error !== null) {
    const err = item.error
    const code = isRecord(err) ? err.code : undefined
    if (typeof code === 'number' && INVALID_RPC_CODES.has(code))
      return { outcome: 'invalid', reason: `rpc_${code}`, substantive: false }
    const hit = classifyErrorObject(err)
    return hit
      ? { outcome: hit.outcome, reason: hit.reason, substantive: false }
      : { outcome: 'error', reason: 'rpc_error', substantive: false }
  }
  if ('result' in item) return { outcome: 'ok', substantive: isSubstantive(item.result) }
  return { outcome: 'error', reason: 'unrecognized_envelope', substantive: false }
}

/** 3xx to a login / IdP page -> `denied` (`auth_redirect`); `null` for every other status. */
function authRedirectDecode(res: ProtocolResponseView): CodecResponseDecode | null {
  if (res.status < 300 || res.status >= 400 || !isAuthRedirect(headerCI(res.headers, 'location')))
    return null
  return { outcome: 'denied', denialReason: 'auth_redirect', hasSubstantiveData: false }
}

/** Request facts the JSON-RPC response classifier needs (all-notification batches, batch overflow). */
export interface JsonRpcRequestFacts {
  readonly opId?: string
  readonly rpcIds?: readonly string[]
}

/** Classify a JSON-RPC response (single or batch), fail-closed on bodies without `result`. */
export function decodeJsonRpcResponse(
  res: ProtocolResponseView,
  req: JsonRpcRequestFacts = {},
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
  if (base === 'denied' || res.json === undefined) {
    return {
      outcome: base === 'ok' ? 'error' : base,
      ...(base === 'denied' ? { denialReason: `http_${res.status}` } : {}),
      hasSubstantiveData: false,
    }
  }
  const items = Array.isArray(res.json) ? res.json.slice(0, MAX_BATCH) : [res.json]
  const decoded = items.map(decodeRpcOne)
  const overflow =
    (Array.isArray(res.json) && res.json.length > MAX_BATCH) ||
    (req.opId ?? '').includes(`,${OVERFLOW_MARKER}:`)
  const outcome = worstOutcome([
    ...decoded.map(d => d.outcome),
    ...(overflow ? ['error' as const] : []),
  ])
  const reason = decoded.find(d => d.outcome === outcome)?.reason
  return {
    outcome,
    ...(outcome === 'denied' ? { denialReason: reason ?? 'rpc_error' } : {}),
    hasSubstantiveData: decoded.some(d => d.substantive),
    dataPayload: res.json,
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
 * Socket.IO `42[/ns,][ack]["evt", ...args]` -> `{ event, args }` (`/ns:evt`); `null` for any other text. The namespace
 * escapes `\` and `:` (QA lossy-identity-keys), so its first bare `:` ends it: `42/a:b,["c"]` (`/a\:b:c`) never aliases
 * `42/a,["b:c"]` (`/a:b:c`). An event always starts with a letter or `_` (`METHOD_RE`), never a namespace's `/`.
 */
function socketIoEvent(text: string | undefined): { event: string; args: unknown[] } | null {
  const m = typeof text === 'string' ? SOCKET_IO_EVENT_RE.exec(text.trim()) : null
  if (!m) return null
  let arr: unknown
  try {
    arr = JSON.parse(m[2]!)
  } catch {
    return null
  }
  if (!Array.isArray(arr) || typeof arr[0] !== 'string' || !METHOD_RE.test(arr[0])) return null
  const ns = m[1] && m[1] !== '/' ? `${m[1].replaceAll('\\', '\\\\').replaceAll(':', '\\:')}:` : ''
  return { event: `${ns}${arr[0]}`, args: arr.slice(1) }
}

/** GraphQL-over-WS `subscribe` / `start` frame -> `msg:<type>|gql:<op>` (`|` is no type char) with variables as args; `null` when not GraphQL. */
function wsGraphqlOp(
  req: ProtocolRequestView,
  type: string | null,
  frame: Record<string, unknown>,
): CodecRequestMatch | null {
  const payload = frame.payload
  if (
    type === null ||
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
    ? { ...gql, opId: `msg:${type}|${gql.opId}`, isReadOperation: false, method: 'WS' }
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

const isWsFramesEnvelope = (v: unknown): v is WsFramesEnvelope =>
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

/** Escape a frame opId for the multi-frame join: batch / GraphQL opIds carry `,` themselves. */
const escFrameOpId = (opId: string): string => opId.replaceAll('\\', '\\\\').replaceAll(',', '\\,')

/**
 * WebSocket conversation -> non-read operation. A multi-frame conversation decodes EVERY frame on its own and keeps
 * each real sub-operation in order (`msg:[msg:connection_init,msg:subscribe|gql:<op>]`), its args prefixed by frame
 * index. `msg:[` is no single-frame opId and every `,` inside a frame opId is escaped, so a single JSON-RPC batch frame
 * (`[a, "msg:b"]`) never aliases the conversation `[[a], {type:"b"}]`, nor one frame split differently another.
 */
export function decodeWsRequest(wire: ProtocolRequestView): CodecRequestMatch {
  const joined = joinedTextFrames(wire.bodyJson)
  const req =
    joined === null ? wire : { ...wire, bodyText: joined, bodyJson: parseJsonLoose(joined) }
  const frames = wsFramesOf(req.bodyJson, req.bodyText)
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
  return {
    opId: `msg:[${subs.map(sub => escFrameOpId(sub.opId)).join(',')}]`,
    isReadOperation: false,
    args,
    argSlots,
    method: 'WS',
  }
}

/**
 * One WebSocket frame -> distinct non-read sub-operation: `msg:jsonrpc:<method>`, `msg:subscribe|gql:<op>`, Socket.IO
 * `msg:<evt>`, else `msg:<type>` (`msg:handshake` for an empty upgrade body, `msg:unknown` for opaque frames).
 */
function decodeWsFrame(req: ProtocolRequestView): CodecRequestMatch {
  const frame = req.bodyJson
  const type = frameType(frame)
  const rpc = type === null ? decodeJsonRpcRequest(req) : null
  if (rpc) return { ...rpc, opId: `msg:${rpc.opId}`, isReadOperation: false, method: 'WS' }
  const gql = isRecord(frame) ? wsGraphqlOp(req, type, frame) : null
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
    return { opId: `msg:${sio.event}`, isReadOperation: false, args, argSlots, method: 'WS' }
  }
  if (isRecord(frame)) {
    const payload = isRecord(frame.payload)
      ? frame.payload
      : isRecord(frame.data)
        ? frame.data
        : undefined
    const src =
      payload ??
      Object.fromEntries(
        Object.entries(frame).filter(([k]) => !(WS_TYPE_KEYS as readonly string[]).includes(k)),
      )
    assignArgs(args, src)
    argSlots.push(...slotsFromRecord(src, 'body'))
  } else if (Array.isArray(frame)) argSlots.push(...wsArrayFrameArgs(frame, args))
  const opId =
    type !== null
      ? `msg:${type}`
      : (req.bodyText ?? '').trim() === '' && frame === undefined
        ? 'msg:handshake'
        : 'msg:unknown'
  return { opId, isReadOperation: false, args, argSlots, method: 'WS' }
}

/** Error-shaped WS payload: GraphQL `payload.errors[]` on `next` / `data` frames, or a REST error envelope on payload/data. */
function payloadErrorHit(frame: Record<string, unknown>): ReturnType<typeof worstErrorHit> | null {
  for (const p of [frame.payload, frame.data]) {
    if (isRecord(p) && Array.isArray(p.errors) && p.errors.length > 0)
      return worstErrorHit(p.errors)
    const env = classifyErrorEnvelope(p)
    if (env) return env
  }
  return null
}

/** Classify a WebSocket reply (single frame, multi-frame envelope, or a rejected handshake), fail-closed. */
export function decodeWsResponse(wire: ProtocolResponseView): CodecResponseDecode {
  const joined = joinedTextFrames(wire.json)
  const res = joined === null ? wire : { ...wire, bodyText: joined, json: parseJsonLoose(joined) }
  const redirect = authRedirectDecode(res)
  if (redirect) return redirect
  if (res.status !== 101 && (res.status < 200 || res.status >= 300)) {
    const base = outcomeFromHttpStatus(res.status)
    return {
      outcome: base === 'ok' ? 'error' : base,
      ...(base === 'denied' ? { denialReason: `http_${res.status}` } : {}),
      hasSubstantiveData: false,
    }
  }
  const frames = wsFramesOf(res.json, res.bodyText)
  if (frames !== null) return decodeWsReplyFrames(frames, res.json ?? { frames })
  if (res.status === 101 && res.json === undefined && !res.bodyText)
    return { outcome: 'ok', hasSubstantiveData: false }
  return decodeWsReplyFrame(res.json)
}

/**
 * Multi-frame reply: every frame classified on its own, the worst outcome wins (a refused subscription `error` frame
 * after an `ack` is never `ok`); substantive only when an `ok` frame carries a substantive `payload` / `data` member
 * (a bare control frame such as `connection_ack` is protocol chatter, never data).
 */
function decodeWsReplyFrames(frames: readonly unknown[], payload: unknown): CodecResponseDecode {
  const decoded = frames.map(decodeWsReplyFrame)
  const outcome = worstOutcome(decoded.map(d => d.outcome))
  const reason = decoded.find(d => d.outcome === outcome)?.denialReason
  // A tuple frame's own decode already weighs only its container members (`$[i]`).
  const carriesData = (frame: unknown, d: CodecResponseDecode): boolean =>
    Array.isArray(frame)
      ? d.hasSubstantiveData
      : isRecord(frame) && isSubstantive(frame.payload ?? frame.data)
  return {
    outcome,
    ...(outcome === 'denied' ? { denialReason: reason ?? 'ws_error' } : {}),
    hasSubstantiveData: decoded.some((d, i) => d.outcome === 'ok' && carriesData(frames[i], d)),
    dataPayload: payload,
  }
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
  record: (member: Record<string, unknown>) => decodeWsReplyFrame(member),
  token: typeTokenFailure,
})

/** Classify one WebSocket reply frame (a JSON-array tuple decodes positionally), fail-closed on unrecognized frames. */
function decodeWsReplyFrame(frame: unknown): CodecResponseDecode {
  if (Array.isArray(frame)) return decodeWsArrayReplyFrame(frame, WS_TUPLE_MEMBERS)
  if (!isRecord(frame)) return { outcome: 'error', hasSubstantiveData: false }
  // A bare record reply reads as a top-level error envelope exactly as the same record as a tuple member does.
  const env = wsFrameEnvelopeFailure(frame)
  if (env) {
    return {
      outcome: env.outcome,
      ...(env.outcome === 'denied' ? { denialReason: env.denialReason ?? 'ws_error' } : {}),
      hasSubstantiveData: false,
    }
  }
  const type = frameType(frame) ?? ''
  // A frame type spelling an auth-denial table key (`SESSION_EXPIRED`, `error:unauthorized`) or a generic failure token
  // is an error frame; the denial kind is read off the code table, never an English rewrite of the type.
  const typeOutcome = codeOutcomeOfSegments(type)
  const errLike =
    typeTokenFailure(type) !== null ||
    (frame.error !== undefined && frame.error !== null && frame.error !== false)
  if (errLike) {
    const errSrc = frame.error ?? frame.payload ?? frame
    const errHit = Array.isArray(errSrc) ? worstErrorHit(errSrc) : classifyErrorObject(errSrc)
    const hit =
      (errHit && errHit.outcome !== 'error' ? errHit : null) ??
      (typeOutcome ? { outcome: typeOutcome, reason: type } : null)
    const outcome = hit?.outcome ?? 'error'
    return {
      outcome,
      ...(outcome === 'denied' ? { denialReason: hit?.reason ?? 'ws_error' } : {}),
      hasSubstantiveData: false,
    }
  }
  const payloadHit = payloadErrorHit(frame)
  if (payloadHit) {
    const { outcome, reason } = payloadHit
    return {
      outcome,
      ...(outcome === 'denied' ? { denialReason: reason ?? 'ws_error' } : {}),
      hasSubstantiveData: false,
    }
  }
  return {
    outcome: 'ok',
    hasSubstantiveData: isSubstantive(frame.payload ?? frame.data ?? frame),
    dataPayload: frame,
  }
}
