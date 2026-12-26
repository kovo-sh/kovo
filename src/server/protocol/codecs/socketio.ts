/**
 * R3-05 Socket.IO / Engine.IO codec — gives Socket.IO backends (HTTP long-polling and WebSocket transports, Engine.IO
 * protocol v3 and v4) first-class operation keys instead of collapsing every exchange onto `POST /socket.io/`:
 *
 *   `socketio:EVENT /socket.io#ns:<namespace>|event:<eventName>`   (`42[/ns,][ack]["evt", ...args]`)
 *   `socketio:CONNECT /socket.io#ns:<namespace>|connect`            (`40[/ns,][{auth}]`)
 *   `socketio:ENGINE /socket.io#engineio:<handshake|poll|...>`       (Engine.IO-level transport traffic)
 *
 * Every WebSocket frame is exactly one Engine.IO packet: a recorded conversation decodes frame by frame (the recorder's
 * `{ textFrames }` envelope, else its newline-joined body), so each namespace / event keeps its own key and a
 * `CONNECT_ERROR` frame anywhere in a `101` reply denies the conversation.
 *
 * Distinct namespaces and distinct events never share an operation key. Response classification is fail-closed:
 * a Socket.IO `CONNECT_ERROR` (`44`) is a protocol denial whatever the HTTP status, error-shaped ACK / event payloads
 * (`43id[{"error":...}]`, `{"ok":false}`, the protocol-reserved `error` / `connect_error` events) are never `ok`, and
 * malformed or oversized framing decodes as `error`. Non-error EVENT / ACK payloads project their structured JSON.
 *
 * Wire / protocol syntax parsing only: no authorization vocabulary, no app names. Defensive QA framing; pure,
 * synchronous, zero I/O, static regexes only, every loop bounded by a packet / character cap.
 */
import type {
  ArgSlot,
  CodecRequestMatch,
  CodecResponseDecode,
  OperationFidelity,
  OutcomeFacts,
  ProtocolRequestView,
  ProtocolResponseView,
} from '../operation-types.ts'
import { headerCI } from '../../core/http/header-read.ts'
import {
  classifyErrorObject,
  foldItems,
  hitFacts,
  httpPreamble,
  isNonEmpty,
  isRecord,
  type ItemRead,
  TRANSPORT_DENIAL,
} from '../wire-error.ts'
import { bodyJsonOf, bodyTextOf, queryValueOf } from '../wire-payload.ts'
import {
  classifyErrorEnvelope,
  decodeRestResponse,
  isSubstantive,
  setArg,
  slotsFromRecord,
  valueTypeOf,
} from './rest.ts'
import { splitWsFrameText, wsTextFramesOf } from './ws.ts'
import { parseSocketIoPacket, readDigits, type SocketIoPacket } from './socketio-packet.ts'

/** Engine.IO protocol revisions this codec frames (`EIO=3` length-prefixed polling, `EIO=4` record-separated polling). */
const ENGINE_IO_VERSIONS: ReadonlySet<string> = new Set(['3', '4'])
const ENGINE_IO_TRANSPORTS: ReadonlySet<string> = new Set(['polling', 'websocket'])
/** Default Socket.IO mount segment (used only for WebSocket frames recorded without their `EIO` query). */
const SOCKET_IO_SEGMENT = 'socket.io'
// Wire-grammar DoS bounds: an oversized payload decodes as `engineio:oversized` (event args are bounded by it alone), a digit
// run past its bound as `engineio:malformed`, and a packet-count overflow carries an explicit `+overflow` opId marker.
const MAX_PAYLOAD_CHARS = 262_144 // kovo-cap: physical:SOCKETIO_FRAME_DOS_GUARD
const MAX_PACKETS = 32 // kovo-cap: physical:SOCKETIO_FRAME_DOS_GUARD
const MAX_V3_LENGTH_DIGITS = 9 // kovo-cap: physical:SOCKETIO_FRAME_DOS_GUARD
const RECORD_SEPARATOR = '\x1e'
const OVERFLOW_MARKER = '+overflow'
const MAX_EVENT_NAME_CHARS = 128 // kovo-cap: physical:SOCKETIO_FRAME_DOS_GUARD
const SAFE_EVENT_RE = /^[\w.:/@$-]{1,128}$/
const V3_FRAMING_RE = /^\d{1,9}:/
/** Event names the Socket.IO client API reserves for error delivery (protocol grammar, not app vocabulary). */
const RESERVED_ERROR_EVENTS: ReadonlySet<string> = new Set(['error', 'connect_error'])
type EnginePacketType =
  | 'open'
  | 'close'
  | 'ping'
  | 'pong'
  | 'message'
  | 'upgrade'
  | 'noop'
  | 'binary'
const ENGINE_TYPES: Readonly<Record<string, EnginePacketType>> = Object.freeze({
  0: 'open',
  1: 'close',
  2: 'ping',
  3: 'pong',
  4: 'message',
  5: 'upgrade',
  6: 'noop',
  b: 'binary',
})

type EnginePacket =
  | { readonly type: Exclude<EnginePacketType, 'message'> }
  | { readonly type: 'message'; readonly socket: SocketIoPacket }
type FrameDecode =
  | { readonly ok: true; readonly packets: readonly EnginePacket[]; readonly overflow: boolean }
  | { readonly ok: false; readonly oversized: boolean }
type PayloadSplit = { readonly parts: readonly string[]; readonly overflow: boolean }
/**
 * An Engine.IO payload: a polling body (`version` = request `EIO`, `undefined` on responses) or a WebSocket conversation
 * (one packet per frame, `chars` = its total frame text length).
 */
type EnginePayload =
  | { readonly transport: 'polling'; readonly text: string; readonly version: string | undefined }
  | { readonly transport: 'websocket'; readonly frames: readonly string[]; readonly chars: number }

/**
 * True for an Engine.IO exchange: `?EIO=3|4&transport=polling|websocket` (any mount path), or a WebSocket frame on the
 * `/socket.io/` mount. Engine.IO servers reject a request without `transport` (`UNKNOWN_TRANSPORT`), so an `EIO` query
 * parameter alone never makes an ordinary route an Engine.IO handshake; it keeps its own codec and query args.
 */
function isEngineIoRequest(
  req: Pick<ProtocolRequestView, 'method' | 'pathTemplate' | 'query' | 'headers'>,
): boolean {
  const EIO = queryValueOf(req.query, 'EIO'),
    transport = queryValueOf(req.query, 'transport')
  if (transport !== undefined && !ENGINE_IO_TRANSPORTS.has(transport)) return false
  if (EIO !== undefined && !ENGINE_IO_VERSIONS.has(EIO)) return false
  if (EIO !== undefined && transport !== undefined) return true
  const ws = req.method === 'WS' || headerCI(req.headers, 'upgrade').toLowerCase() === 'websocket'
  return ws && req.pathTemplate.split('/').includes(SOCKET_IO_SEGMENT)
}

/** Split an Engine.IO v3 `<len>:<packet>` polling payload (UTF-16 length units); `null` on broken framing. */
function splitV3Payload(text: string): PayloadSplit | null {
  const parts: string[] = []
  let i = 0
  while (i < text.length) {
    if (parts.length >= MAX_PACKETS) return { parts, overflow: true }
    const { digits, next } = readDigits(text, i, MAX_V3_LENGTH_DIGITS)
    const len = Number(digits)
    if (digits.length === 0 || text[next] !== ':' || len === 0 || next + 1 + len > text.length)
      return null
    parts.push(text.slice(next + 1, next + 1 + len))
    i = next + 1 + len
  }
  return { parts, overflow: false }
}

const boundedParts = (parts: readonly string[]): PayloadSplit => ({
  parts: parts.slice(0, MAX_PACKETS),
  overflow: parts.length > MAX_PACKETS,
})

/**
 * Split a payload into Engine.IO packets: polling v4 `\x1e` / v3 `<len>:` prefixes; a WebSocket frame is exactly one
 * packet. `version` is the request's `EIO` (`undefined` on responses: v3 framing is detected structurally — no v4 packet
 * can start with `<digits>:`); a request whose declared revision contradicts its framing fails closed.
 */
function splitEnginePayload(payload: EnginePayload): PayloadSplit | null {
  if (payload.transport === 'websocket') return boundedParts(payload.frames)
  const { text, version } = payload
  const v3Framed = V3_FRAMING_RE.test(text)
  if (version !== undefined && v3Framed !== (version === '3')) return null
  if (v3Framed) return splitV3Payload(text)
  return boundedParts(text.split(RECORD_SEPARATOR, MAX_PACKETS + 1))
}

/**
 * A recorded WebSocket conversation direction: the recorder's `{ textFrames }` frame array when present, else its
 * newline-joined body text (one frame per line; a frame's own newline splits into parts that must each decode).
 */
function wsPayload(frames: readonly string[] | null, text: string): EnginePayload {
  if (frames !== null)
    return { transport: 'websocket', frames, chars: frames.reduce((n, f) => n + f.length, 0) }
  return {
    transport: 'websocket',
    frames: splitWsFrameText(text, MAX_PACKETS + 1),
    chars: text.length,
  }
}

function decodeFrame(payload: EnginePayload): FrameDecode {
  const chars = payload.transport === 'websocket' ? payload.chars : payload.text.length
  if (chars > MAX_PAYLOAD_CHARS) return { ok: false, oversized: true }
  const split = splitEnginePayload(payload)
  if (!split) return { ok: false, oversized: false }
  const packets: EnginePacket[] = []
  for (const part of split.parts) {
    const type = ENGINE_TYPES[part[0] ?? '']
    if (!type) return { ok: false, oversized: false }
    if (type !== 'message') {
      packets.push({ type })
      continue
    }
    const socket = parseSocketIoPacket(part.slice(1))
    if (!socket) return { ok: false, oversized: false }
    packets.push({ type, socket })
  }
  return { ok: true, packets, overflow: split.overflow }
}

/**
 * Payload text: raw body text, a recorder's JSON-string-encoded body (an Engine.IO payload never starts with `"`), or a
 * digits-only packet (`40`, `2`) a caller pre-parsed as a JSON number (non-negative safe integers round-trip exactly).
 */
function payloadText({ body }: Pick<ProtocolRequestView, 'body'>): string {
  if (body.kind === 'json_unique' && typeof body.wire.value === 'string') return body.wire.value
  if (body.kind !== 'pre_parsed_lossy') return bodyTextOf(body) ?? ''
  if (typeof body.value === 'number' && Number.isSafeInteger(body.value) && body.value >= 0)
    return String(body.value)
  return ''
}

const isWsExchange = (req: Pick<ProtocolRequestView, 'method' | 'headers' | 'query'>): boolean =>
  req.method === 'WS' ||
  queryValueOf(req.query, 'transport') === 'websocket' ||
  headerCI(req.headers, 'upgrade').toLowerCase() === 'websocket'

/** Injective event token: safe names verbatim, others percent-encoded (`%` is never safe); over-long names never truncate. */
function eventToken(name: string): string | null {
  if (SAFE_EVENT_RE.test(name)) return name
  return name.length <= MAX_EVENT_NAME_CHARS && name.isWellFormed()
    ? encodeURIComponent(name)
    : null
}

function socketOpId(p: SocketIoPacket): string | null {
  const ns = `ns:${p.namespace}`
  if (p.kind !== 'EVENT') return `${ns}|${p.kind.toLowerCase()}`
  const token = eventToken(p.event!)
  return token === null ? null : `${ns}|event:${token}`
}

/** A lone record argument spreads into named args (shared `slotsFromRecord` slot bound); otherwise positional `$i` args. */
function eventArgs(p: SocketIoPacket, prefix: string, args: Record<string, unknown>): ArgSlot[] {
  const [first] = p.args
  if (p.args.length === 1 && isRecord(first)) {
    for (const [k, v] of Object.entries(first)) setArg(args, `${prefix}${k}`, v)
    return slotsFromRecord(first, 'body', prefix)
  }
  return p.args.map((v, i) => {
    setArg(args, `${prefix}$${i}`, v)
    return { name: `${prefix}$${i}`, location: 'body' as const, valueType: valueTypeOf(v) }
  })
}

const EXACT: OperationFidelity = Object.freeze({ kind: 'exact' })
const OVERFLOW: OperationFidelity = Object.freeze({ kind: 'opaque', reason: 'batch_overflow' })
/** Engine.IO traffic that is no decoded operation (its opId stays a sentinel). */
const opaqueEngineOp = (state: 'malformed' | 'oversized' | 'binary') =>
  engineOp(state, { kind: 'opaque', reason: `socketio_${state}` })

const engineOp = (
  opId: string,
  fidelity: OperationFidelity = EXACT,
  isRead = false,
): CodecRequestMatch<'socketio'> => ({
  transport: 'socketio',
  isBatch: false,
  subOperations: [`engineio:${opId}`],
  ackIds: [],
  overflow: fidelity === OVERFLOW,
  fidelity,
  opId: `engineio:${opId}`,
  isReadOperation: isRead,
  args: {},
  argSlots: [],
  method: 'ENGINE',
})

/**
 * Decode an Engine.IO / Socket.IO request; `null` when the exchange is not Engine.IO-shaped. Empty GET polls are reads
 * (`engineio:handshake` without a `sid`, else `engineio:poll`); Socket.IO packets become `ns:<ns>|<kind>` operations
 * (`ns:<ns>|event:<name>` for EVENT / BINARY_EVENT), a multi-packet payload or multi-frame WebSocket conversation a
 * position-preserving batch. Malformed or oversized payloads fail closed as non-read `engineio:malformed` /
 * `engineio:oversized` operations.
 */
export function decodeSocketIoRequest(
  req: ProtocolRequestView,
): CodecRequestMatch<'socketio'> | null {
  if (!isEngineIoRequest(req)) return null
  const ws = isWsExchange(req)
  const frames = ws ? wsTextFramesOf(bodyJsonOf(req.body)) : null
  const text = payloadText(req)
  if (frames === null && text.length === 0) {
    if (ws) return engineOp('upgrade')
    return req.method === 'GET'
      ? engineOp(queryValueOf(req.query, 'sid') === undefined ? 'handshake' : 'poll', EXACT, true)
      : opaqueEngineOp('malformed')
  }
  const frame = decodeFrame(
    ws
      ? wsPayload(frames, text)
      : { transport: 'polling', text, version: queryValueOf(req.query, 'EIO') },
  )
  if (!frame.ok) return opaqueEngineOp(frame.oversized ? 'oversized' : 'malformed')
  const sockets = frame.packets.flatMap(p => (p.type === 'message' ? [p.socket] : []))
  // A control-only decoded prefix keeps the `+overflow` marker (c60-8cc1a83ec1): a message packet past the bound is
  // unknown, so the opId must stay an overflow (overlap / arg-decode fail closed), never a plain `engineio:control`.
  if (sockets.length === 0) {
    const kind = frame.packets.some(p => p.type === 'binary') ? 'binary' : 'control'
    if (frame.overflow) return engineOp(`${kind},${OVERFLOW_MARKER}`, OVERFLOW)
    return kind === 'binary' ? opaqueEngineOp(kind) : engineOp(kind)
  }
  const opIds = sockets.map(socketOpId)
  if (opIds.some(op => op === null)) return opaqueEngineOp('malformed')
  const isBatch = sockets.length > 1 || frame.overflow
  const args: Record<string, unknown> = {}
  const argSlots = sockets.flatMap((p, i) =>
    p.kind === 'EVENT' || p.kind === 'ACK' ? eventArgs(p, isBatch ? `${i}.` : '', args) : [],
  )
  const ackIds = sockets.map(p => p.ackId ?? '')
  const subOperations = opIds as string[]
  const fidelity: OperationFidelity = frame.overflow
    ? OVERFLOW
    : sockets.some(p => p.repeatsKey)
      ? { kind: 'opaque', reason: 'json_duplicate_key' }
      : EXACT
  return {
    transport: 'socketio',
    isBatch,
    subOperations,
    ackIds,
    overflow: frame.overflow,
    fidelity,
    opId: isBatch
      ? `batch:${subOperations.join(',')}${frame.overflow ? `,${OVERFLOW_MARKER}` : ''}`
      : subOperations[0]!,
    isReadOperation: false,
    args,
    argSlots,
    method: isBatch ? 'BATCH' : sockets[0]!.kind,
  }
}

type PacketRead = Extract<ItemRead, { readonly kind: 'read' }>
/** A packet that states its outcome and carries no data. */
const dataFreePacket = (facts: OutcomeFacts): PacketRead => ({
  kind: 'read',
  facts,
  substantive: false,
})
const ERROR_PACKET: PacketRead = Object.freeze(dataFreePacket({ outcome: 'error' }))

/** Error-shaped Socket.IO argument: a REST-style error envelope (`{ ok: false }`, `{ error }`, `{ status: 'error' }`). */
function argsErrorFacts(args: readonly unknown[]): OutcomeFacts | null {
  for (const a of args) {
    const hit = classifyErrorEnvelope(a)
    if (hit) return hitFacts(hit)
  }
  return null
}

function classifySocketPacket(p: SocketIoPacket): PacketRead {
  switch (p.kind) {
    case 'CONNECT':
      return dataFreePacket({ outcome: 'ok' })
    case 'DISCONNECT':
      return ERROR_PACKET
    case 'CONNECT_ERROR': {
      const hit = classifyErrorObject(p.payload)
      return dataFreePacket(hit?.outcome === 'denied' ? hitFacts(hit) : TRANSPORT_DENIAL)
    }
    default:
      break
  }
  if (p.kind === 'EVENT' && RESERVED_ERROR_EVENTS.has(p.event!)) {
    const hit = classifyErrorObject(p.args[0])
    return hit ? dataFreePacket(hitFacts(hit)) : ERROR_PACKET
  }
  const failure = argsErrorFacts(p.args)
  if (failure) return dataFreePacket(failure)
  const data = p.args.length === 1 ? p.args[0] : p.args
  const substantive = isSubstantive(data)
  return {
    kind: 'read',
    facts: { outcome: 'ok' },
    substantive,
    data: p.kind === 'EVENT' ? { event: p.event, namespace: p.namespace, data } : data,
  }
}

/** Request facts for ACK correlation: each request packet's ACK id (`''` = none asked; empty = an uncorrelated poll). */
interface SocketIoRequestFacts {
  readonly ackIds: readonly string[]
  /** A JSON body that is no Engine.IO payload keeps REST semantics, read vs. write included. */
  readonly isReadOperation: boolean
}

/**
 * Classify an Engine.IO / Socket.IO response (polling body, or the reply frames of a `101` WebSocket conversation, each
 * frame one packet). Fail-closed: `CONNECT_ERROR` is `denied` even inside an HTTP `200` or after an open / CONNECT
 * frame, error-shaped ACK / event payloads are never `ok`, an Engine.IO `close` or malformed / oversized payload is
 * `error`, and an ACK whose id the request never asked for can only deny, never credit. Data an event served beside a
 * failure or before an unread tail stays `hasSubstantiveData`; only an `ok` reply projects a payload.
 */
export function decodeSocketIoResponse(
  res: ProtocolResponseView,
  req: SocketIoRequestFacts,
): CodecResponseDecode {
  const preamble = httpPreamble(res)
  if (preamble) return preamble
  const text = res.bodyText ?? ''
  const isUpgrade = res.status === 101
  // BH33: a recorded frame array is the conversation itself (never a REST body, never an empty reply).
  const frames = isUpgrade ? wsTextFramesOf(res.json) : null
  if (frames === null) {
    // R3-05 review: a JSON body (or JSON-only record) that is no Engine.IO payload keeps REST semantics (envelope denials
    // survive an `EIO` query on any route), never an empty `ok` poll or a framing `error` read as partial data.
    if (res.bodyText === undefined && res.json !== undefined) return decodeRestResponse(res, req)
    if (text.trim().length === 0 || text === 'ok')
      return { outcome: 'ok', hasSubstantiveData: false }
  }
  const frame = decodeFrame(
    isUpgrade ? wsPayload(frames, text) : { transport: 'polling', text, version: undefined },
  )
  if (!frame.ok && frames === null && res.json !== undefined) return decodeRestResponse(res, req)
  if (!frame.ok) return foldItems([{ kind: 'unread', reason: 'malformed_framing' }])
  if (frame.overflow) return foldItems([{ kind: 'unread', reason: 'past_item_cap' }])
  const askedAcks = req.ackIds.length > 0 ? new Set(req.ackIds.filter(id => id !== '')) : null
  const decoded: PacketRead[] = []
  for (const p of frame.packets) {
    if (p.type === 'close') decoded.push(ERROR_PACKET)
    if (p.type !== 'message') continue
    const out = classifySocketPacket(p.socket)
    const unrelatedAck =
      p.socket.kind === 'ACK' && askedAcks !== null && !askedAcks.has(p.socket.ackId ?? '')
    if (!unrelatedAck || out.facts.outcome !== 'ok') decoded.push(out)
  }
  if (!isNonEmpty(decoded)) return { outcome: 'ok', hasSubstantiveData: false }
  const reply = foldItems(decoded)
  if (reply.outcome !== 'ok') return reply
  const data = decoded.filter(d => d.data !== undefined).map(d => d.data)
  const dataPayload = data.length === 1 ? data[0] : data
  return { ...reply, ...(data.length > 0 ? { dataPayload } : {}) }
}
