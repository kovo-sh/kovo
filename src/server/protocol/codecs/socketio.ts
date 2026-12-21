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
  ProtocolRequestView,
  ProtocolResponseView,
  SemanticOutcome,
} from '../operation-types.ts'
import {
  classifyErrorEnvelope,
  classifyErrorObject,
  decodeRestResponse,
  headerCI,
  isAuthRedirect,
  isRecord,
  isSubstantive,
  outcomeFromHttpStatus,
  parseJsonLoose,
  setArg,
  slotsFromRecord,
  valueTypeOf,
  worstOutcome,
} from './rest.ts'
import { splitWsFrameText, wsTextFramesOf } from './jsonrpc-ws.ts'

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
const MAX_ACK_ID_DIGITS = 16 // kovo-cap: physical:SOCKETIO_FRAME_DOS_GUARD
const MAX_ATTACHMENT_DIGITS = 4 // kovo-cap: physical:SOCKETIO_FRAME_DOS_GUARD
const RECORD_SEPARATOR = '\x1e'
const OVERFLOW_MARKER = '+overflow'
const NAMESPACE_RE = /^\/[^,?#|\s]{0,127}$/
const MAX_EVENT_NAME_CHARS = 128 // kovo-cap: physical:SOCKETIO_FRAME_DOS_GUARD
const SAFE_EVENT_RE = /^[\w.:/@$-]{1,128}$/
const DIGIT_RE = /^\d$/
const V3_FRAMING_RE = /^\d{1,9}:/
/** Event names the Socket.IO client API reserves for error delivery (protocol grammar, not app vocabulary). */
const RESERVED_ERROR_EVENTS: ReadonlySet<string> = new Set(['error', 'connect_error'])
/** Engine.IO-level opIds that mean the payload could not be framed (fail closed: never a decoded operation). */
const UNDECODED_OP_IDS: ReadonlySet<string> = new Set(['engineio:malformed', 'engineio:oversized'])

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
type SocketPacketKind = 'CONNECT' | 'DISCONNECT' | 'EVENT' | 'ACK' | 'CONNECT_ERROR'
const SOCKET_KINDS: Readonly<Record<string, SocketPacketKind>> = Object.freeze({
  0: 'CONNECT',
  1: 'DISCONNECT',
  2: 'EVENT',
  3: 'ACK',
  4: 'CONNECT_ERROR',
  5: 'EVENT',
  6: 'ACK',
})

/** One decoded Socket.IO packet carried in an Engine.IO `message` packet. */
interface SocketIoPacket {
  readonly kind: SocketPacketKind
  readonly namespace: string
  readonly ackId: string | null
  readonly event: string | null
  readonly args: readonly unknown[]
  readonly payload: unknown
}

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
  const { EIO, transport } = req.query
  if (transport !== undefined && !ENGINE_IO_TRANSPORTS.has(transport)) return false
  if (EIO !== undefined && !ENGINE_IO_VERSIONS.has(EIO)) return false
  if (EIO !== undefined && transport !== undefined) return true
  const ws = req.method === 'WS' || headerCI(req.headers, 'upgrade').toLowerCase() === 'websocket'
  return ws && req.pathTemplate.split('/').includes(SOCKET_IO_SEGMENT)
}

/** True when a decoded Socket.IO opId names a framing failure (malformed / oversized) rather than a decoded operation. */
export function isSocketIoDecodeFailure(opId: string): boolean {
  return UNDECODED_OP_IDS.has(opId)
}

/** True when a decoded Socket.IO opId carries the packet-count overflow marker (its args are a truncated prefix). */
export function isSocketIoOverflow(opId: string): boolean {
  return opId.endsWith(`,${OVERFLOW_MARKER}`)
}

/** Read up to `max` ASCII digits starting at `i`; returns the digit string and the next index. */
function readDigits(text: string, i: number, max: number): { digits: string; next: number } {
  let j = i
  while (j < text.length && j - i < max && DIGIT_RE.test(text[j]!)) j += 1
  return { digits: text.slice(i, j), next: j }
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

/** Parse the Socket.IO packet inside an Engine.IO `message` (`<type>[<n>-][/ns,][ackId][json]`); `null` when malformed. */
function parseSocketIoPacket(data: string): SocketIoPacket | null {
  const kind = SOCKET_KINDS[data[0] ?? '']
  if (!kind) return null
  let i = 1
  if (data[0] === '5' || data[0] === '6') {
    const att = readDigits(data, i, MAX_ATTACHMENT_DIGITS)
    if (att.digits.length === 0 || data[att.next] !== '-') return null
    i = att.next + 1
  }
  let namespace = '/'
  if (data[i] === '/') {
    const comma = data.indexOf(',', i)
    const end = comma < 0 ? data.length : comma
    namespace = data.slice(i, end).split('?')[0]!
    if (!NAMESPACE_RE.test(namespace)) return null
    i = comma < 0 ? end : comma + 1
  }
  const ack = readDigits(data, i, MAX_ACK_ID_DIGITS)
  if (DIGIT_RE.test(data[ack.next] ?? '')) return null
  const rest = data.slice(ack.next)
  const payload = rest.length > 0 ? parseJsonLoose(rest) : undefined
  if (rest.length > 0 && payload === undefined) return null
  const ackId = ack.digits.length > 0 ? ack.digits : null
  if (kind === 'EVENT') {
    if (!Array.isArray(payload) || typeof payload[0] !== 'string' || payload[0].length === 0)
      return null
    return { kind, namespace, ackId, event: payload[0], args: payload.slice(1), payload }
  }
  if (kind === 'ACK' && !Array.isArray(payload)) return null
  const args = Array.isArray(payload) ? payload : payload === undefined ? [] : [payload]
  return { kind, namespace, ackId, event: null, args, payload }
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
function payloadText(req: Pick<ProtocolRequestView, 'bodyText' | 'bodyJson'>): string {
  if (typeof req.bodyJson === 'string') return req.bodyJson
  if (
    req.bodyText === undefined &&
    typeof req.bodyJson === 'number' &&
    Number.isSafeInteger(req.bodyJson) &&
    req.bodyJson >= 0
  ) {
    return String(req.bodyJson)
  }
  return req.bodyText ?? ''
}

const isWsExchange = (req: Pick<ProtocolRequestView, 'method' | 'headers' | 'query'>): boolean =>
  req.method === 'WS' ||
  req.query.transport === 'websocket' ||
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

const engineOp = (opId: string, isRead = false): CodecRequestMatch => ({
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
export function decodeSocketIoRequest(req: ProtocolRequestView): CodecRequestMatch | null {
  if (!isEngineIoRequest(req)) return null
  const ws = isWsExchange(req)
  const frames = ws ? wsTextFramesOf(req.bodyJson) : null
  const text = payloadText(req)
  if (frames === null && text.length === 0) {
    if (ws) return engineOp('upgrade')
    return req.method === 'GET'
      ? engineOp(req.query.sid === undefined ? 'handshake' : 'poll', true)
      : engineOp('malformed')
  }
  const frame = decodeFrame(
    ws ? wsPayload(frames, text) : { transport: 'polling', text, version: req.query.EIO },
  )
  if (!frame.ok) return engineOp(frame.oversized ? 'oversized' : 'malformed')
  const sockets = frame.packets.flatMap(p => (p.type === 'message' ? [p.socket] : []))
  if (sockets.length === 0)
    return engineOp(frame.packets.some(p => p.type === 'binary') ? 'binary' : 'control')
  const opIds = sockets.map(socketOpId)
  if (opIds.some(op => op === null)) return engineOp('malformed')
  const isBatch = sockets.length > 1 || frame.overflow
  const args: Record<string, unknown> = {}
  const argSlots = sockets.flatMap((p, i) =>
    p.kind === 'EVENT' || p.kind === 'ACK' ? eventArgs(p, isBatch ? `${i}.` : '', args) : [],
  )
  const ackIds = sockets.map(p => p.ackId ?? '')
  const subOperations = opIds as string[]
  if (!isBatch)
    return {
      opId: subOperations[0]!,
      isReadOperation: false,
      args,
      argSlots,
      rpcIds: ackIds,
      method: sockets[0]!.kind,
    }
  const opId = `batch:${subOperations.join(',')}${frame.overflow ? `,${OVERFLOW_MARKER}` : ''}`
  return {
    opId,
    isReadOperation: false,
    isBatch: true,
    subOperations,
    args,
    argSlots,
    rpcIds: ackIds,
    method: 'BATCH',
  }
}

interface PacketOutcome {
  readonly outcome: SemanticOutcome
  readonly reason?: string
  readonly data?: unknown
  readonly substantive?: boolean
}

/** Error-shaped Socket.IO argument: a REST-style error envelope (`{ ok: false }`, `{ error }`, `{ status: 'error' }`). */
function argsErrorHit(
  args: readonly unknown[],
): { outcome: SemanticOutcome; reason?: string } | null {
  for (const a of args) {
    const hit = classifyErrorEnvelope(a)
    if (hit) return hit
  }
  return null
}

function classifySocketPacket(p: SocketIoPacket): PacketOutcome {
  switch (p.kind) {
    case 'CONNECT':
      return { outcome: 'ok' }
    case 'DISCONNECT':
      return { outcome: 'error', reason: 'socketio_disconnect' }
    case 'CONNECT_ERROR': {
      const hit = classifyErrorObject(p.payload)
      return {
        outcome: 'denied',
        reason: hit?.outcome === 'denied' ? hit.reason : 'socketio_connect_error',
      }
    }
    default:
      break
  }
  if (p.kind === 'EVENT' && RESERVED_ERROR_EVENTS.has(p.event!)) {
    const hit = classifyErrorObject(p.args[0])
    return { outcome: hit?.outcome ?? 'error', reason: hit?.reason ?? 'socketio_error_event' }
  }
  const errHit = argsErrorHit(p.args)
  if (errHit) return { outcome: errHit.outcome, reason: errHit.reason ?? 'socketio_error_payload' }
  const data = p.args.length === 1 ? p.args[0] : p.args
  const substantive = isSubstantive(data)
  return {
    outcome: 'ok',
    substantive,
    data: p.kind === 'EVENT' ? { event: p.event, namespace: p.namespace, data } : data,
  }
}

/** Request facts for ACK correlation: the request's ACK ids (`rpcIds`, `''` = no ACK requested; absent = uncorrelated poll). */
interface SocketIoRequestFacts {
  readonly rpcIds?: readonly string[]
  /** A JSON body that is no Engine.IO payload keeps REST semantics, read vs. write included. */
  readonly isReadOperation: boolean
}

/**
 * Classify an Engine.IO / Socket.IO response (polling body, or the reply frames of a `101` WebSocket conversation, each
 * frame one packet). Fail-closed: `CONNECT_ERROR` is `denied` even inside an HTTP `200` or after an open / CONNECT
 * frame, error-shaped ACK / event payloads are never `ok`, an Engine.IO `close` or malformed / oversized payload is
 * `error`, and an ACK whose id the request never asked for can only deny, never credit.
 */
export function decodeSocketIoResponse(
  res: ProtocolResponseView,
  req: SocketIoRequestFacts,
): CodecResponseDecode {
  if (res.status >= 300 && res.status < 400 && isAuthRedirect(headerCI(res.headers, 'location'))) {
    return { outcome: 'denied', denialReason: 'auth_redirect', hasSubstantiveData: false }
  }
  const text = res.bodyText ?? ''
  const isUpgrade = res.status === 101
  if (!isUpgrade && (res.status < 200 || res.status >= 300)) {
    const base = outcomeFromHttpStatus(res.status)
    const denial = base === 'denied' ? { denialReason: `http_${res.status}` } : {}
    return { outcome: base === 'ok' ? 'error' : base, ...denial, hasSubstantiveData: false }
  }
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
  if (!frame.ok || frame.overflow) return { outcome: 'error', hasSubstantiveData: false }
  const askedAcks = req.rpcIds ? new Set(req.rpcIds.filter(id => id !== '')) : null
  const decoded: PacketOutcome[] = []
  for (const p of frame.packets) {
    if (p.type === 'close') decoded.push({ outcome: 'error', reason: 'engineio_close' })
    if (p.type !== 'message') continue
    const out = classifySocketPacket(p.socket)
    const unrelatedAck =
      p.socket.kind === 'ACK' && askedAcks !== null && !askedAcks.has(p.socket.ackId ?? '')
    if (!unrelatedAck || out.outcome !== 'ok') decoded.push(out)
  }
  if (decoded.length === 0) return { outcome: 'ok', hasSubstantiveData: false }
  const outcome = worstOutcome(decoded.map(d => d.outcome))
  if (outcome !== 'ok') {
    const reason = decoded.find(d => d.outcome === outcome)?.reason
    return {
      outcome,
      ...(outcome === 'denied' ? { denialReason: reason ?? 'socketio_error' } : {}),
      hasSubstantiveData: false,
    }
  }
  const data = decoded.filter(d => d.data !== undefined).map(d => d.data)
  const dataPayload = data.length === 1 ? data[0] : data
  return {
    outcome,
    hasSubstantiveData: decoded.some(d => d.substantive === true),
    ...(data.length > 0 ? { dataPayload } : {}),
  }
}
