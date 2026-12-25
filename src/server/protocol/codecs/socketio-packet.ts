/**
 * THE Socket.IO packet grammar (R3-05 confirmation kernel): one Socket.IO packet inside an Engine.IO `message`
 * (`<type>[<n>-][/ns,][ackId][json]`), parsed position by position. Both the Socket.IO codec (`socketio.ts`: polling
 * bodies and `/socket.io/` WebSocket frames) and the WebSocket JSON-frame codec (`ws.ts`: Socket.IO EVENT frames
 * on any other mount) read packets only here, so a namespace or an event never parses one way on one path and another
 * way on the other. Wire syntax only: no vocabulary. Pure, synchronous, zero I/O.
 */
import { bodyJsonOf, wireBodyOf } from '../wire-payload.ts'

const MAX_ACK_ID_DIGITS = 16 // kovo-cap: physical:SOCKETIO_FRAME_DOS_GUARD
const MAX_ATTACHMENT_DIGITS = 4 // kovo-cap: physical:SOCKETIO_FRAME_DOS_GUARD
const NAMESPACE_RE = /^\/[^,?#|\s]{0,127}$/
const DIGIT_RE = /^\d$/
/** Engine.IO `message` packet type: the one Engine.IO packet that carries a Socket.IO packet. */
const ENGINE_IO_MESSAGE = '4'
/** Socket.IO EVENT packet type (a plain-text event; BINARY_EVENT `5` needs its attachment frames). */
const SOCKET_IO_EVENT = '2'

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
export interface SocketIoPacket {
  readonly kind: SocketPacketKind
  readonly namespace: string
  readonly ackId: string | null
  readonly event: string | null
  readonly args: readonly unknown[]
  readonly payload: unknown
  /** The payload text repeats an object key: `payload` is only its last-wins reading. */
  readonly repeatsKey: boolean
}

/** Read up to `max` ASCII digits starting at `i`; returns the digit string and the next index. */
export function readDigits(text: string, i: number, max: number): { digits: string; next: number } {
  let j = i
  while (j < text.length && j - i < max && DIGIT_RE.test(text[j]!)) j += 1
  return { digits: text.slice(i, j), next: j }
}

/** Parse the Socket.IO packet inside an Engine.IO `message` (`<type>[<n>-][/ns,][ackId][json]`); `null` when malformed. */
export function parseSocketIoPacket(data: string): SocketIoPacket | null {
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
  const reading = wireBodyOf(rest)
  const payload = bodyJsonOf(reading)
  const repeatsKey = reading.kind === 'json_duplicate_key'
  if (rest.length > 0 && payload === undefined) return null
  const ackId = ack.digits.length > 0 ? ack.digits : null
  if (kind === 'EVENT') {
    if (!Array.isArray(payload) || typeof payload[0] !== 'string' || payload[0].length === 0)
      return null
    return {
      kind,
      namespace,
      ackId,
      event: payload[0],
      args: payload.slice(1),
      payload,
      repeatsKey,
    }
  }
  if (kind === 'ACK' && !Array.isArray(payload)) return null
  const args = Array.isArray(payload) ? payload : payload === undefined ? [] : [payload]
  return { kind, namespace, ackId, event: null, args, payload, repeatsKey }
}

/** A plain-text Socket.IO EVENT packet: its event name is always present. */
export type SocketIoEventPacket = SocketIoPacket & {
  readonly kind: 'EVENT'
  readonly event: string
}

/**
 * One WebSocket frame text holding an Engine.IO `message` with a plain-text Socket.IO EVENT (`42[/ns,][ack]["evt", ...]`),
 * read by {@link parseSocketIoPacket}; `null` for any other frame (a BINARY_EVENT stays opaque: its args are placeholders).
 */
export function socketIoEventFrame(text: string): SocketIoEventPacket | null {
  if (text[0] !== ENGINE_IO_MESSAGE || text[1] !== SOCKET_IO_EVENT) return null
  const p = parseSocketIoPacket(text.slice(1))
  return p !== null && p.kind === 'EVENT' && p.event !== null
    ? { ...p, kind: p.kind, event: p.event }
    : null
}
