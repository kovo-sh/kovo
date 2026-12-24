/**
 * Whether one client-to-server WebSocket message is PROVEN to change nothing on the server.
 *
 * The answer is never "this message names nobody": a form submit on a joined LiveView names no subject and still writes
 * the row of the socket's own session. So a message is read-only only when a published protocol grammar says so, and
 * every other message (binary, not JSON, a repeated key, an extra member, an unknown event) is unproven.
 *
 * A grammar speaks only for a socket that is KNOWN to use it: `{"type":"stop","id":"vm-7"}` ends a subscription on a
 * GraphQL socket and may stop a machine on any other. So each grammar is keyed by the socket's own wire facts:
 *
 * - keepalive: `ping` / `pong` as the whole text, or as the lone `type` / `event` of a record;
 * - GraphQL over WebSocket, on a socket whose handshake negotiated one of its subprotocols: connection chatter, and an operation whose whole document parses with no mutation in it
 *   (one that carries any protocol extension, a persisted query say, is unproven, whatever document it carries);
 * - Phoenix channel protocol v2, on a socket whose upgrade URL asks for `vsn=2.0.0`: `[join_ref, ref, topic, event, payload]`: the heartbeat, and the join or leave of a
 *   LiveView or of the development live-reload topic. A LiveView join mounts the view, as the page's own `GET` did.
 *
 * Pure, synchronous, zero I/O.
 */
import { parseGraphqlExecutableDocument } from '../core/graphql/lexer.ts'
import { creditReading, parseWireJsonText } from '../core/json/wire-json.ts'
import { isRecord } from './codecs/rest.ts'

/** One reassembled client data message. */
export interface WsClientMessage {
  readonly opcode: 'text' | 'binary'
  readonly payload: Buffer
}

/** What the handshake of the socket a message is sent on says about the protocol it speaks. */
export interface WsSocketProtocol {
  /** The upgrade's `http(s):` URL. */
  readonly upgradeUrl: URL
  /** The one `Sec-WebSocket-Protocol` the server selected; `null` when it selected none, or the host cannot tell. */
  readonly negotiatedSubprotocol: string | null
}

/** One client message together with the socket it is sent on. */
export type WsSocketMessage = WsClientMessage & WsSocketProtocol

/** GraphQL over WebSocket is negotiated as `graphql-transport-ws`, or as the legacy `graphql-ws`. */
const isGraphqlSubprotocol = (token: string): boolean =>
  token === 'graphql-transport-ws' || token === 'graphql-ws'

/** What a server's `Sec-WebSocket-Protocol` answer settled. */
export type SelectedSubprotocol =
  | { readonly kind: 'selected'; readonly protocol: string }
  /** RFC 6455 lets a server answer none: the socket speaks no named protocol. */
  | { readonly kind: 'none' }
  /** Not one token the client offered (several answers included): RFC 6455 §4.1 has the client fail the connection. */
  | { readonly kind: 'unoffered'; readonly raw: string }

/** The subprotocol a handshake settled: the server's one answer, when the client offered it. */
export function selectedSubprotocolOf(
  offered: readonly string[],
  answered: readonly string[],
): SelectedSubprotocol {
  const [protocol, ...more] = answered
  if (protocol === undefined) return { kind: 'none' }
  return more.length === 0 && offered.includes(protocol)
    ? { kind: 'selected', protocol }
    : { kind: 'unoffered', raw: answered.join(', ') }
}

/**
 * The subprotocol a socket that offered `offered` speaks if it was answered at all, for a host that sees the offer and not
 * the answer. RFC 6455 allows a server to omit the answer, so this holds only where such a socket never opens (a browser
 * fails that handshake) or where each frame is judged again by the real answer (the broker's own sockets). With offers of
 * different grammars the answer stays unknown (`null`); the two GraphQL subprotocols share the one grammar below.
 */
export const assuredSubprotocolOf = (offered: readonly string[]): string | null =>
  offered.length === 1 || offered.every(isGraphqlSubprotocol) ? (offered[0] ?? null) : null

const hasOnly = (record: Record<string, unknown>, ...keys: readonly string[]): boolean =>
  Object.keys(record).every(key => keys.includes(key))

const isKeepalive = (value: unknown): boolean => value === 'ping' || value === 'pong'

/**
 * Every operation of the document is a query or a subscription, and exactly one of them is the one that runs. (The HTTP
 * planes' `isReadOnlyGraphqlPayload` admits queries alone: a subscription only ever arrives on a socket.)
 */
function isReadOnlyOperation(payload: unknown): boolean {
  if (!isRecord(payload) || typeof payload.query !== 'string') return false
  if (!hasOnly(payload, 'query', 'variables', 'operationName', 'extensions')) return false
  // An extension may change what runs (a persisted query names a document the server stored), and no grammar here reads one.
  const extensions = payload.extensions ?? {}
  if (!isRecord(extensions) || Object.keys(extensions).length > 0) return false
  const name = payload.operationName ?? null
  if (name !== null && typeof name !== 'string') return false
  const parsed = parseGraphqlExecutableDocument(payload.query, name)
  return parsed.ok && !parsed.anyMutation && parsed.selected.kind !== 'ambiguous'
}

const isKeepaliveRecord = (message: Record<string, unknown>): boolean =>
  (hasOnly(message, 'type') && isKeepalive(message.type)) ||
  (hasOnly(message, 'event') && isKeepalive(message.event))

function isReadOnlyGraphqlMessage(message: Record<string, unknown>): boolean {
  switch (message.type) {
    case 'connection_init':
      // Its payload is an object of connection parameters, or absent.
      return hasOnly(message, 'type', 'payload') && isRecord(message.payload ?? {})
    case 'complete':
    case 'stop':
      return hasOnly(message, 'type', 'id')
    case 'connection_terminate':
      return hasOnly(message, 'type')
    case 'subscribe':
    case 'start':
      return hasOnly(message, 'type', 'id', 'payload') && isReadOnlyOperation(message.payload)
    default:
      return false
  }
}

/** The client's own message counter, spelled as one canonical decimal. */
const isRef = (value: unknown): boolean =>
  typeof value === 'string' &&
  Number.isSafeInteger(Number(value)) &&
  `${Math.abs(Number(value))}` === value

function isReadOnlyChannelMessage(message: readonly unknown[]): boolean {
  const [joinRef, ref, topic, event, payload] = message
  if (message.length !== 5 || typeof topic !== 'string' || !isRecord(payload)) return false
  if (!isRef(ref) || (joinRef !== null && !isRef(joinRef))) return false
  const empty = hasOnly(payload)
  if (topic === 'phoenix') return event === 'heartbeat' && empty
  const isView = topic.startsWith('lv:')
  if (!isView && topic !== 'phoenix:live_reload') return false
  return (event === 'phx_join' && (isView || empty)) || (event === 'phx_leave' && empty)
}

/** The one `vsn` a Phoenix client asks its serializer by; a repeated one is ambiguous. */
function speaksPhoenixV2(upgradeUrl: URL): boolean {
  const [vsn, ...more] = upgradeUrl.searchParams.getAll('vsn')
  return vsn === '2.0.0' && more.length === 0
}

export function isProvenReadOnlyClientMessage(socketMessage: WsSocketMessage): boolean {
  const { opcode, payload, upgradeUrl, negotiatedSubprotocol } = socketMessage
  if (opcode !== 'text') return false
  const text = payload.toString('utf8')
  if (isKeepalive(text)) return true
  const message = creditReading(parseWireJsonText(text))?.value
  if (Array.isArray(message))
    return speaksPhoenixV2(upgradeUrl) && isReadOnlyChannelMessage(message)
  if (!isRecord(message)) return false
  if (isKeepaliveRecord(message)) return true
  return (
    negotiatedSubprotocol !== null &&
    isGraphqlSubprotocol(negotiatedSubprotocol) &&
    isReadOnlyGraphqlMessage(message)
  )
}
