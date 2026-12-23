/**
 * Whether one client-to-server WebSocket message is PROVEN to change nothing on the server.
 *
 * The answer is never "this message names nobody": a form submit on a joined LiveView names no subject and still writes
 * the row of the socket's own session. So a message is read-only only when a published protocol grammar says so, and
 * every other message (binary, not JSON, a repeated key, an extra member, an unknown event) is unproven:
 *
 * - keepalive: `ping` / `pong` as the whole text, or as the lone `type` / `event` of a record;
 * - GraphQL over WebSocket: connection chatter, and an operation whose whole document parses with no mutation in it
 *   (a persisted query that omits its document is unproven);
 * - Phoenix channel protocol v2 `[join_ref, ref, topic, event, payload]`: the heartbeat, and the join or leave of a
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
  const name = payload.operationName ?? null
  if (name !== null && typeof name !== 'string') return false
  const parsed = parseGraphqlExecutableDocument(payload.query, name)
  return parsed.ok && !parsed.anyMutation && parsed.selected.kind !== 'ambiguous'
}

function isReadOnlyRecord(message: Record<string, unknown>): boolean {
  if (hasOnly(message, 'type') && isKeepalive(message.type)) return true
  if (hasOnly(message, 'event') && isKeepalive(message.event)) return true
  switch (message.type) {
    case 'connection_init':
      return hasOnly(message, 'type', 'payload')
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

export function isProvenReadOnlyClientMessage({ opcode, payload }: WsClientMessage): boolean {
  if (opcode !== 'text') return false
  const text = payload.toString('utf8')
  if (isKeepalive(text)) return true
  const message = creditReading(parseWireJsonText(text))?.value
  if (Array.isArray(message)) return isReadOnlyChannelMessage(message)
  return isRecord(message) && isReadOnlyRecord(message)
}
