/**
 * Pre-wire gate of one `CONNECT` tunnel to a plaintext (`http:`) origin (`boundary/egress`). Chromium opens such a tunnel
 * only for a `ws://` socket, whoever opened it: a page, an iframe, a Dedicated Worker or another site's page. So the
 * proxy reads what it carries, and every client byte passes the hop's judge before the target sees it.
 *
 * - The client's first block must be one RFC 6455 upgrade to the tunnel's own authority. Anything else (a plain request,
 *   a declared body, TLS bytes) is refused with no byte forwarded.
 * - `Sec-WebSocket-Extensions` is dropped from the upgrade, so no compressed frame can be negotiated; a `101` that names
 *   one anyway, or a subprotocol nobody offered, is no upgrade.
 * - Client bytes sent early are held until the target answers `101` with the `Sec-WebSocket-Accept` of this key; a target
 *   that never upgraded gets no further client byte.
 * - A data message is judged whole, after its fragments are joined, and only then are its frames forwarded unchanged. A
 *   control frame passes at once: page script can send no ping, and a close carries no message. Each message carries its
 *   socket's upgrade URL and the subprotocol the `101` selected, which say what grammar it may be read by.
 *
 * Judgements run one at a time in arrival order. Server bytes are relayed freely. A refusal ends the tunnel for good; its
 * owner severs both legs and reports it.
 */
import { createHash } from 'node:crypto'
import type { Duplex } from 'node:stream'
import { assertNever } from '../../../shared/run-status.ts'
import { BROKER_RESPONSE_BODY_HARD_MAX_BYTES } from '../../run-safety-budgets.ts'
import {
  selectedSubprotocolOf,
  type WsSocketProtocol,
} from '../../protocol/ws-client-message-proof.ts'
import type { LoopbackForwardHop } from './gateway-types.ts'
import {
  BLOCK_END,
  isWebSocketKey,
  listsToken,
  parseBlock,
  STATUS_LINE,
  UPGRADE_REQUEST_LINE,
  valuesOf,
  WS_HANDSHAKE_HEADER_MAX_BYTES,
  type ConnectTunnelTap,
  type HeaderBlock,
} from './ws-handshake-wire-observer.ts'

/** The largest client message the host can read whole: the registered ceiling of every other body it judges. */
const MESSAGE_MAX_BYTES = BROKER_RESPONSE_BODY_HARD_MAX_BYTES
/** RFC 6455 §5.5: a control frame's payload is at most 125 bytes. */
const CONTROL_PAYLOAD_MAX_BYTES = 125
const WS_ACCEPT_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
const OP = { continuation: 0, text: 1, binary: 2, close: 8, pong: 10 } as const

export interface PlaintextWsTunnel {
  readonly client: Duplex
  /** The connected target leg; nothing was written to it yet. */
  readonly target: Duplex
  /** Client bytes that arrived with the `CONNECT` itself. */
  readonly head: Buffer
  /** The dialed `host:port`, bracketed for IPv6. */
  readonly authority: string
  readonly tap: ConnectTunnelTap | null
  /** The proxy's own judge; a rejection refuses the hop. */
  readonly admit: (hop: LoopbackForwardHop) => Promise<void>
  /** Called once, with the reason: the owner severs both legs. */
  readonly onRefused: (reason: string) => void
}

class TunnelRefusal extends Error {}
const refuse = (reason: string): never => {
  throw new TunnelRefusal(`plaintext tunnel refused: ${reason}`)
}

interface Upgrade {
  readonly url: URL
  readonly key: string
  /** The subprotocols the client offers. */
  readonly offered: readonly string[]
  /** The upgrade as the target receives it: the client's own block without its extension offer. */
  readonly forwarded: Buffer
}

function upgradeOf(text: string, authority: string): Upgrade {
  const block = parseBlock(text)
  const only = (name: string): string | null => {
    const values = valuesOf(block, name)
    return values.length === 1 ? values[0]! : null
  }
  const key = only('sec-websocket-key')
  if (
    !block.wellFormed ||
    !UPGRADE_REQUEST_LINE.test(block.requestLine) ||
    !listsToken(block, 'upgrade', 'websocket') ||
    !listsToken(block, 'connection', 'upgrade') ||
    only('sec-websocket-version') !== '13' ||
    key === null ||
    !isWebSocketKey(key) ||
    valuesOf(block, 'content-length').length > 0 ||
    valuesOf(block, 'transfer-encoding').length > 0
  )
    return refuse('its first bytes are not one WebSocket upgrade')
  const base = new URL(`http://${authority}`)
  const target = block.requestLine.split(' ')[1]!
  const raw = `${base.origin}${target}`
  const host = only('host')
  if (
    !target.startsWith('/') ||
    !URL.canParse(raw) ||
    URL.parse(`http://${host}`)?.host !== base.host
  )
    return refuse('the upgrade names another host than the tunnel')
  const [requestLine, ...lines] = text.split('\r\n')
  const kept = lines.filter(
    line => line.slice(0, line.indexOf(':')).toLowerCase() !== 'sec-websocket-extensions',
  )
  const forwarded = Buffer.from([requestLine, ...kept].join('\r\n') + BLOCK_END, 'latin1')
  const offered = valuesOf(block, 'sec-websocket-protocol').flatMap(v => v.split(','))
  return { url: new URL(raw), key, offered: offered.map(token => token.trim()), forwarded }
}

const accepts = (block: HeaderBlock, key: string): boolean => {
  const expected = createHash('sha1').update(`${key}${WS_ACCEPT_GUID}`).digest('base64')
  const answered = valuesOf(block, 'sec-websocket-accept')
  return block.wellFormed && answered.length === 1 && answered[0] === expected
}

/** The target's answer to the upgrade. */
type UpgradeAnswer =
  | { readonly kind: 'refused'; readonly reason: string }
  | { readonly kind: 'upgraded'; readonly negotiatedSubprotocol: string | null }

const refusedAnswer = (reason: string): UpgradeAnswer => ({ kind: 'refused', reason })
const REFUSED: UpgradeAnswer = {
  kind: 'refused',
  reason: 'the target did not accept the upgrade',
}

/** Whether the answer at the head of `bytes` upgrades the connection for the upgrade (`more`: its block is incomplete). */
function upgradedBy(
  bytes: Buffer,
  { key, offered }: Pick<Upgrade, 'key' | 'offered'>,
): UpgradeAnswer | 'more' {
  let at = 0
  for (;;) {
    const end = bytes.indexOf(BLOCK_END, at)
    if (end < 0) return bytes.byteLength > WS_HANDSHAKE_HEADER_MAX_BYTES ? REFUSED : 'more'
    const block = parseBlock(bytes.toString('latin1', at, end))
    const status = Number(STATUS_LINE.exec(block.requestLine)?.[1] ?? 0)
    if (status === 101) {
      if (!accepts(block, key)) return REFUSED
      if (valuesOf(block, 'sec-websocket-extensions').length > 0)
        return refusedAnswer('the target answered an extension nobody offered')
      const settled = selectedSubprotocolOf(offered, valuesOf(block, 'sec-websocket-protocol'))
      switch (settled.kind) {
        case 'selected':
          return { kind: 'upgraded', negotiatedSubprotocol: settled.protocol }
        case 'none':
          return { kind: 'upgraded', negotiatedSubprotocol: null }
        case 'unoffered':
          // Its text stays out of the reason, which is logged: a page may offer a credential as a subprotocol.
          return refusedAnswer(
            `the target answered a subprotocol nobody offered (${settled.raw.length} characters)`,
          )
        default:
          return assertNever(settled, 'SelectedSubprotocol')
      }
    }
    // RFC 9110 §15.2: an interim answer precedes the final one.
    if (status < 100 || status >= 200) return REFUSED
    at = end + BLOCK_END.length
  }
}

interface ClientFrame {
  readonly fin: boolean
  readonly opcode: number
  readonly payload: Buffer
  /** The frame exactly as the client sent it. */
  readonly raw: Buffer
}

/** The complete client frame at the head of `bytes`, or `null` while it is incomplete. */
function clientFrameOf(bytes: Buffer): ClientFrame | null {
  if (bytes.byteLength < 2) return null
  const [first, second] = [bytes[0]!, bytes[1]!]
  if ((first & 0x70) !== 0) refuse('a frame uses an extension that was never negotiated')
  if ((second & 0x80) === 0) refuse('a client frame is not masked')
  const fin = (first & 0x80) !== 0
  const opcode = first & 0x0f
  const short = second & 0x7f
  const isControl = opcode >= OP.close
  if (opcode > OP.pong || (opcode > OP.binary && !isControl))
    refuse('a frame has a reserved opcode')
  if (isControl && (!fin || short > CONTROL_PAYLOAD_MAX_BYTES))
    refuse('a control frame is malformed')
  const lengthBytes = short === 126 ? 2 : short === 127 ? 8 : 0
  const maskAt = 2 + lengthBytes
  if (bytes.byteLength < maskAt + 4) return null
  const length =
    lengthBytes === 0
      ? short
      : lengthBytes === 2
        ? bytes.readUInt16BE(2)
        : Number(bytes.readBigUInt64BE(2))
  if (length > MESSAGE_MAX_BYTES) refuse('a client message is too large to read whole')
  const payloadAt = maskAt + 4
  const end = payloadAt + length
  if (bytes.byteLength < end) return null
  const payload = Buffer.from(bytes.subarray(payloadAt, end))
  for (let i = 0; i < length; i += 1) payload[i]! ^= bytes[maskAt + (i & 3)]!
  return { fin, opcode, payload, raw: bytes.subarray(0, end) }
}

/** Relay one connected plaintext tunnel through its gate; returns at once, the socket events drive it. */
export function openPlaintextWsTunnelGate(tunnel: PlaintextWsTunnel): void {
  const { client, target, authority, tap, admit } = tunnel
  let pending = Buffer.alloc(0)
  let upgrade: Upgrade | null = null
  let answer = Buffer.alloc(0)
  let fragments: ClientFrame[] = []
  let ended = false
  const { promise: upgraded, resolve: settleUpgrade } = Promise.withResolvers<UpgradeAnswer>()
  let answered = false

  const forward = (bytes: Buffer): Promise<void> =>
    new Promise(resolve => void target.write(bytes, () => resolve()))

  const onFrame = async (frame: ClientFrame, socket: WsSocketProtocol): Promise<void> => {
    if (ended) refuse('a frame follows the close frame')
    if (frame.opcode >= OP.close) {
      ended = frame.opcode === OP.close
      return forward(frame.raw)
    }
    if ((frame.opcode === OP.continuation) !== fragments.length > 0)
      refuse('a fragment is out of order')
    fragments.push(frame)
    const size = fragments.reduce((total, { payload }) => total + payload.byteLength, 0)
    if (size > MESSAGE_MAX_BYTES) refuse('a client message is too large to read whole')
    if (!frame.fin) return
    const message = fragments
    fragments = []
    await admit({
      kind: 'ws_c2s_frame',
      ...socket,
      opcode: message[0]!.opcode === OP.text ? 'text' : 'binary',
      payload: Buffer.concat(message.map(({ payload }) => payload)),
    })
    await forward(Buffer.concat(message.map(({ raw }) => raw)))
  }

  const consume = async (chunk: Buffer): Promise<void> => {
    pending = Buffer.concat([pending, chunk])
    if (upgrade === null) {
      const end = pending.indexOf(BLOCK_END)
      if (
        end > WS_HANDSHAKE_HEADER_MAX_BYTES ||
        (end < 0 && pending.byteLength > WS_HANDSHAKE_HEADER_MAX_BYTES)
      )
        refuse('its first block is too large')
      if (end < 0) return
      const parsed = upgradeOf(pending.toString('latin1', 0, end), authority)
      await admit({ kind: 'ws_upgrade', url: parsed.url })
      tap?.fromClient(pending.subarray(0, end + BLOCK_END.length))
      pending = pending.subarray(end + BLOCK_END.length)
      upgrade = parsed
      await forward(parsed.forwarded)
    }
    if (pending.byteLength === 0) return
    const handshake = await upgraded
    if (handshake.kind === 'refused') return refuse(handshake.reason)
    const { negotiatedSubprotocol } = handshake
    const socket = { upgradeUrl: upgrade.url, negotiatedSubprotocol }
    for (let frame = clientFrameOf(pending); frame !== null; frame = clientFrameOf(pending)) {
      pending = pending.subarray(frame.raw.byteLength)
      await onFrame(frame, socket)
    }
  }

  let live = true
  let work = Promise.resolve()
  const feed = (chunk: Buffer): void => {
    client.pause()
    work = work
      .then(() => (live ? consume(chunk) : undefined))
      .then(
        () => void client.resume(),
        (err: unknown) => {
          if (live) tunnel.onRefused(err instanceof Error ? err.message : String(err))
          live = false
        },
      )
  }

  const settle = (given: UpgradeAnswer): void => {
    answered = true
    answer = Buffer.alloc(0)
    settleUpgrade(given)
  }
  target.on('data', (chunk: Buffer) => {
    tap?.fromTarget(chunk)
    if (answered) return
    // Bytes before this tunnel's own upgrade answer nothing.
    if (upgrade === null) return settle(REFUSED)
    answer = Buffer.concat([answer, chunk])
    const given = upgradedBy(answer, upgrade)
    if (given !== 'more') settle(given)
  })
  target.once('close', () => settle(REFUSED))
  target.pipe(client)
  client.on('data', feed)
  client.once('end', () => void work.then(() => target.end()))
  // A listener alone never restarts a client its owner paused; `feed` resumes it once the head is judged.
  if (tunnel.head.byteLength > 0) feed(tunnel.head)
  else client.resume()
}
