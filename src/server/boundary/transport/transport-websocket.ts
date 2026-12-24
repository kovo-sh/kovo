/**
 * The one RFC 6455 client for the RequestBroker (split from `transport.ts`): `WebSocketSession` dials through
 * the configured egress (proxy tunnel + mTLS client certificate) and `FrameLog` bounds the recorded frames.
 */
import { createHash, randomBytes } from 'node:crypto'
import type { Socket as NetSocket } from 'node:net'
import { connect as tlsConnect, type TLSSocket } from 'node:tls'
import { assertNever } from '../../../shared/run-status.ts'
import { STREAM_CAPTURE_BUDGETS } from '../../core/budgets/run-safety-budgets-transport.ts'
import { hasFieldValueCtl, parseStatusLine } from '../../core/http/field-syntax.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { WS_HANDSHAKE_OWNED } from '../../core/http/hop-by-hop.ts'
import { selectedSubprotocolOf } from '../../protocol/ws-client-message-proof.ts'
import type { PublicAddress } from './broker.ts'
import { isValidWebsocketSubprotocol } from './request-admission.ts'
import { canonicalizeUniqueHeaders, TransportConfigError } from './transport-config.ts'
import type { EgressProxy, MtlsMaterial } from './transport-config.ts'
import {
  connectTcp,
  destroyOnHandshakeFailure,
  httpProxyTunnel,
  SocketReader,
  socks5Tunnel,
  tlsOptions,
  waitForTls,
} from './transport-socket.ts'

// ---------------------------------------------------------------------------
// WebSocket turn-aware session
// ---------------------------------------------------------------------------

const wsGuid = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'

/** Per-read wait when a caller passes none (registered in `STREAM_CAPTURE_BUDGETS.ws`). */
const READ_TIMEOUT_MS = STREAM_CAPTURE_BUDGETS.ws.readTimeoutMs

/**
 * Layer-1 egress of a WebSocket dial (the broker's `TransportConfig.proxy` / `.mtls`). Required, never
 * defaulted: a dial that forgot it would silently bypass `KOVO_EGRESS_PROXY` and drop the client certificate.
 */
export type WsEgress = {
  readonly proxy: EgressProxy | null
  readonly mtls: MtlsMaterial | null
}

export type WsSessionOptions = {
  readonly egress: WsEgress
  /**
   * Received-but-unconsumed byte budget: queued frame payloads plus an in-progress fragmented message. The
   * broker passes its clamped `maxBytes` (the same value bounding its `FrameLog`); a frame that would push the
   * session past it fails the session with `WebSocketBudgetError` and stops reading.
   */
  readonly maxBufferedBytes: number
  /** Read-only caller header plane (absent = none); canonicalized before the upgrade request is framed. */
  headers?: HeaderBag
  /** `Host` of a socket dialed elsewhere (a lab fork answers as the target); absent or `null`: the dialed authority. */
  logicalHost?: string | null
  /** Convenience cookie attachment: appended as a `Cookie` header when no Cookie header is set. */
  cookie?: string
  subprotocols?: string[] | undefined
  rejectUnauthorized?: boolean
  /** Bounds the whole opening handshake: TCP/TLS connect + HTTP upgrade response. Default 10s. */
  timeoutMs?: number
  /** Caller deadline; aborting it destroys the socket and rejects the connect at any handshake stage. */
  signal?: AbortSignal
  userAgent?: string
}

export type WsAssembledMessage = {
  opcode: 'text' | 'binary'
  data: Buffer
  text: string
  frames: number
  timestamp: number
}

type ParsedWsFrame = { fin: boolean; opcode: number; payload: Buffer }

/** Target-triggered frame-protocol violation (e.g. a declared length above the session cap). */
class WebSocketFrameError extends Error {
  override readonly name = 'WebSocketFrameError'
}

/**
 * Fail-closed byte-budget overflow: a target streamed more unconsumed bytes (queued frames + open fragments)
 * than `maxBufferedBytes`. Reading stopped and the socket was destroyed; the buffered bytes were released.
 */
class WebSocketBudgetError extends Error {
  override readonly name = 'WebSocketBudgetError'
  /** Received payload bytes released unrecorded (queued frames + open fragments + the refused frame). */
  readonly bufferedBytes: number

  constructor(bufferedBytes: number, maxBufferedBytes: number) {
    super(
      `WebSocket byte budget exhausted (${bufferedBytes} buffered byte(s) exceed the ${maxBufferedBytes}-byte ` +
        'session budget; reading stopped).',
    )
    this.bufferedBytes = bufferedBytes
  }
}

function encodeClientFrame(opcode: number, payload: Buffer, fin = true): Buffer {
  const mask = randomBytes(4)
  const len = payload.length
  let header: Buffer
  if (len < 126) {
    header = Buffer.from([(fin ? 0x80 : 0) | opcode, 0x80 | len])
  } else if (len < 65_536) {
    header = Buffer.alloc(4)
    header[0] = (fin ? 0x80 : 0) | opcode
    header[1] = 0x80 | 126
    header.writeUInt16BE(len, 2)
  } else {
    header = Buffer.alloc(10)
    header[0] = (fin ? 0x80 : 0) | opcode
    header[1] = 0x80 | 127
    header.writeBigUInt64BE(BigInt(len), 2)
  }
  const masked = Buffer.alloc(len)
  for (let i = 0; i < len; i += 1) masked[i] = payload.readUInt8(i) ^ mask.readUInt8(i % 4)
  return Buffer.concat([header, mask, masked])
}

/** CONNECT (HTTP/HTTPS proxy) or SOCKS5 tunnel to the PINNED IP: the proxy never re-resolves the target name. */
async function openProxyTunnel(
  proxy: EgressProxy,
  target: { address: string; port: number },
  rejectUnauthorized: boolean,
  deadline: AbortSignal,
): Promise<NetSocket> {
  const raw = await connectTcp(proxy.host, proxy.port, deadline)
  if (proxy.protocol === 'socks5:') return socks5Tunnel(raw, target, proxy, deadline)
  if (proxy.protocol === 'http:') return httpProxyTunnel(raw, target, proxy, deadline)
  const proxyUrl = new URL(`https://${proxy.host}`)
  return destroyOnHandshakeFailure(raw, async () => {
    const proxyTls = tlsConnect(tlsOptions(proxyUrl, rejectUnauthorized, undefined, raw))
    await waitForTls(proxyTls, deadline)
    return httpProxyTunnel(proxyTls, target, proxy, deadline)
  })
}

/**
 * Dial a pinned stream: through `egress.proxy` when one is configured (any scheme: the bytes ride an opaque
 * tunnel), else straight to the pinned IP; an `https:` URL wraps TLS presenting the `egress.mtls` certificate.
 * Shared by the WebSocket upgrade and the direct-mTLS HTTP/1.1 route (`transport.ts`).
 */
export async function dialPinnedStream(
  url: URL,
  address: PublicAddress,
  egress: WsEgress,
  rejectUnauthorized: boolean,
  deadline: AbortSignal,
): Promise<NetSocket | TLSSocket> {
  const isSecure = url.protocol === 'https:'
  const port = url.port ? Number(url.port) : isSecure ? 443 : 80
  const target = { address: address.address, port }
  const base = egress.proxy
    ? await openProxyTunnel(egress.proxy, target, rejectUnauthorized, deadline)
    : await connectTcp(target.address, port, deadline)
  if (!isSecure) return base
  return destroyOnHandshakeFailure(base, async () => {
    const tlsSocket = tlsConnect(
      tlsOptions(url, rejectUnauthorized, egress.mtls ?? undefined, base),
    )
    await waitForTls(tlsSocket, deadline)
    return tlsSocket
  })
}

export class WebSocketSession {
  private readonly socket: NetSocket | TLSSocket
  private buffer: Buffer<ArrayBufferLike> = Buffer.alloc(0)
  private queue: ParsedWsFrame[] = []
  private waiters: Array<() => void> = []
  private closed = false
  /** Set once a frame-parse/protocol error fails the session; receivers reject with it. */
  private failure: Error | undefined
  /** First transport-level socket error (e.g. a mid-exchange reset); the session closes on it. */
  private socketFailure: Error | undefined
  private readonly fragments: Buffer[] = []
  private fragmentsOpcode: number | undefined
  /** Received payload bytes a byte-budget failure released without delivering them (counted, never silent). */
  private releasedBytes = 0
  /** Payload bytes held in `queue` / `fragments`; bounded by `maxBufferedBytes`. */
  private queuedBytes = 0
  private fragmentBytes = 0
  private readonly maxBufferedBytes: number
  /** Server close frame (`0x8`) status code / UTF-8 reason; `null` until the server sends one. */
  private serverClose: { readonly code: number | null; readonly reason: string | null } | null =
    null
  readonly handshake: {
    status: number
    headers: Record<string, string>
    /** Raw upgrade response header lines in wire order: never folded, duplicates and name case kept. */
    headerLines: readonly string[]
    /** The one offered subprotocol the server selected; `null` when it named none, or the client failed the answer. */
    subprotocol: string | null
    accepted: boolean
    /** Why the client failed a `101` (`null`: it stands, or the server did not upgrade). */
    refusal: string | null
  }

  private constructor(
    socket: NetSocket | TLSSocket,
    handshake: WebSocketSession['handshake'],
    maxBufferedBytes: number,
  ) {
    this.socket = socket
    this.handshake = handshake
    this.maxBufferedBytes = maxBufferedBytes
    socket.on('data', (chunk: Buffer) => {
      if (this.failure) return
      this.buffer = Buffer.concat([this.buffer, chunk])
      this.drain()
      this.wake()
    })
    socket.once('close', () => {
      this.closed = true
      this.wake()
    })
    // `on`, not `once`: a second socket error must never escape as an uncaught 'error' event.
    socket.on('error', (err: Error) => {
      this.socketFailure ??= err
      this.closed = true
      this.wake()
    })
  }

  static async connect(
    url: URL,
    address: PublicAddress,
    options: WsSessionOptions,
  ): Promise<WebSocketSession> {
    if (!Number.isSafeInteger(options.maxBufferedBytes) || options.maxBufferedBytes <= 0) {
      throw new TransportConfigError('WebSocket maxBufferedBytes must be a positive integer')
    }
    const subprotocols = options.subprotocols ?? []
    if (subprotocols.some(protocol => !isValidWebsocketSubprotocol(protocol))) {
      throw new TransportConfigError(
        'WebSocket subprotocols must be non-empty RFC token values without control characters',
      )
    }
    const key = randomBytes(16).toString('base64')
    const expectedAccept = createHash('sha1')
      .update(key + wsGuid)
      .digest('base64')
    const headers = canonicalizeUniqueHeaders(
      {
        host: options.logicalHost ?? url.host,
        upgrade: 'websocket',
        connection: 'Upgrade',
        'sec-websocket-key': key,
        'sec-websocket-version': '13',
        'user-agent': options.userAgent ?? 'Kovo/3 defensive websocket probe',
      },
      'WebSocket headers',
    )
    if (subprotocols.length) headers['sec-websocket-protocol'] = subprotocols.join(', ')
    const callerHeaders = canonicalizeUniqueHeaders(options.headers ?? {}, 'WebSocket headers')
    for (const [k, v] of Object.entries(callerHeaders)) {
      if (!WS_HANDSHAKE_OWNED.has(k)) headers[k] = v
    }
    if (options.cookie && headers.cookie === undefined) {
      if (hasFieldValueCtl(options.cookie))
        throw new TransportConfigError('WebSocket cookie contains CR/LF/NUL')
      headers.cookie = options.cookie
    }
    if (hasFieldValueCtl(options.userAgent ?? ''))
      throw new TransportConfigError('WebSocket user agent contains CR/LF/NUL')
    // One deadline spans the whole opening handshake, started BEFORE the TCP/TLS dial.
    const timeout = AbortSignal.timeout(options.timeoutMs ?? 10_000)
    const deadline = options.signal ? AbortSignal.any([timeout, options.signal]) : timeout
    if (deadline.aborted) throw deadline.reason ?? new Error('WebSocket connect aborted.')
    const socket = await dialPinnedStream(
      url,
      address,
      options.egress,
      options.rejectUnauthorized ?? true,
      deadline,
    )

    const requestLines = [
      `GET ${url.pathname}${url.search} HTTP/1.1`,
      ...Object.entries(headers).map(([k, v]) => `${k}: ${v}`),
      '',
      '',
    ]
    socket.write(requestLines.join('\r\n'))

    const reader = new SocketReader(socket)
    let head: string
    try {
      head = await reader.readUntil('\r\n\r\n', 64 * 1024, deadline)
    } catch (err) {
      socket.destroy()
      throw err
    }
    const lines = head.split('\r\n').filter(Boolean)
    const status = parseStatusLine(lines[0] ?? '') ?? 0
    const headerLines = Object.freeze(lines.slice(1))
    const responseHeaders = foldHeaderLines(headerLines)
    const answer = upgradeAnswerOf(responseHeaders, expectedAccept, subprotocols)
    const accepted = status === 101 && answer.kind === 'accepted'
    // Read as frames only behind an accepted handshake: a failed one opens no conversation.
    const leftover = reader.takeBuffered()
    const session = new WebSocketSession(
      socket,
      {
        status,
        headers: responseHeaders,
        headerLines,
        subprotocol: accepted ? answer.subprotocol : null,
        accepted,
        refusal: status === 101 && answer.kind === 'refused' ? answer.reason : null,
      },
      options.maxBufferedBytes,
    )
    if (accepted && leftover.length > 0) {
      session.buffer = leftover
      session.drain()
    }
    if (!accepted) session.close()
    return session
  }

  /** Status code / reason of the server's close frame; both `null` when the server never sent one. */
  get closeInfo(): { readonly code: number | null; readonly reason: string | null } {
    return this.serverClose ?? { code: null, reason: null }
  }

  /** Received payload bytes a byte-budget failure released undelivered (`0` when none). */
  get undeliveredBytes(): number {
    return this.releasedBytes
  }

  /** Socket error that closed the session, so a one-shot reader can report it instead of a clean close. */
  get socketError(): Error | undefined {
    return this.socketFailure
  }

  get isOpen(): boolean {
    return !this.closed && !this.socket.destroyed
  }

  async sendText(text: string): Promise<void> {
    this.writeFrame(0x1, Buffer.from(text, 'utf8'))
  }

  async sendBinary(data: Buffer): Promise<void> {
    this.writeFrame(0x2, data)
  }

  async ping(payload = Buffer.alloc(0)): Promise<void> {
    this.writeFrame(0x9, payload)
  }

  private writeFrame(opcode: number, payload: Buffer): void {
    if (!this.isOpen) throw new Error('WebSocket session is closed')
    this.socket.write(encodeClientFrame(opcode, payload))
  }

  /**
   * Fail the session on a synchronous frame-parse error: record it, drop buffered bytes, destroy
   * the socket so no further chunks arrive, and wake every pending receiver (which then rejects).
   * Runs inside socket event listeners, so it must never throw.
   */
  private fail(err: unknown): void {
    if (this.failure) return
    this.failure = err instanceof Error ? err : new WebSocketFrameError(String(err))
    this.closed = true
    this.buffer = Buffer.alloc(0)
    if (err instanceof WebSocketBudgetError) {
      // Release the over-budget bytes: they are reported in the error and counted, never delivered partially.
      this.releasedBytes = err.bufferedBytes
      this.queue.length = 0
      this.fragments.length = 0
      this.fragmentsOpcode = undefined
      this.queuedBytes = 0
      this.fragmentBytes = 0
    }
    this.socket.destroy()
    this.wake()
  }

  private drain(): void {
    for (;;) {
      if (this.failure) return
      let frame: ParsedWsFrame | undefined
      try {
        frame = this.takeFrame()
      } catch (err) {
        this.fail(err)
        return
      }
      if (!frame) return
      if (frame.opcode === 0x9) {
        // Ping: answer immediately so the server's idle timers stay satisfied.
        try {
          this.socket.write(encodeClientFrame(0xa, frame.payload))
        } catch {
          /* ignore */
        }
        continue
      }
      if (frame.opcode === 0xa) continue
      if (frame.opcode === 0x8) {
        // RFC 6455 §5.5.1: an optional 2-byte status code, then an optional UTF-8 reason.
        const code = frame.payload.length >= 2 ? frame.payload.readUInt16BE(0) : null
        const reason = frame.payload.length > 2 ? frame.payload.subarray(2).toString('utf8') : null
        this.serverClose = { code, reason }
        this.closed = true
        return
      }
      this.queue.push(frame)
      this.queuedBytes += frame.payload.length
    }
  }

  private takeFrame(): ParsedWsFrame | undefined {
    if (this.buffer.length < 2) return undefined
    const first = this.buffer[0]!
    const second = this.buffer[1]!
    const fin = (first & 0x80) !== 0
    const opcode = first & 0x0f
    const masked = (second & 0x80) !== 0
    let length = second & 0x7f
    let offset = 2
    if (length === 126) {
      if (this.buffer.length < 4) return undefined
      length = this.buffer.readUInt16BE(2)
      offset = 4
    } else if (length === 127) {
      if (this.buffer.length < 10) return undefined
      const big = this.buffer.readBigUInt64BE(2)
      if (big > 8n * 1024n * 1024n)
        throw new WebSocketFrameError('WebSocket frame exceeds the session cap')
      length = Number(big)
      offset = 10
    }
    // Checked on the declared length, before the payload is buffered: data frames count against the bytes
    // already held (queued frames + open fragments); control frames are answered/dropped, never queued.
    const held = opcode < 0x8 ? this.queuedBytes + this.fragmentBytes : 0
    if (held + length > this.maxBufferedBytes) {
      throw new WebSocketBudgetError(held + length, this.maxBufferedBytes)
    }
    const maskOffset = masked ? 4 : 0
    if (this.buffer.length < offset + maskOffset + length) return undefined
    let payload = this.buffer.subarray(offset + maskOffset, offset + maskOffset + length)
    if (masked) {
      const mask = this.buffer.subarray(offset, offset + 4)
      const unmasked = Buffer.alloc(length)
      for (let i = 0; i < length; i += 1) unmasked[i] = payload[i]! ^ mask[i % 4]!
      payload = unmasked
    }
    this.buffer = this.buffer.subarray(offset + maskOffset + length)
    return { fin, opcode, payload: Buffer.from(payload) }
  }

  private wake(): void {
    const waiters = this.waiters
    this.waiters = []
    for (const wake of waiters) wake()
  }

  private waitForActivity(timeoutMs: number): Promise<boolean> {
    return new Promise(resolve => {
      const timer = setTimeout(() => {
        this.waiters = this.waiters.filter(w => w !== onWake)
        resolve(false)
      }, timeoutMs)
      const onWake = () => {
        clearTimeout(timer)
        resolve(true)
      }
      this.waiters.push(onWake)
    })
  }

  /**
   * Read one raw frame (control frames included), or null on timeout/close. Frames queued before a
   * frame-parse failure are still delivered; after that the call rejects with the failure.
   */
  async nextFrame(timeoutMs: number = READ_TIMEOUT_MS): Promise<ParsedWsFrame | null> {
    const deadline = Date.now() + timeoutMs
    for (;;) {
      while (this.queue.length === 0) {
        if (this.failure) throw this.failure
        const remaining = deadline - Date.now()
        if (this.closed || remaining <= 0) return null
        const active = await this.waitForActivity(remaining)
        if (!active) return null
        this.drain()
      }
      const frame = this.queue.shift()
      if (frame) this.queuedBytes -= frame.payload.length
      return frame ?? null
    }
  }

  /**
   * Await one complete application message, reassembling continuation frames. Control frames
   * (ping/pong/close) are handled transparently by the drain loop.
   */
  async nextMessage(timeoutMs: number = READ_TIMEOUT_MS): Promise<WsAssembledMessage | null> {
    const deadline = Date.now() + timeoutMs
    for (;;) {
      const frame = await this.nextFrame(Math.max(1, deadline - Date.now()))
      if (!frame) return null
      if (frame.opcode !== 0x0 && frame.opcode !== 0x1 && frame.opcode !== 0x2) continue
      // RFC 6455 §5.4: a continuation needs an open message and a new message needs none; else fail the session.
      if ((frame.opcode === 0x0) === (this.fragmentsOpcode === undefined)) {
        this.fail(new WebSocketFrameError('WebSocket continuation frame out of sequence.'))
        throw this.failure
      }
      if (frame.opcode === 0x0) {
        this.fragments.push(frame.payload)
        this.fragmentBytes += frame.payload.length
        if (!frame.fin) continue
        const data = Buffer.concat(this.fragments)
        const opcode = this.fragmentsOpcode === 0x2 ? 'binary' : 'text'
        this.fragments.length = 0
        this.fragmentBytes = 0
        this.fragmentsOpcode = undefined
        return { opcode, data, text: data.toString('utf8'), frames: 0, timestamp: Date.now() }
      }
      if (frame.fin) {
        const opcode = frame.opcode === 0x2 ? 'binary' : 'text'
        return {
          opcode,
          data: frame.payload,
          text: frame.payload.toString('utf8'),
          frames: 1,
          timestamp: Date.now(),
        }
      }
      this.fragmentsOpcode = frame.opcode
      this.fragments.push(frame.payload)
      this.fragmentBytes += frame.payload.length
    }
  }

  async nextJson<T = unknown>(timeoutMs: number = READ_TIMEOUT_MS): Promise<T | null> {
    const message = await this.nextMessage(timeoutMs)
    if (!message) return null
    try {
      return JSON.parse(message.text) as T
    } catch {
      return null
    }
  }

  close(code = 1000, reason = ''): void {
    if (!this.closed && !this.socket.destroyed) {
      const payload = Buffer.alloc(2 + Buffer.byteLength(reason))
      payload.writeUInt16BE(code, 0)
      payload.write(reason, 2)
      try {
        this.socket.write(encodeClientFrame(0x8, payload))
      } catch {
        /* ignore */
      }
    }
    this.closed = true
    this.socket.destroy()
  }
}

type UpgradeAnswer =
  | { readonly kind: 'accepted'; readonly subprotocol: string | null }
  | { readonly kind: 'refused'; readonly reason: string }

/** RFC 6455 §4.1: the client fails a `101` whose key, extensions or subprotocol do not answer what it offered. */
function upgradeAnswerOf(
  headers: FoldedUpgradeHeaders,
  expectedAccept: string,
  offered: readonly string[],
): UpgradeAnswer {
  if (headers['sec-websocket-accept'] !== expectedAccept)
    return refusedUpgrade('Invalid Sec-WebSocket-Accept header during handshake.')
  // The client offers no extension, and one it did not agree to changes what the frames mean.
  if (headers['sec-websocket-extensions'])
    return refusedUpgrade('The target answered a WebSocket extension nobody offered.')
  const answered = headers['sec-websocket-protocol']
  const settled = selectedSubprotocolOf(offered, answered === undefined ? [] : [answered])
  switch (settled.kind) {
    case 'selected':
      return { kind: 'accepted', subprotocol: settled.protocol }
    case 'none':
      return { kind: 'accepted', subprotocol: null }
    case 'unoffered':
      // Its length alone: a client may offer a credential as a subprotocol. A browser fails this 101 too, so the
      // app's own client offers the subprotocol: the refusal names the one knob that reopens the conversation.
      return refusedUpgrade(
        `The target answered a WebSocket subprotocol nobody offered (${settled.raw.length} characters); ` +
          'RFC 6455 §4.1 fails this upgrade, as a browser would. Read which subprotocol the app client offers ' +
          "(new WebSocket(url, protocols)) and retry with kovo.ws `protocol` set, e.g. { protocol: 'graphql-transport-ws' }.",
      )
    default:
      return assertNever(settled, 'SelectedSubprotocol')
  }
}

const refusedUpgrade = (reason: string): UpgradeAnswer => ({ kind: 'refused', reason })

declare const foldedUpgradeHeadersBrand: unique symbol

/** A read-only upgrade header map minted only by {@link foldHeaderLines} (never a raw caller / wire bag). */
type FoldedUpgradeHeaders = Readonly<Record<string, string>> & {
  readonly [foldedUpgradeHeadersBrand]: true
}

/**
 * The one fold of raw upgrade header lines into a header map: lower-cased names, repeated names joined with `, ` in
 * wire order, malformed lines skipped. The lines themselves stay the unfolded Plane-1 record.
 */
export function foldHeaderLines(lines: readonly string[]): FoldedUpgradeHeaders {
  const folded: Record<string, string> = {}
  for (const line of lines) {
    const idx = line.indexOf(':')
    if (idx <= 0) continue
    const name = line.slice(0, idx).trim().toLowerCase()
    const value = line.slice(idx + 1).trim()
    folded[name] = folded[name] ? `${folded[name]}, ${value}` : value
  }
  return folded as FoldedUpgradeHeaders
}

type FrameBudgetExhausted = 'frame_budget_exhausted' | 'byte_budget_exhausted'

/** One recorded application message, pre-redaction (Plane-1): wire order `seq`, the exact payload bytes. */
export interface WsWireFrame {
  readonly seq: number
  readonly direction: 'sent' | 'received'
  readonly opcode: 'text' | 'binary'
  readonly rawBytes: Buffer
  readonly timestampMs: number
}

/** Honest capture accounting of one conversation: frames / bytes left out of the log, never silently dropped. */
export interface WsCaptureAccounting {
  readonly truncatedFrames: number
  readonly truncatedBytes: number
  readonly captureTruncated: boolean
}

/**
 * Bounded raw frame log shared by every broker WebSocket exchange (pre-redaction; the broker
 * `redaction-projection` stage scrubs it). Over budget it fails closed: the frame is NOT recorded, the
 * exhausted budget is returned, and the dropped frame/bytes are counted instead of silently truncated.
 */
export class FrameLog {
  readonly frames: WsWireFrame[] = []
  private bytes = 0
  truncatedFrames = 0
  truncatedBytes = 0

  private readonly maxFrames: number
  private readonly maxBytes: number

  constructor(maxFrames: number, maxBytes: number) {
    this.maxFrames = maxFrames
    this.maxBytes = maxBytes
  }

  /** `rawBytes` is the exact payload; `seq` is the frame's position in the recorded conversation. */
  record(
    direction: 'sent' | 'received',
    message: { readonly opcode: 'text' | 'binary'; readonly data: Buffer },
    timestamp: number,
  ): FrameBudgetExhausted | null {
    const bytes = message.data.length
    const exhausted: FrameBudgetExhausted | null =
      this.frames.length >= this.maxFrames
        ? 'frame_budget_exhausted'
        : this.bytes + bytes > this.maxBytes
          ? 'byte_budget_exhausted'
          : null
    if (exhausted) {
      this.uncaptured(bytes)
      return exhausted
    }
    this.bytes += bytes
    const seq = this.frames.length
    this.frames.push({
      seq,
      direction,
      opcode: message.opcode,
      rawBytes: message.data,
      timestampMs: timestamp,
    })
    return null
  }

  /** Count a frame of the conversation the log does not hold (e.g. a planned frame past the frame budget, unsent). */
  uncaptured(bytes: number): void {
    this.truncatedFrames += 1
    this.truncatedBytes += bytes
  }

  /**
   * The conversation's capture accounting: frames the log refused plus the message a session byte-budget failure
   * released undelivered (counted as one frame of its released bytes).
   */
  accountingOf(session: Pick<WebSocketSession, 'undeliveredBytes'>): WsCaptureAccounting {
    const released = session.undeliveredBytes
    const truncatedFrames = this.truncatedFrames + (released > 0 ? 1 : 0)
    return {
      truncatedFrames,
      truncatedBytes: this.truncatedBytes + released,
      captureTruncated: truncatedFrames > 0,
    }
  }
}
