/**
 * The one RFC 6455 client for the RequestBroker (split from `transport.ts`): `WebSocketSession` dials through
 * the configured egress (proxy tunnel + mTLS client certificate) and `FrameLog` bounds the recorded frames.
 */
import { createHash, randomBytes } from 'node:crypto'
import type { Socket as NetSocket } from 'node:net'
import type { TLSSocket } from 'node:tls'
import { assertNever } from '../../../shared/run-status.ts'
import { STREAM_CAPTURE_BUDGETS } from '../../core/budgets/run-safety-budgets-transport.ts'
import { err, isErr, ok, type Result } from '../../core/fx/result.ts'
import { hasFieldValueCtl, parseStatusLine } from '../../core/http/field-syntax.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { WS_HANDSHAKE_OWNED } from '../../core/http/hop-by-hop.ts'
import { selectedSubprotocolOf } from '../../protocol/ws-client-message-proof.ts'
import type { PublicAddress } from './broker.ts'
import { isValidWebsocketSubprotocol } from './request-admission.ts'
import { canonicalizeUniqueHeaders, TransportConfigError } from './transport-config.ts'
import type { EgressProxy, MtlsMaterial } from './transport-config.ts'
import { openPinnedWireStream, SocketReader } from '../egress/wire-stream.ts'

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
   * session past it fails the session as `byte_budget` and stops reading.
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

/** What a close frame says: RFC 6455 §5.5.1 lets it carry neither a status code nor a reason. */
type WsCloseInfo = { readonly code: number | null; readonly reason: string | null }
const NO_CLOSE_INFO: WsCloseInfo = { code: null, reason: null }

/** How the socket ended. A server's close frame, a socket error and a frame violation can all meet in one session. */
type SessionEnding = {
  /** The server's last valid close frame (`0x8`), which may name no status code; `null` when it sent none. */
  readonly closeFrame: WsCloseInfo | null
  /** First transport-level socket error (e.g. a mid-exchange reset). */
  readonly socketError: Error | undefined
}
type SessionLife =
  | { readonly phase: 'open' }
  /** Received frames stay readable; then a read ends with `null`. */
  | ({ readonly phase: 'closed' } & SessionEnding)
  /** A frame-parse/protocol error: nothing more is parsed; receivers return the first `failure`. */
  | ({ readonly phase: 'failed'; readonly failure: WsSessionFailure } & SessionEnding)
const CLOSED = {
  phase: 'closed',
  closeFrame: null,
  socketError: undefined,
} as const satisfies SessionLife

/** The fragmented message a reader is putting together, across reads that timed out inside it. */
type MessageAssembly =
  | { readonly phase: 'none' }
  | {
      readonly phase: 'open'
      readonly opcode: WsAssembledMessage['opcode']
      readonly fragments: Buffer[]
    }

/** Why the client gave a session up on what the target sent. Reading stopped and the socket was destroyed. */
export type WsSessionFailure =
  /**
   * Our own limit: more unread bytes than `maxBufferedBytes`. `bufferedBytes` (queued frames, open fragments and the
   * refused frame) were released unrecorded.
   */
  | {
      readonly kind: 'byte_budget'
      readonly bufferedBytes: number
      readonly message: string
    }
  /** The target broke RFC 6455, or declared a frame longer than any session takes. */
  | { readonly kind: 'frame_protocol'; readonly message: string }

const byteBudgetFailure = (bufferedBytes: number, maxBufferedBytes: number): WsSessionFailure => ({
  kind: 'byte_budget',
  bufferedBytes,
  message:
    `WebSocket byte budget exhausted (${bufferedBytes} buffered byte(s) exceed the ${maxBufferedBytes}-byte ` +
    'session budget; reading stopped).',
})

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

export class WebSocketSession {
  private readonly socket: NetSocket | TLSSocket
  private buffer: Buffer<ArrayBufferLike> = Buffer.alloc(0)
  /** Chunks not yet joined to `buffer`: a frame split over many chunks is joined once, when its last byte arrived. */
  private chunks: Buffer[] = []
  private chunkBytes = 0
  /** Bytes the frame at the head of `buffer` needs before it can be taken (`0`: its header is not whole yet). */
  private frameBytes = 0
  private queue: ParsedWsFrame[] = []
  private waiters: Array<() => void> = []
  private life: SessionLife = { phase: 'open' }
  private message: MessageAssembly = { phase: 'none' }
  /** Payload bytes held in `queue` and in the open `message`; bounded by `maxBufferedBytes`. */
  private heldBytes = 0
  private readonly maxBufferedBytes: number
  readonly handshake: {
    status: number
    headers: Record<string, string>
    /** Raw upgrade response header lines in wire order: never folded, duplicates and name case kept. */
    headerLines: readonly string[]
    readonly verdict: WsUpgradeVerdict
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
      if (this.life.phase === 'failed') return
      this.chunks.push(chunk)
      this.chunkBytes += chunk.length
      if (this.buffer.length + this.chunkBytes < this.frameBytes) return
      this.buffer = Buffer.concat([this.buffer, ...this.chunks])
      this.chunks = []
      this.chunkBytes = 0
      this.drain()
      this.wake()
    })
    socket.once('close', () => {
      this.end()
      this.wake()
    })
    // `on`, not `once`: a second socket error must never escape as an uncaught 'error' event.
    socket.on('error', (err: Error) => {
      this.end({ socketError: this.socketError ?? err })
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
    const socket = await openPinnedWireStream(url, address, deadline, {
      ...options.egress,
      rejectUnauthorized: options.rejectUnauthorized ?? true,
      alpn: null,
    })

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
    const verdict: WsUpgradeVerdict =
      status === 101
        ? upgradeAnswerOf(responseHeaders, expectedAccept, subprotocols)
        : { kind: 'http_refused', status }
    const accepted = verdict.kind === 'accepted'
    // Read as frames only behind an accepted handshake: a failed one opens no conversation.
    const leftover = reader.takeBuffered()
    const session = new WebSocketSession(
      socket,
      {
        status,
        headers: responseHeaders,
        headerLines,
        verdict,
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

  /** Status code / reason of the server's close frame; both `null` when it named none or never sent one. */
  get closeInfo(): WsCloseInfo {
    return (this.life.phase === 'open' ? null : this.life.closeFrame) ?? NO_CLOSE_INFO
  }

  /** Whether the server sent a valid close frame, with or without a status code; `false` for a dropped socket. */
  get closeFrameReceived(): boolean {
    return this.life.phase !== 'open' && this.life.closeFrame !== null
  }

  /** Received payload bytes a byte-budget failure released undelivered (`0` when none): counted, never silent. */
  get undeliveredBytes(): number {
    const { failure } = this
    return failure?.kind === 'byte_budget' ? failure.bufferedBytes : 0
  }

  /** Why the client gave the session up; `null` while it is open or when it only closed. */
  get failure(): WsSessionFailure | null {
    return this.life.phase === 'failed' ? this.life.failure : null
  }

  /** Socket error that closed the session, so a one-shot reader can report it instead of a clean close. */
  get socketError(): Error | undefined {
    return this.life.phase === 'open' ? undefined : this.life.socketError
  }

  get isOpen(): boolean {
    return this.life.phase === 'open' && !this.socket.destroyed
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

  /** The session is over, or was already: `news` joins what is known of its ending, and a failure stays one. */
  private end(news: Partial<SessionEnding> = {}): void {
    this.life = { ...(this.life.phase === 'open' ? CLOSED : this.life), ...news }
  }

  /**
   * Fail the session on a synchronous frame-parse error: record it, drop buffered bytes, destroy
   * the socket so no further chunks arrive, and wake every pending receiver (which then returns it).
   * Runs inside socket event listeners, so it must never throw. Returns the first failure.
   */
  private fail(failure: WsSessionFailure): WsSessionFailure {
    if (this.life.phase === 'failed') return this.life.failure
    this.life = { ...(this.life.phase === 'open' ? CLOSED : this.life), phase: 'failed', failure }
    this.buffer = Buffer.alloc(0)
    this.chunks = []
    this.chunkBytes = 0
    if (failure.kind === 'byte_budget') {
      // Release the over-budget bytes: they are reported in the failure and counted, never delivered partially.
      this.queue.length = 0
      this.message = { phase: 'none' }
      this.heldBytes = 0
    }
    this.socket.destroy()
    this.wake()
    return failure
  }

  private drain(): void {
    for (;;) {
      if (this.life.phase === 'failed') return
      const taken = this.takeFrame()
      if (isErr(taken)) {
        this.fail(taken.error)
        return
      }
      const frame = taken.value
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
        // A 1-byte body is neither form: the session is over, but no valid close frame ended it.
        if (frame.payload.length === 1) return this.end()
        const code = frame.payload.length >= 2 ? frame.payload.readUInt16BE(0) : null
        const reason = frame.payload.length > 2 ? frame.payload.subarray(2).toString('utf8') : null
        this.end({ closeFrame: { code, reason } })
        return
      }
      this.queue.push(frame)
      this.heldBytes += frame.payload.length
    }
  }

  /** The next whole frame; `undefined` until its last byte arrived. */
  private takeFrame(): Result<ParsedWsFrame | undefined, WsSessionFailure> {
    if (this.buffer.length < 2) return ok(undefined)
    const first = this.buffer[0]!
    const second = this.buffer[1]!
    const fin = (first & 0x80) !== 0
    const opcode = first & 0x0f
    const masked = (second & 0x80) !== 0
    let length = second & 0x7f
    let offset = 2
    if (length === 126) {
      if (this.buffer.length < 4) return ok(undefined)
      length = this.buffer.readUInt16BE(2)
      offset = 4
    } else if (length === 127) {
      if (this.buffer.length < 10) return ok(undefined)
      const big = this.buffer.readBigUInt64BE(2)
      if (big > 8n * 1024n * 1024n)
        return err({
          kind: 'frame_protocol',
          message: 'WebSocket frame exceeds the session cap',
        })
      length = Number(big)
      offset = 10
    }
    // Checked on the declared length, before the payload is buffered: data frames count against the bytes
    // already held (queued frames + open fragments); control frames are answered/dropped, never queued.
    const held = opcode < 0x8 ? this.heldBytes : 0
    if (held + length > this.maxBufferedBytes) {
      return err(byteBudgetFailure(held + length, this.maxBufferedBytes))
    }
    const maskOffset = masked ? 4 : 0
    this.frameBytes = offset + maskOffset + length
    if (this.buffer.length < this.frameBytes) return ok(undefined)
    let payload = this.buffer.subarray(offset + maskOffset, offset + maskOffset + length)
    if (masked) {
      const mask = this.buffer.subarray(offset, offset + 4)
      const unmasked = Buffer.alloc(length)
      for (let i = 0; i < length; i += 1) unmasked[i] = payload[i]! ^ mask[i % 4]!
      payload = unmasked
    }
    this.buffer = this.buffer.subarray(this.frameBytes)
    this.frameBytes = 0
    return ok({ fin, opcode, payload: Buffer.from(payload) })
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
   * frame-parse failure are still delivered; after that the call returns the failure.
   */
  async nextFrame(
    timeoutMs: number = READ_TIMEOUT_MS,
  ): Promise<Result<ParsedWsFrame | null, WsSessionFailure>> {
    const deadline = Date.now() + timeoutMs
    for (;;) {
      while (this.queue.length === 0) {
        if (this.life.phase === 'failed') return err(this.life.failure)
        const remaining = deadline - Date.now()
        if (this.life.phase === 'closed' || remaining <= 0) return ok(null)
        const active = await this.waitForActivity(remaining)
        if (!active) return ok(null)
        this.drain()
      }
      const frame = this.queue.shift()
      if (frame) this.heldBytes -= frame.payload.length
      return ok(frame ?? null)
    }
  }

  /**
   * Await one complete application message, reassembling continuation frames. Control frames
   * (ping/pong/close) are handled transparently by the drain loop.
   */
  async nextMessage(
    timeoutMs: number = READ_TIMEOUT_MS,
  ): Promise<Result<WsAssembledMessage | null, WsSessionFailure>> {
    const deadline = Date.now() + timeoutMs
    for (;;) {
      const read = await this.nextFrame(Math.max(1, deadline - Date.now()))
      if (isErr(read)) return read
      const frame = read.value
      if (!frame) return ok(null)
      if (frame.opcode !== 0x0 && frame.opcode !== 0x1 && frame.opcode !== 0x2) continue
      const { message } = this
      if (frame.opcode === 0x0 && message.phase === 'open') {
        message.fragments.push(frame.payload)
        this.heldBytes += frame.payload.length
        if (!frame.fin) continue
        const data = Buffer.concat(message.fragments)
        this.message = { phase: 'none' }
        this.heldBytes -= data.length
        const text = data.toString('utf8')
        return ok({ opcode: message.opcode, data, text, frames: 0, timestamp: Date.now() })
      }
      // RFC 6455 §5.4: a continuation needs an open message and a new message needs none; else fail the session.
      if (frame.opcode === 0x0 || message.phase === 'open')
        return err(
          this.fail({
            kind: 'frame_protocol',
            message: 'WebSocket continuation frame out of sequence.',
          }),
        )
      const opcode = frame.opcode === 0x2 ? 'binary' : 'text'
      if (frame.fin) {
        return ok({
          opcode,
          data: frame.payload,
          text: frame.payload.toString('utf8'),
          frames: 1,
          timestamp: Date.now(),
        })
      }
      this.message = { phase: 'open', opcode, fragments: [frame.payload] }
      this.heldBytes += frame.payload.length
    }
  }

  async nextJson<T = unknown>(
    timeoutMs: number = READ_TIMEOUT_MS,
  ): Promise<Result<T | null, WsSessionFailure>> {
    const read = await this.nextMessage(timeoutMs)
    if (isErr(read)) return read
    if (!read.value) return ok(null)
    try {
      return ok(JSON.parse(read.value.text) as T)
    } catch {
      return ok(null)
    }
  }

  close(code = 1000, reason = ''): void {
    if (this.isOpen) {
      const payload = Buffer.alloc(2 + Buffer.byteLength(reason))
      payload.writeUInt16BE(code, 0)
      payload.write(reason, 2)
      try {
        this.socket.write(encodeClientFrame(0x8, payload))
      } catch {
        /* ignore */
      }
    }
    this.end()
    this.socket.destroy()
  }
}

/** How one opening handshake settled. */
export type WsUpgradeVerdict =
  /** `subprotocol`: the one offered subprotocol the server selected; `null` when it named none. */
  | { readonly kind: 'accepted'; readonly subprotocol: string | null }
  /** The server answered no `101` (`status` is `0` when its status line did not parse). */
  | { readonly kind: 'http_refused'; readonly status: number }
  /** The server answered `101`, and the client failed it (RFC 6455 §4.1). */
  | { readonly kind: 'client_failed_101'; readonly reason: string }

/**
 * The conversation `error` of an upgrade: only a `101` the client failed or an unparseable answer is one. An HTTP
 * refusal is a whole server answer, read off `upgradeStatus`.
 */
export function wsUpgradeErrorOf(verdict: WsUpgradeVerdict): string | null {
  switch (verdict.kind) {
    case 'accepted':
      return null
    case 'http_refused':
      return verdict.status === 0
        ? 'The target answered the WebSocket upgrade with no valid HTTP status line.'
        : null
    case 'client_failed_101':
      return verdict.reason
    default:
      return assertNever(verdict, 'WsUpgradeVerdict')
  }
}

/** The subprotocol an accepted upgrade negotiated; `null` when it named none or was not accepted. */
export function wsNegotiatedSubprotocolOf(verdict: WsUpgradeVerdict): string | null {
  return verdict.kind === 'accepted' ? verdict.subprotocol : null
}

/** RFC 6455 §4.1: the client fails a `101` whose key, extensions or subprotocol do not answer what it offered. */
function upgradeAnswerOf(
  headers: FoldedUpgradeHeaders,
  expectedAccept: string,
  offered: readonly string[],
): Exclude<WsUpgradeVerdict, { readonly kind: 'http_refused' }> {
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

const refusedUpgrade = (reason: string) => ({ kind: 'client_failed_101', reason }) as const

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
  const folded = new Map<string, string>()
  for (const line of lines) {
    const idx = line.indexOf(':')
    if (idx <= 0) continue
    const name = line.slice(0, idx).trim().toLowerCase()
    const value = line.slice(idx + 1).trim()
    const prior = folded.get(name)
    folded.set(name, prior ? `${prior}, ${value}` : value)
  }
  return Object.fromEntries(folded) as FoldedUpgradeHeaders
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
