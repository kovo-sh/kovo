/**
 * c58 M2 lab relay: the in-container half of the lab stdio mux, plus the 9-byte frame codec and stream engine both
 * halves share (host half: `LabStdioMuxBridge` in `lab-stdio-mux.ts`). Imports only `node:*`, so the lab mounts this
 * one file read-only into a `--log-driver none` relay container. The relay never writes a log byte: stdout is the
 * mux channel, stderr is unused, fatal errors are exit codes (`2` bad argv, `1` listener bind failure).
 *
 * Frame: `type:u8 | streamId:u32be | length:u32be | payload`. `HELLO` / `HELLO_ACK` payloads start with a sync
 * marker, so a decoder that lost framing (torn attach, oversize / unknown frame) resyncs by scanning for it. Host
 * streams use even ids, relay streams odd ids. Every ceiling and liveness interval comes from the host's registered
 * budgets; the relay holds no size or timer constant of its own and never idles a stream out.
 */
import { realpathSync } from 'node:fs'
import { connect, createServer } from 'node:net'
import type { AddressInfo, Server, Socket } from 'node:net'
import type { Duplex, Readable, Writable } from 'node:stream'
import { basename } from 'node:path'
import { fileURLToPath } from 'node:url'

export const MUX_HEADER_BYTES = 9
export const MUX_FRAME = {
  HELLO: 0x01,
  HELLO_ACK: 0x02,
  HEARTBEAT: 0x03,
  OPEN_INGRESS: 0x10,
  OPEN_EXT: 0x11,
  OPEN_EGRESS: 0x12,
  OPEN_OK: 0x18,
  DATA: 0x20,
  CREDIT: 0x21,
  FIN: 0x22,
  RST: 0x23,
  RETARGET: 0x30,
  TCP_PROBE: 0x31,
  REPLY: 0x32,
} as const
export type MuxFrameType = (typeof MUX_FRAME)[keyof typeof MUX_FRAME]
export interface MuxFrame {
  readonly type: MuxFrameType
  readonly id: number
  readonly payload: Buffer
}
const FRAME_TYPES = new Map<number, MuxFrameType>(Object.values(MUX_FRAME).map(t => [t, t]))
const MUX_SYNC_MARKER = Buffer.from('KOVOMUX\u0001', 'latin1')
const EMPTY = Buffer.alloc(0)

export interface MuxCeilings {
  readonly maxFrameBytes: number
  readonly windowBytes: number
  readonly totalBufferBytes: number
}

export function encodeMuxFrame(type: MuxFrameType, id: number, payload: Buffer = EMPTY): Buffer {
  const frame = Buffer.allocUnsafe(MUX_HEADER_BYTES + payload.length)
  frame.writeUInt8(type, 0)
  frame.writeUInt32BE(id, 1)
  frame.writeUInt32BE(payload.length, 5)
  payload.copy(frame, MUX_HEADER_BYTES)
  return frame
}

export function encodeJsonPayload(body: unknown): Buffer {
  return Buffer.from(JSON.stringify(body), 'utf8')
}

/** `HELLO` / `HELLO_ACK` payload: sync marker + JSON body. */
export function encodeHelloPayload(body: unknown): Buffer {
  return Buffer.concat([MUX_SYNC_MARKER, encodeJsonPayload(body)])
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? Object.fromEntries(Object.entries(value))
    : null
}

/** Parsed JSON object of a control payload, or `null` when it is not a JSON object (callers fail closed). */
export function decodeJsonObject(payload: Buffer, skipBytes = 0): Record<string, unknown> | null {
  try {
    return asRecord(JSON.parse(payload.subarray(skipBytes).toString('utf8')))
  } catch (err) {
    if (err instanceof SyntaxError) return null
    throw err
  }
}

export function decodeHelloPayload(payload: Buffer): Record<string, unknown> | null {
  if (!payload.subarray(0, MUX_SYNC_MARKER.length).equals(MUX_SYNC_MARKER)) return null
  return decodeJsonObject(payload, MUX_SYNC_MARKER.length)
}

export type MuxViolation =
  | { readonly reason: 'unknown_frame_type'; readonly type: number }
  | { readonly reason: 'frame_too_large'; readonly length: number; readonly ceilingBytes: number }
type DecodeStep =
  | { readonly kind: 'frame'; readonly frame: MuxFrame }
  | { readonly kind: 'need_more' }
  | { readonly kind: 'violation'; readonly violation: MuxViolation }

/**
 * Incremental frame decoder. Starts (and, after any violation or explicit `resync()`, returns) in sync-scan mode:
 * bytes are discarded until a `syncType` frame carrying the sync marker is found. Buffered bytes stay bounded by one
 * frame plus one input chunk because the owner pauses input while a frame is held.
 */
export class MuxFrameDecoder {
  readonly #maxFrameBytes: number
  readonly #syncType: MuxFrameType
  #buf: Buffer = EMPTY
  #syncing = true
  /** Bytes dropped while resyncing (telemetry). */
  discardedBytes = 0

  constructor(maxFrameBytes: number, syncType: MuxFrameType) {
    this.#maxFrameBytes = maxFrameBytes
    this.#syncType = syncType
  }

  push(chunk: Buffer): void {
    this.#buf = this.#buf.length === 0 ? chunk : Buffer.concat([this.#buf, chunk])
  }

  resync(): void {
    this.#syncing = true
  }

  next(): DecodeStep {
    if (this.#syncing && !this.#scanForSync()) return { kind: 'need_more' }
    const buf = this.#buf
    if (buf.length < MUX_HEADER_BYTES) return { kind: 'need_more' }
    const [rawType, length, ceilingBytes] = [
      buf.readUInt8(0),
      buf.readUInt32BE(5),
      this.#maxFrameBytes,
    ]
    const type = FRAME_TYPES.get(rawType)
    if (type === undefined) return this.#violation({ reason: 'unknown_frame_type', type: rawType })
    if (length > ceilingBytes)
      return this.#violation({ reason: 'frame_too_large', length, ceilingBytes })
    if (buf.length < MUX_HEADER_BYTES + length) return { kind: 'need_more' }
    const payload = buf.subarray(MUX_HEADER_BYTES, MUX_HEADER_BYTES + length)
    this.#buf = buf.subarray(MUX_HEADER_BYTES + length)
    return { kind: 'frame', frame: { type, id: buf.readUInt32BE(1), payload } }
  }

  #violation(violation: MuxViolation): DecodeStep {
    this.#syncing = true
    this.#drop(1)
    return { kind: 'violation', violation }
  }

  #drop(bytes: number): void {
    this.discardedBytes += bytes
    this.#buf = this.#buf.subarray(bytes)
  }

  #scanForSync(): boolean {
    let from = MUX_HEADER_BYTES
    for (;;) {
      const at = this.#buf.indexOf(MUX_SYNC_MARKER, from)
      if (at < 0) {
        const keep = MUX_HEADER_BYTES + MUX_SYNC_MARKER.length - 1
        if (this.#buf.length > keep) this.#drop(this.#buf.length - keep)
        return false
      }
      const start = at - MUX_HEADER_BYTES
      const length = this.#buf.readUInt32BE(start + 5)
      const plausible = length >= MUX_SYNC_MARKER.length && length <= this.#maxFrameBytes
      if (this.#buf.readUInt8(start) === this.#syncType && plausible) {
        this.#drop(start)
        this.#syncing = false
        return true
      }
      from = at + 1
    }
  }
}

export type MuxOpenOutcome = { readonly ok: true } | { readonly ok: false; readonly code: string }
export type MuxSide = 'host' | 'relay'
type StreamPhase = 'opening' | 'open' | 'closed'
class MuxStream {
  readonly id: number
  readonly socket: Duplex
  phase: StreamPhase
  sendCredit: number
  recvAllowance: number
  unflushed = 0
  creditOwed = 0
  localFin = false
  remoteFin = false
  rstSeen = false
  localError: string | null = null
  settle: ((outcome: MuxOpenOutcome) => void) | null = null

  constructor(id: number, socket: Duplex, phase: StreamPhase, windowBytes: number) {
    this.id = id
    this.socket = socket
    this.phase = phase
    this.sendCredit = windowBytes
    this.recvAllowance = windowBytes
  }
}

export interface MuxSessionStats {
  readonly streams: number
  readonly inboundBufferedBytes: number
  readonly peakInboundBufferedBytes: number
  readonly outboundQueuedBytes: number
  readonly lateFrames: number
  readonly creditViolations: number
}

/**
 * Stream table + per-stream credit window + whole-mux inbound buffer accounting. Inbound DATA that would push the
 * bytes written-but-unflushed to local sockets past `totalBufferBytes` is refused with `'blocked'` (the owner holds
 * the frame and pauses its input), so the mux never buffers more than the registered ceiling.
 */
class MuxSession {
  readonly #out: Writable
  readonly #ceilings: MuxCeilings
  readonly #onRelief: () => void
  readonly #streams = new Map<number, MuxStream>()
  readonly #pendingAccepts = new Map<number, () => void>()
  #nextId: number
  #outBlocked = false
  #inboundBuffered = 0
  readonly #counters = { peakInboundBufferedBytes: 0, lateFrames: 0, creditViolations: 0 }
  #creditFlush: NodeJS.Immediate | null = null
  #disposed = false

  constructor(out: Writable, side: MuxSide, ceilings: MuxCeilings, onRelief: () => void) {
    this.#out = out
    this.#ceilings = ceilings
    this.#onRelief = onRelief
    this.#nextId = side === 'host' ? 2 : 1
  }

  get outputBlocked(): boolean {
    return this.#outBlocked
  }

  stats(): MuxSessionStats {
    const streams = this.#streams.size + this.#pendingAccepts.size
    const outboundQueuedBytes = this.#out.writableLength
    return {
      ...this.#counters,
      streams,
      inboundBufferedBytes: this.#inboundBuffered,
      outboundQueuedBytes,
    }
  }

  /** Raw frame write; control frames are never credit-gated (they are bounded by the request that caused them). */
  send(type: MuxFrameType, id: number, payload: Buffer = EMPTY): void {
    this.sendRaw(encodeMuxFrame(type, id, payload))
  }

  sendRaw(bytes: Buffer): void {
    if (this.#disposed || this.#out.destroyed || this.#out.writableEnded) return
    if (this.#out.write(bytes) || this.#outBlocked) return
    this.#outBlocked = true
    this.#out.once('drain', () => {
      this.#outBlocked = false
      for (const stream of this.#streams.values()) this.#pump(stream)
    })
  }

  /** Open a locally initiated stream bound to `socket`; resolves on the peer's `OPEN_OK` / `RST` (or a reset). */
  open(type: MuxFrameType, payload: Buffer, socket: Duplex): Promise<MuxOpenOutcome> {
    const id = this.#nextId
    const refused = this.#disposed
      ? 'mux_disposed'
      : id > 0xffff_fffd
        ? 'stream_ids_exhausted'
        : null
    if (refused) {
      socket.destroy()
      return Promise.resolve({ ok: false, code: refused })
    }
    this.#nextId += 2
    return new Promise(resolve => {
      const stream = this.#track(id, socket, 'opening')
      stream.settle = resolve
      this.send(type, id, payload)
    })
  }

  /** Reserve a peer-opened id; `false` = wrong parity or duplicate (a protocol violation the owner reports). */
  admitPeerOpen(id: number, onCancel: () => void): boolean {
    const peerParity = this.#nextId % 2 === 0 ? 1 : 0
    if (id % 2 !== peerParity || this.#streams.has(id) || this.#pendingAccepts.has(id)) return false
    this.#pendingAccepts.set(id, onCancel)
    return true
  }

  /** Bind an admitted peer stream to its local socket; `false` when the peer cancelled it meanwhile. */
  accept(id: number, socket: Duplex): boolean {
    if (!this.#pendingAccepts.delete(id) || this.#disposed) return false
    const stream = this.#track(id, socket, 'open')
    this.send(MUX_FRAME.OPEN_OK, id)
    this.#pump(stream)
    return true
  }

  refuse(id: number, code: string): void {
    if (this.#pendingAccepts.delete(id)) this.send(MUX_FRAME.RST, id, Buffer.from(code, 'utf8'))
  }

  /** Stream-plane frame dispatch; `'blocked'` = DATA does not fit the whole-mux buffer yet (retry on relief). */
  onFrame(frame: MuxFrame): 'ok' | 'blocked' {
    const { id, payload } = frame
    const cancel = frame.type === MUX_FRAME.RST ? this.#pendingAccepts.get(id) : undefined
    if (cancel && this.#pendingAccepts.delete(id)) {
      cancel()
      return 'ok'
    }
    const stream = this.#streams.get(id)
    if (!stream || stream.phase === 'closed') {
      this.#counters.lateFrames += 1
      return 'ok'
    }
    switch (frame.type) {
      case MUX_FRAME.OPEN_OK:
        if (stream.phase !== 'opening') return this.#violate(stream, 'unexpected_open_ok')
        stream.phase = 'open'
        stream.settle?.({ ok: true })
        stream.settle = null
        this.#pump(stream)
        return 'ok'
      case MUX_FRAME.DATA:
        return this.#onData(stream, payload)
      case MUX_FRAME.CREDIT: {
        const grant = payload.length === 4 ? payload.readUInt32BE(0) : -1
        if (grant < 0 || stream.sendCredit + grant > this.#ceilings.windowBytes) {
          return this.#violate(stream, 'credit_overflow')
        }
        stream.sendCredit += grant
        this.#pump(stream)
        return 'ok'
      }
      case MUX_FRAME.FIN:
        stream.remoteFin = true
        stream.socket.end()
        return 'ok'
      case MUX_FRAME.RST:
        stream.rstSeen = true
        this.#retire(stream, `peer_reset:${payload.toString('utf8')}`)
        return 'ok'
      default:
        return 'ok'
    }
  }

  /** Tear down every stream (epoch change, watchdog, violation, detach); pending opens settle with `code`. */
  resetAll(code: string): void {
    for (const cancel of this.#pendingAccepts.values()) cancel()
    this.#pendingAccepts.clear()
    for (const stream of [...this.#streams.values()]) {
      stream.rstSeen = true
      this.#retire(stream, code)
    }
  }

  dispose(code: string): void {
    this.resetAll(code)
    this.#disposed = true
    if (this.#creditFlush) clearImmediate(this.#creditFlush)
    this.#creditFlush = null
  }

  #track(id: number, socket: Duplex, phase: StreamPhase): MuxStream {
    const stream = new MuxStream(id, socket, phase, this.#ceilings.windowBytes)
    this.#streams.set(id, stream)
    socket.on('readable', () => this.#pump(stream))
    socket.on('end', () => {
      if (stream.phase !== 'open' || stream.localFin) return
      stream.localFin = true
      this.send(MUX_FRAME.FIN, id)
    })
    socket.on('error', (err: NodeJS.ErrnoException) => {
      stream.localError = `local_error:${err.code ?? err.name}`
    })
    socket.on('close', () => {
      if (stream.phase === 'closed') return
      const graceful = stream.localFin && stream.remoteFin
      if (!graceful && !stream.rstSeen) {
        this.send(MUX_FRAME.RST, id, Buffer.from(stream.localError ?? 'local_closed', 'utf8'))
      }
      this.#retire(stream, stream.localError ?? 'local_closed')
    })
    return stream
  }

  #pump(stream: MuxStream): void {
    const max = this.#ceilings.maxFrameBytes
    const sendable = (): boolean =>
      stream.phase === 'open' && !stream.localFin && stream.sendCredit > 0
    while (sendable() && !this.#outBlocked) {
      const chunk: unknown = stream.socket.read()
      if (chunk === null) return
      const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), 'utf8')
      const take = Math.min(bytes.length, stream.sendCredit)
      if (take < bytes.length) stream.socket.unshift(bytes.subarray(take))
      stream.sendCredit -= take
      for (let at = 0; at < take; at += max) {
        this.send(MUX_FRAME.DATA, stream.id, bytes.subarray(at, Math.min(take, at + max)))
      }
    }
  }

  #onData(stream: MuxStream, payload: Buffer): 'ok' | 'blocked' {
    if (stream.phase !== 'open' || stream.remoteFin) return this.#violate(stream, 'data_phase')
    if (payload.length > stream.recvAllowance) return this.#violate(stream, 'credit_exceeded')
    if (this.#inboundBuffered + payload.length > this.#ceilings.totalBufferBytes) return 'blocked'
    const length = payload.length
    stream.recvAllowance -= length
    stream.unflushed += length
    this.#inboundBuffered += length
    const counters = this.#counters
    counters.peakInboundBufferedBytes = Math.max(
      counters.peakInboundBufferedBytes,
      this.#inboundBuffered,
    )
    stream.socket.write(payload, () => {
      if (stream.phase === 'closed') return
      stream.unflushed -= length
      this.#inboundBuffered -= length
      stream.creditOwed += length
      this.#scheduleCreditFlush()
      this.#onRelief()
    })
    return 'ok'
  }

  #violate(stream: MuxStream, code: string): 'ok' {
    this.#counters.creditViolations += 1
    this.send(MUX_FRAME.RST, stream.id, Buffer.from(code, 'utf8'))
    stream.rstSeen = true
    this.#retire(stream, code)
    return 'ok'
  }

  #retire(stream: MuxStream, code: string): void {
    if (stream.phase === 'closed') return
    stream.phase = 'closed'
    this.#inboundBuffered -= stream.unflushed
    stream.unflushed = 0
    this.#streams.delete(stream.id)
    stream.settle?.({ ok: false, code })
    stream.settle = null
    if (!stream.socket.destroyed && !(stream.localFin && stream.remoteFin)) stream.socket.destroy()
    this.#onRelief()
  }

  #scheduleCreditFlush(): void {
    if (this.#creditFlush || this.#disposed) return
    this.#creditFlush = setImmediate(() => {
      this.#creditFlush = null
      for (const stream of this.#streams.values()) {
        if (stream.creditOwed === 0 || stream.remoteFin) continue
        const grant = Buffer.allocUnsafe(4)
        grant.writeUInt32BE(stream.creditOwed, 0)
        stream.recvAllowance += stream.creditOwed
        stream.creditOwed = 0
        this.send(MUX_FRAME.CREDIT, stream.id, grant)
      }
    })
  }
}

export interface MuxChannelIo {
  readonly input: Readable
  readonly output: Writable
}
export interface MuxChannelHooks {
  /** Every non-stream-plane frame (HELLO*, OPEN_*, RETARGET, TCP_PROBE, REPLY). */
  control(frame: MuxFrame): void
  violation(violation: MuxViolation): void
  /** Watchdog: nothing arrived for `deadAfterMs` while input was not paused for backpressure. */
  dead(): void
  closed(cause: string): void
}
const isStreamPlane = (type: MuxFrameType): boolean =>
  type >= MUX_FRAME.OPEN_OK && type <= MUX_FRAME.RST

/**
 * One side of the mux over a stdio pair: decoder + session + input backpressure + heartbeat watchdog. The watchdog
 * is disarmed while input is paused for whole-mux backpressure, so a stalled local reader never reads as a dead peer.
 */
export class MuxChannel {
  readonly session: MuxSession
  readonly #io: MuxChannelIo
  readonly #decoder: MuxFrameDecoder
  readonly #hooks: MuxChannelHooks
  #held: MuxFrame | null = null
  #pausedForPressure = false
  #lastInboundAt = Date.now()
  #liveness: NodeJS.Timeout | null = null
  #disposed = false

  constructor(io: MuxChannelIo, side: MuxSide, ceilings: MuxCeilings, hooks: MuxChannelHooks) {
    this.#io = io
    this.#hooks = hooks
    this.#decoder = new MuxFrameDecoder(
      ceilings.maxFrameBytes,
      side === 'host' ? MUX_FRAME.HELLO_ACK : MUX_FRAME.HELLO,
    )
    this.session = new MuxSession(io.output, side, ceilings, () => this.#relieve())
    this.#wire('on')
  }

  get decoderDiscardedBytes(): number {
    return this.#decoder.discardedBytes
  }

  #wire(mode: 'on' | 'off'): void {
    const { input, output } = this.#io
    input[mode]('data', this.#onData)[mode]('end', this.#onInputEnd)[mode]('error', this.#onIoError)
    output[mode]('error', this.#onIoError)[mode]('close', this.#onOutputClose)
  }

  resync(): void {
    this.#held = null
    this.#decoder.resync()
  }

  startLiveness(heartbeatIntervalMs: number, deadAfterMs: number): void {
    this.stopLiveness()
    this.#lastInboundAt = Date.now()
    this.#liveness = setInterval(() => {
      if (this.#pausedForPressure) this.#lastInboundAt = Date.now()
      else if (Date.now() - this.#lastInboundAt > deadAfterMs) {
        this.#lastInboundAt = Date.now()
        this.#hooks.dead()
      }
      if (!this.#disposed && !this.session.outputBlocked) this.session.send(MUX_FRAME.HEARTBEAT, 0)
    }, heartbeatIntervalMs)
    this.#liveness.unref()
  }

  stopLiveness(): void {
    if (this.#liveness) clearInterval(this.#liveness)
    this.#liveness = null
  }

  dispose(code: string): void {
    if (this.#disposed) return
    this.#disposed = true
    this.stopLiveness()
    this.#wire('off')
    this.session.dispose(code)
  }

  readonly #onData = (chunk: Buffer): void => {
    this.#lastInboundAt = Date.now()
    this.#decoder.push(chunk)
    this.#drain()
  }

  readonly #onInputEnd = (): void => this.#hooks.closed('input_ended')
  readonly #onOutputClose = (): void => this.#hooks.closed('output_closed')
  readonly #onIoError = (err: NodeJS.ErrnoException): void => {
    this.#hooks.closed(`io_error:${err.code ?? err.name}`)
  }

  #relieve(): void {
    if (!this.#pausedForPressure || this.#disposed) return
    this.#drain()
  }

  #drain(): void {
    while (!this.#disposed) {
      const frame = this.#held ?? this.#nextFrame()
      if (!frame) break
      this.#held = null
      if (isStreamPlane(frame.type)) {
        if (this.session.onFrame(frame) === 'blocked') {
          this.#held = frame
          this.#pausedForPressure = true
          this.#io.input.pause()
          return
        }
      } else if (frame.type !== MUX_FRAME.HEARTBEAT) this.#hooks.control(frame)
    }
    if (this.#pausedForPressure && !this.#disposed) {
      this.#pausedForPressure = false
      this.#io.input.resume()
    }
  }

  #nextFrame(): MuxFrame | null {
    for (;;) {
      const step = this.#decoder.next()
      if (step.kind === 'frame') return step.frame
      if (step.kind === 'need_more') return null
      this.#hooks.violation(step.violation)
    }
  }
}

// ---- relay runtime (container side) ----
export type LabRelayRole = 'runtime' | 'build'
export interface LabRelayExtListener {
  readonly service: string
  readonly port: number
}
/** Role-shaped listeners: runtime relays front the c57 ext services, build relays front the egress proxy. */
export type LabRelayListeners =
  | { readonly role: 'runtime'; readonly ext: readonly LabRelayExtListener[] }
  | { readonly role: 'build'; readonly egressPort: number }
export interface LabRelayConfig {
  readonly listeners: LabRelayListeners
  readonly listenHost: string
  readonly ceilings: MuxCeilings
}
export type RelayDialResult =
  | { readonly ok: true; readonly socket: Duplex }
  | { readonly ok: false; readonly code: string }
export type RelayDial = (
  host: string,
  port: number,
  signal: AbortSignal,
) => Promise<RelayDialResult>

/** Production dial: a half-open-capable TCP connection inside the relay's lab network namespace. */
export const tcpRelayDial: RelayDial = (host, port, signal) =>
  new Promise(resolve => {
    if (signal.aborted) return resolve({ ok: false, code: 'aborted' })
    const socket = connect({ host, port, allowHalfOpen: true })
    const settle = (result: RelayDialResult): void => {
      signal.removeEventListener('abort', onAbort)
      resolve(result)
    }
    const onAbort = (): void => {
      socket.destroy()
      settle({ ok: false, code: 'aborted' })
    }
    signal.addEventListener('abort', onAbort, { once: true })
    socket.once('connect', () => settle({ ok: true, socket }))
    socket.once('error', (err: NodeJS.ErrnoException) =>
      settle({ ok: false, code: err.code ?? err.name }),
    )
  })

const RELAY_TARGET_HOST = /^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$/
const isValidPort = (value: unknown): value is number =>
  typeof value === 'number' && Number.isInteger(value) && value >= 0 && value <= 65_535
function parseHostPort(
  body: Record<string, unknown> | null,
): { host: string; port: number } | null {
  const { host, port } = body ?? {}
  if (typeof host !== 'string' || !RELAY_TARGET_HOST.test(host)) return null
  return isValidPort(port) && port > 0 ? { host, port } : null
}
function positiveInt(value: unknown): number | null {
  return typeof value === 'number' && Number.isInteger(value) && value > 0 ? value : null
}

type TrackedServer = Server & { closeAllConnections(): void }
/** Half-open TCP listener whose `closeAllConnections()` (the `node:http` teardown contract) destroys live sockets. */
function trackedServer(onSocket: (socket: Socket) => void): TrackedServer {
  const sockets = new Set<Socket>()
  const server = createServer({ allowHalfOpen: true }, socket => {
    sockets.add(socket)
    socket.once('close', () => sockets.delete(socket))
    onSocket(socket)
  })
  const closeAllConnections = (): void => {
    for (const socket of sockets) socket.destroy()
    sockets.clear()
  }
  return Object.assign(server, { closeAllConnections })
}

/** A relay over a stdio pair (`process.stdin` / `process.stdout` in the container; stream pairs in tests). */
export class LabRelay {
  /** Bound listener ports (`port: 0` requests resolve to the kernel-assigned port). */
  readonly ready: Promise<{ ext: Record<string, number>; egress: number | null }>
  readonly #config: LabRelayConfig
  readonly #dial: RelayDial
  readonly #channel: MuxChannel
  readonly #servers: TrackedServer[] = []
  readonly #probes = new Set<AbortController>()
  #nonce: string | null = null
  #target: { host: string; port: number } | null = null

  constructor(config: LabRelayConfig, io: MuxChannelIo, dial: RelayDial) {
    this.#config = config
    this.#dial = dial
    this.#channel = new MuxChannel(io, 'relay', config.ceilings, {
      control: frame => this.#onControl(frame),
      violation: () => this.#desync('framing_violation'),
      dead: () => this.#desync('host_silent'),
      closed: () => void this.close(),
    })
    this.ready = this.#listenAll()
  }

  stats(): MuxSessionStats & { epochNonce: string | null; target: string | null } {
    const target = this.#target ? `${this.#target.host}:${this.#target.port}` : null
    return { ...this.#channel.session.stats(), epochNonce: this.#nonce, target }
  }

  async #listenAll(): Promise<{ ext: Record<string, number>; egress: number | null }> {
    const listeners = this.#config.listeners
    const egressPort = listeners.role === 'build' ? listeners.egressPort : null
    if (egressPort !== null)
      return { ext: {}, egress: await this.#listen(MUX_FRAME.OPEN_EGRESS, EMPTY, egressPort) }
    const ext: Record<string, number> = {}
    for (const { service, port } of listeners.role === 'runtime' ? listeners.ext : []) {
      ext[service] = await this.#listen(MUX_FRAME.OPEN_EXT, Buffer.from(service, 'utf8'), port)
    }
    return { ext, egress: null }
  }

  async close(): Promise<void> {
    for (const probe of this.#probes) probe.abort()
    this.#probes.clear()
    this.#channel.dispose('relay_closed')
    const servers = this.#servers.splice(0)
    for (const server of servers) server.closeAllConnections()
    await Promise.all(servers.map(server => new Promise<void>(done => server.close(() => done()))))
  }

  #listen(type: MuxFrameType, payload: Buffer, port: number): Promise<number> {
    const server = trackedServer(socket => {
      if (this.#nonce === null) return void socket.destroy()
      void this.#channel.session.open(type, payload, socket)
    })
    this.#servers.push(server)
    return new Promise((resolve, reject) => {
      server.once('error', reject)
      server.listen(port, this.#config.listenHost, () =>
        resolve((server.address() as AddressInfo).port),
      )
    })
  }

  #desync(code: string): void {
    this.#nonce = null
    this.#channel.stopLiveness()
    this.#channel.session.resetAll(code)
    this.#channel.resync()
  }

  #reply(id: number, body: Record<string, unknown>): void {
    this.#channel.session.send(MUX_FRAME.REPLY, id, encodeJsonPayload(body))
  }

  #onControl(frame: MuxFrame): void {
    const session = this.#channel.session
    switch (frame.type) {
      case MUX_FRAME.HELLO:
        return this.#onHello(frame)
      case MUX_FRAME.OPEN_INGRESS: {
        const abort = new AbortController()
        if (!session.admitPeerOpen(frame.id, () => abort.abort()))
          return this.#desync('stream_id_violation')
        return void this.#acceptIngress(frame.id, abort.signal)
      }
      case MUX_FRAME.RETARGET: {
        const target = parseHostPort(decodeJsonObject(frame.payload))
        if (!target) return this.#reply(frame.id, { ok: false, code: 'invalid_target' })
        this.#target = target
        return this.#reply(frame.id, { ok: true, host: target.host, port: target.port })
      }
      case MUX_FRAME.TCP_PROBE:
        return void this.#probe(frame)
      case MUX_FRAME.OPEN_EXT:
      case MUX_FRAME.OPEN_EGRESS:
        if (session.admitPeerOpen(frame.id, () => undefined))
          session.refuse(frame.id, 'relay_only_open')
        return
      default:
        return
    }
  }

  #onHello(frame: MuxFrame): void {
    const body = decodeHelloPayload(frame.payload)
    const nonce = typeof body?.nonce === 'string' ? body.nonce : null
    const epoch = positiveInt(body?.epoch)
    const intervalMs = positiveInt(body?.heartbeatIntervalMs)
    const deadMs = positiveInt(body?.deadAfterMs)
    if (!nonce || !epoch || !intervalMs || !deadMs) return this.#desync('hello_malformed')
    if (nonce !== this.#nonce) {
      this.#channel.session.resetAll('epoch_reset')
      this.#nonce = nonce
      this.#channel.startLiveness(intervalMs, deadMs)
    }
    const ack = encodeHelloPayload({ nonce, epoch, role: this.#config.listeners.role })
    this.#channel.session.send(MUX_FRAME.HELLO_ACK, 0, ack)
  }

  async #acceptIngress(id: number, signal: AbortSignal): Promise<void> {
    const session = this.#channel.session
    const target = this.#target
    if (this.#config.listeners.role !== 'runtime') return session.refuse(id, 'role_denied')
    if (!target) return session.refuse(id, 'no_target')
    const dialed = await this.#dial(target.host, target.port, signal)
    if (!dialed.ok) return session.refuse(id, `dial_failed:${dialed.code}`)
    if (!session.accept(id, dialed.socket)) dialed.socket.destroy()
  }

  async #probe(frame: MuxFrame): Promise<void> {
    const body = decodeJsonObject(frame.payload)
    const target = parseHostPort(body)
    const timeoutMs = positiveInt(body?.timeoutMs)
    if (!target || !timeoutMs) return this.#reply(frame.id, { ok: false, code: 'invalid_probe' })
    const abort = new AbortController()
    this.#probes.add(abort)
    const timer = setTimeout(() => abort.abort(), timeoutMs)
    const dialed = await this.#dial(target.host, target.port, abort.signal)
    clearTimeout(timer)
    this.#probes.delete(abort)
    if (dialed.ok) dialed.socket.destroy()
    const code = dialed.ok ? null : dialed.code
    this.#reply(
      frame.id,
      code === null ? { ok: true, reachable: true } : { ok: true, reachable: false, code },
    )
  }
}

function isExtListener(value: LabRelayExtListener | null): value is LabRelayExtListener {
  return value !== null
}

/** The relay's single argv operand: the host-built JSON `LabRelayConfig` (ceilings from registered budgets). */
function parseRelayConfig(raw: string | undefined): LabRelayConfig | null {
  const body = raw === undefined ? null : decodeJsonObject(Buffer.from(raw, 'utf8'))
  const limits = asRecord(body?.ceilings)
  const listeners = asRecord(body?.listeners)
  const maxFrameBytes = positiveInt(limits?.maxFrameBytes)
  const windowBytes = positiveInt(limits?.windowBytes)
  const totalBufferBytes = positiveInt(limits?.totalBufferBytes)
  const listenHost = body?.listenHost
  if (!maxFrameBytes || !windowBytes || !totalBufferBytes || typeof listenHost !== 'string')
    return null
  if (!(maxFrameBytes < windowBytes && windowBytes < totalBufferBytes)) return null
  const base = { listenHost, ceilings: { maxFrameBytes, windowBytes, totalBufferBytes } }
  if (listeners?.role === 'build') {
    const egressPort = listeners.egressPort
    return isValidPort(egressPort) ? { ...base, listeners: { role: 'build', egressPort } } : null
  }
  if (listeners?.role !== 'runtime' || !Array.isArray(listeners.ext)) return null
  const ext = listeners.ext.map(asRecord).map(entry => {
    const service = entry?.service
    return typeof service === 'string' && isValidPort(entry?.port)
      ? { service, port: entry.port }
      : null
  })
  return ext.every(isExtListener) ? { ...base, listeners: { role: 'runtime', ext } } : null
}

function isMainModule(): boolean {
  const entry = process.argv[1]
  const self = fileURLToPath(import.meta.url)
  if (entry === undefined || basename(entry) !== basename(self)) return false
  return realpathSync(entry) === realpathSync(self)
}

if (isMainModule()) {
  const config = process.argv.length === 3 ? parseRelayConfig(process.argv[2]) : null
  if (!config) process.exit(2)
  const relay = new LabRelay(config, { input: process.stdin, output: process.stdout }, tcpRelayDial)
  relay.ready.catch(() => process.exit(1))
  process.stdin.once('end', () => void relay.close().then(() => process.exit(0)))
}
