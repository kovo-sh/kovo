/**
 * C107 W0: the broker's interactive full-duplex WebSocket session (`open` / `send` / `recv` / `close`) over the one
 * RFC 6455 {@link WebSocketSession} dialer and the bounded {@link FrameLog}. The one-shot raw probe
 * (`broker-ws.ts` `defaultWsTransport`) is a script over this session, so there is one live WS path.
 *
 * - **Concurrency.** The session lives inside the broker's single WS hop, so it holds that hop's per-origin
 *   concurrency slot until the hop releases; no per-round socket count is invented here.
 * - **Quiesce.** The upgrade's own mutating hop is released as soon as the HTTP `101` response settles
 *   ({@link WsMutationGate.releaseUpgrade}): an idle socket never blocks a foreign exclusive drain. Every client frame
 *   re-enters the gate BEFORE its bytes leave and holds that mutation window across `[sendTick, correlatedReplyTick]`:
 *   until the first received frame echoing the frame's host-minted correlation nonce, or until close when the frame
 *   carries none ({@link WsFrameCorrelation}). No application dialect (envelope position, `id` field) is assumed.
 * - **Plane-1.** Every frame is recorded on the run's host wire timeline as it crosses the wire
 *   ({@link WsLiveTimeline}): a frame's hold is entered before its send tick and released only after the correlated
 *   reply's tick was recorded, so the window covers `[sendTick, replyTick]` in host order.
 * - **Teardown.** `close()` is idempotent and structurally a round socket handle (`{ close(): void }`), so a round's
 *   `openWsSockets` teardown set can own the session; it releases every open mutation window.
 */
import { randomBytes } from 'node:crypto'
import { assertNever } from '../../../shared/run-status.ts'
import { isErr, ok, type Result } from '../../core/fx/result.ts'
import type { PublicAddress } from './broker-types.ts'
import type { WireReplyHook } from './broker-ws-script.ts'
import {
  FrameLog,
  type WsAssembledMessage,
  type WsCaptureAccounting,
  WebSocketSession,
  type WsSessionFailure,
  wsNegotiatedSubprotocolOf,
  type WsSessionOptions,
  type WsWireFrame,
} from './transport-websocket.ts'

/** One admitted origin-mutation hop of the broker's origin quiesce barrier. */
interface WsMutationHold {
  release(): void
}

/** The broker's origin quiesce barrier as a live WS session sees it (`broker-ws.ts` wires it). */
export interface WsMutationGate {
  /** Release the upgrade's own mutating hop (idempotent): called once the HTTP upgrade response settled. */
  releaseUpgrade(): void
  /**
   * Judge one client frame of a socket whose handshake selected `negotiatedSubprotocol`, then enter its mutating hop;
   * resolves once the barrier admits it, rejects on refusal.
   */
  enterFrame(
    signal: AbortSignal,
    frame: WsOutboundFrame,
    negotiatedSubprotocol: string | null,
  ): Promise<WsMutationHold>
}

/** Host handshake facts of an upgrade (the {@link WebSocketSession} handshake view). */
type WsUpgradeHandshake = WebSocketSession['handshake']

/** The run's live Plane-1 timeline of one conversation (`broker-ws-plane1-custody.ts` `LiveWsConversation`). */
export interface WsLiveTimeline {
  /** The upgrade response settled (any status): attest the upgrade and record its open event. */
  upgraded(handshake: WsUpgradeHandshake): void
  /** Record one frame on the host wire timeline as it crosses the wire. */
  frame(frame: WsWireFrame): void
}

/** Host-side live hooks every broker WS wire receives (`WebsocketTransport` options `live`). */
export interface WsLiveHooks {
  readonly gate: WsMutationGate
  readonly timeline: WsLiveTimeline
  /** Answers each received message of an interactive raw conversation; `null`: only the planned messages are sent. */
  readonly reply: WireReplyHook | null
}

declare const wsCorrelationNonceBrand: unique symbol

/** A correlation nonce minted only by {@link BrokerWsSession.mintCorrelationNonce} (host CSPRNG). */
type WsCorrelationNonce = string & { readonly [wsCorrelationNonceBrand]: true }

/**
 * How a client frame's mutation window closes: at the first received frame echoing the host-minted `nonce`, or at
 * close (a frame with no echoable nonce keeps the origin quiesced for the rest of the conversation: fail closed).
 */
type WsFrameCorrelation =
  | { readonly kind: 'nonce_echo'; readonly nonce: WsCorrelationNonce }
  | { readonly kind: 'until_close' }

/** One outbound frame (opcode + exact payload bytes). */
interface WsOutboundFrame {
  readonly opcode: 'text' | 'binary'
  readonly data: Buffer
}

type FrameBudgetExhausted = NonNullable<ReturnType<FrameLog['record']>>

/** Every outcome but `sent`: the frame never left. */
type WsSendOutcome =
  | { readonly kind: 'sent' }
  | { readonly kind: 'budget_exhausted'; readonly exhausted: FrameBudgetExhausted }
  /** The client had given the session up before the frame could leave. */
  | { readonly kind: 'session_failed'; readonly failure: WsSessionFailure }
  /** The target, a socket error or our own close had ended the session before the frame could leave. */
  | { readonly kind: 'closed' }

type WsRecvOutcome =
  | { readonly kind: 'message'; readonly message: WsAssembledMessage }
  | { readonly kind: 'budget_exhausted'; readonly exhausted: FrameBudgetExhausted }
  /**
   * What the target sent failed the session (bytes over its budget are counted in {@link BrokerWsSession.accounting}).
   * Every message already received stays logged.
   */
  | { readonly kind: 'session_failed'; readonly failure: WsSessionFailure }
  /** Timeout, close, or socket error (see {@link BrokerWsSession.socketError}). */
  | { readonly kind: 'idle' }

interface BrokerWsSessionOptions {
  readonly session: WsSessionOptions & {
    readonly signal: AbortSignal
    readonly logicalHost: string | null
  }
  /** Frame log ceiling (sent + received frames); the byte ceiling is `session.maxBufferedBytes`. */
  readonly maxLoggedFrames: number
  readonly live: WsLiveHooks
}

interface OpenWindow {
  readonly nonce: Buffer | null
  readonly hold: WsMutationHold
}

export class BrokerWsSession {
  readonly log: FrameLog
  readonly #session: WebSocketSession
  readonly #live: WsLiveHooks
  readonly #signal: AbortSignal
  readonly #open: OpenWindow[] = []
  #closed = false

  private constructor(session: WebSocketSession, options: BrokerWsSessionOptions) {
    this.#session = session
    this.#live = options.live
    this.#signal = options.session.signal
    this.log = new FrameLog(options.maxLoggedFrames, options.session.maxBufferedBytes)
  }

  /**
   * Dial + upgrade. The upgrade's mutating hop is released and the upgrade recorded on the live timeline once the
   * upgrade response settled; a non-accepted upgrade is returned closed. Dial failures reject (nothing settled).
   */
  static async open(
    url: URL,
    address: PublicAddress,
    options: BrokerWsSessionOptions,
  ): Promise<BrokerWsSession> {
    const session = await WebSocketSession.connect(url, address, options.session)
    const live = new BrokerWsSession(session, options)
    options.live.gate.releaseUpgrade()
    options.live.timeline.upgraded(session.handshake)
    if (session.handshake.verdict.kind !== 'accepted') live.close()
    return live
  }

  get handshake(): WsUpgradeHandshake {
    return this.#session.handshake
  }

  get closeInfo(): WebSocketSession['closeInfo'] {
    return this.#session.closeInfo
  }

  get closeFrameReceived(): boolean {
    return this.#session.closeFrameReceived
  }

  get socketError(): Error | undefined {
    return this.#session.socketError
  }

  get isOpen(): boolean {
    return !this.#closed && this.#session.isOpen
  }

  /** Mint a correlation nonce a caller embeds in a frame it sends with `{ kind: 'nonce_echo', nonce }`. */
  mintCorrelationNonce(): WsCorrelationNonce {
    return `kovo-wsc-${randomBytes(12).toString('hex')}` as WsCorrelationNonce
  }

  /** Capture accounting: frames the log refused plus bytes a session byte-budget failure released. */
  accounting(): WsCaptureAccounting {
    return this.log.accountingOf(this.#session)
  }

  /**
   * Send one client frame: enter the origin mutation gate first, then log, record on the timeline, and write. A frame
   * the log refuses, or whose session ended first, is never sent (its hold is released). A `nonce_echo` frame must
   * carry its nonce bytes.
   */
  async send(frame: WsOutboundFrame, correlation: WsFrameCorrelation): Promise<WsSendOutcome> {
    const nonce = correlationBytes(correlation)
    if (nonce !== null && !frame.data.includes(nonce)) {
      throw new Error('WebSocket correlation nonce is not carried by the frame it correlates.')
    }
    if (!this.isOpen) return this.#ended()
    const negotiated = wsNegotiatedSubprotocolOf(this.handshake.verdict)
    const hold = await this.#live.gate.enterFrame(this.#signal, frame, negotiated)
    if (!this.isOpen) {
      hold.release()
      return this.#ended()
    }
    const exhausted = this.log.record('sent', frame, Date.now())
    if (exhausted) {
      hold.release()
      return { kind: 'budget_exhausted', exhausted }
    }
    this.#live.timeline.frame(this.log.frames[this.log.frames.length - 1]!)
    this.#open.push({ nonce, hold })
    try {
      if (frame.opcode === 'binary') await this.#session.sendBinary(frame.data)
      else await this.#session.sendText(frame.data.toString('utf8'))
    } catch (err) {
      this.close()
      throw err
    }
    return { kind: 'sent' }
  }

  /** Why a session that is no longer open takes no frame. */
  #ended(): WsSendOutcome {
    const { failure } = this.#session
    return failure === null ? { kind: 'closed' } : { kind: 'session_failed', failure }
  }

  /** Receive one complete application message, log it, record it, and settle every window whose nonce it echoes. */
  async recv(timeoutMs: number): Promise<WsRecvOutcome> {
    const read = await this.#session.nextMessage(timeoutMs)
    if (isErr(read)) return { kind: 'session_failed', failure: read.error }
    const message = read.value
    if (!message) return { kind: 'idle' }
    const exhausted = this.log.record('received', message, message.timestamp)
    if (exhausted) return { kind: 'budget_exhausted', exhausted }
    this.#live.timeline.frame(this.log.frames[this.log.frames.length - 1]!)
    for (let i = this.#open.length - 1; i >= 0; i -= 1) {
      const window = this.#open[i]!
      if (window.nonce === null || !message.data.includes(window.nonce)) continue
      this.#open.splice(i, 1)
      window.hold.release()
    }
    return { kind: 'message', message }
  }

  /**
   * Listen for one more message past the reader's frame budget WITHOUT logging it: an arrival is counted as an
   * uncaptured frame (`truncatedFrames` / `truncatedBytes`), so the capture is a cut and the log never exceeds the
   * caller's `maxFrames`. Returns true when a message arrived.
   */
  async recvUncaptured(timeoutMs: number): Promise<Result<boolean, WsSessionFailure>> {
    const read = await this.#session.nextMessage(timeoutMs)
    if (isErr(read)) return read
    if (!read.value) return ok(false)
    this.log.uncaptured(read.value.data.length)
    return ok(true)
  }

  /** Close the socket (idempotent) and release every still-open mutation window at close. */
  close(code = 1000, reason = ''): void {
    if (!this.#closed) {
      this.#closed = true
      this.#session.close(code, reason)
    }
    for (const window of this.#open.splice(0)) window.hold.release()
  }
}

function correlationBytes(correlation: WsFrameCorrelation): Buffer | null {
  switch (correlation.kind) {
    case 'nonce_echo':
      return Buffer.from(correlation.nonce, 'utf8')
    case 'until_close':
      return null
    default:
      return assertNever(correlation)
  }
}

/** Fail-closed budget report: the dropped frames/bytes are surfaced, never silently truncated. */
export function wsBudgetErrorOf(log: FrameLog, exhausted: FrameBudgetExhausted): string {
  const budget = exhausted === 'byte_budget_exhausted' ? 'byte' : 'frame'
  return `WebSocket ${budget} budget exhausted (${log.truncatedFrames} frame(s) / ${log.truncatedBytes} byte(s) not recorded).`
}

/** The conversation `error` of a client frame that did not leave; `null` for one that did. */
export function wsSendErrorOf(log: FrameLog, outcome: WsSendOutcome): string | null {
  switch (outcome.kind) {
    case 'sent':
      return null
    case 'budget_exhausted':
      return wsBudgetErrorOf(log, outcome.exhausted)
    case 'session_failed':
      return outcome.failure.message
    case 'closed':
      return 'WebSocket session is closed'
    default:
      return assertNever(outcome, 'WsSendOutcome')
  }
}
