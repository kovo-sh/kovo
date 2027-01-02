/**
 * The raw script of one broker WebSocket conversation (`broker-ws.ts` `defaultWsTransport`): the planned client messages,
 * then, for an interactive conversation, whatever its host hook answers each received message with ({@link WsReplyHook}).
 * No application protocol is known here: the hook alone decides what a message means.
 */
import { type NamedSecret, redactExactValues } from '../../redact.ts'
import { STREAM_CAPTURE_BUDGETS } from '../../core/budgets/run-safety-budgets-transport.ts'
import type { WebsocketTransport } from './broker-ws.ts'
import type { WsReaderStop } from './broker-ws-frame-horizon.ts'
import { type BrokerWsSession, wsBudgetErrorOf, wsSendErrorOf } from './broker-ws-session.ts'
import { BrokerDenied } from './broker-types.ts'
import { hasDestructiveContent } from './request-admission.ts'
import type { WsAssembledMessage, WsWireFrame } from './transport-websocket.ts'
import { graphqlWsFrameType } from './ws-broker.ts'

const WS_BUDGETS = STREAM_CAPTURE_BUDGETS.ws

/**
 * One outbound WebSocket message: a string is a text frame (opcode `0x1`); `{ binaryBase64 }` is a binary frame
 * (opcode `0x2`) carrying the decoded bytes. JSON-safe so the request survives every port / record boundary.
 */
export type WsOutboundMessage = string | { readonly binaryBase64: string }

function isWsBinaryMessage(
  message: WsOutboundMessage,
): message is { readonly binaryBase64: string } {
  return typeof message !== 'string'
}

/** Wire bytes + opcode of an outbound message. */
export function outboundFrameOf(message: WsOutboundMessage): {
  readonly opcode: 'text' | 'binary'
  readonly data: Buffer
} {
  return isWsBinaryMessage(message)
    ? { opcode: 'binary', data: Buffer.from(message.binaryBase64, 'base64') }
    : { opcode: 'text', data: Buffer.from(message) }
}

/** Admission text view: binary bytes are scanned (UTF-8 decoded) by the same destructive denylist as text frames. */
export function admissionTextOf(message: WsOutboundMessage): string {
  return isWsBinaryMessage(message) ? outboundFrameOf(message).data.toString('utf8') : message
}

/** Recorded text view of one wire frame: UTF-8 text, or the binary payload base64-encoded. */
export function wsFrameText(frame: Pick<WsWireFrame, 'opcode' | 'rawBytes'>): string {
  return frame.rawBytes.toString(frame.opcode === 'binary' ? 'base64' : 'utf8')
}

/** One message the target sent, as the host hook reads it: every secret the host holds cut out byte for byte (a token the
 * target itself issued stays readable, or no message could return it), binary bytes base64-encoded. */
export interface WsReceivedMessage {
  readonly opcode: 'text' | 'binary'
  readonly data: string
}

/**
 * Host-only hook of an interactive conversation, called once per received message in wire order: the message to send next,
 * or `null` to send none. A rejection ends the conversation with its text.
 */
export type WsReplyHook = (message: WsReceivedMessage) => Promise<WsOutboundMessage | null>

export type WireReplyHook = (message: WsAssembledMessage) => Promise<WsOutboundMessage | null>

/**
 * `hook` behind the checks every planned message passes before the dial: it never reads a secret the host holds, and its answer is
 * held to the destructive denylist (the live session judges and gates the frame itself as it is sent).
 */
export function admittedReplyHook(
  hook: WsReplyHook | undefined,
  secretsOf: () => readonly NamedSecret[],
): WireReplyHook | null {
  if (hook === undefined) return null
  return async ({ opcode, data }) => {
    const text = wsFrameText({ opcode, rawBytes: data })
    const reply = await hook({ opcode, data: redactExactValues(text, secretsOf()) })
    if (reply !== null && hasDestructiveContent(admissionTextOf(reply)))
      throw new BrokerDenied('WebSocket message blocked by the destructive-payload denylist.')
    return reply
  }
}

type TimedReply =
  | { readonly kind: 'answered'; readonly message: WsOutboundMessage | null }
  | { readonly kind: 'deadline' }

/** The hook's answer, or `deadline` once the conversation's time is up or it was aborted. */
async function settledInTime(
  answer: Promise<WsOutboundMessage | null>,
  endsAt: number,
  signal: AbortSignal,
): Promise<TimedReply> {
  const ended = Promise.withResolvers<TimedReply>()
  const end = (): void => ended.resolve({ kind: 'deadline' })
  const timer = setTimeout(end, Math.max(0, endsAt - Date.now()))
  signal.addEventListener('abort', end, { once: true })
  if (signal.aborted) end()
  try {
    return await Promise.race([
      answer.then((message): TimedReply => ({ kind: 'answered', message })),
      ended.promise,
    ])
  } finally {
    clearTimeout(timer)
    signal.removeEventListener('abort', end)
  }
}

/**
 * Raw script over an accepted live session: send `sendMessages` (a `connection_init` opener holds the rest until the
 * server's `connection_ack`), then read up to `maxFrames` complete messages. The caller `timeoutMs` bounds the
 * exchange; once every sent message has drawn a reply it settles after `STREAM_CAPTURE_BUDGETS.ws.replyQuietMs` of server silence.
 * With a `live.reply` hook, every received message is handed to it and its answer is sent before the next one is read.
 * Frames carry no host-minted correlation nonce, so each keeps its origin mutation window open until close.
 * Returns the error message, or which bound ended its last wait (the caller's {@link wsScriptStop} says whether as a cut).
 */
export async function runRawWsScript(
  session: BrokerWsSession,
  options: Parameters<WebsocketTransport>[3],
  endsAt: number,
  signal: AbortSignal,
): Promise<{ readonly kind: 'error'; readonly message: string } | WsReaderStop> {
  const log = session.log
  const answer = options.live.reply
  let sent = 0
  let received = 0
  const sendAll = async (messages: readonly WsOutboundMessage[]): Promise<string | null> => {
    for (const message of messages) {
      const outcome = await session.send(outboundFrameOf(message), { kind: 'until_close' })
      const error = wsSendErrorOf(log, outcome)
      if (error !== null) return error
      sent += 1
    }
    return null
  }
  const script = options.sendMessages.slice(0, options.maxFrames)
  // Planned frames past the frame budget are never sent: counted, never silently dropped.
  for (const unsent of options.sendMessages.slice(options.maxFrames)) {
    log.uncaptured(outboundFrameOf(unsent).data.length)
  }
  const [first, ...rest] = script
  const opensWithInit = typeof first === 'string' && graphqlWsFrameType(first) === 'connection_init'
  let held = opensWithInit ? rest : []
  const failed = (message: string) => ({ kind: 'error', message }) as const
  const openFailure = await sendAll(held.length > 0 && first !== undefined ? [first] : script)
  if (openFailure) return failed(openFailure)
  while (received < options.maxFrames) {
    const remaining = endsAt - Date.now()
    if (remaining <= 0 || signal.aborted) return { kind: 'deadline' }
    // A full quiet window fits inside the deadline only when it is shorter than what remains; otherwise the deadline
    // bounds this wait and an idle return is a deadline stop (never re-read from the clock: timers can fire early).
    const quietBound = held.length === 0 && received >= sent && WS_BUDGETS.replyQuietMs < remaining
    const outcome = await session.recv(quietBound ? WS_BUDGETS.replyQuietMs : remaining)
    if (outcome.kind === 'idle') {
      if (session.socketError) return failed(session.socketError.message)
      return quietBound ? { kind: 'full_quiet_window' } : { kind: 'deadline' }
    }
    if (outcome.kind === 'budget_exhausted') return failed(wsBudgetErrorOf(log, outcome.exhausted))
    if (outcome.kind === 'session_failed') return failed(outcome.failure.message)
    const message = outcome.message
    received += 1
    if (
      held.length > 0 &&
      message.opcode === 'text' &&
      graphqlWsFrameType(message.text) === 'connection_ack'
    ) {
      const queued = held
      held = []
      const sendFailure = await sendAll(queued)
      if (sendFailure) return failed(sendFailure)
    }
    if (answer === null) continue
    const reply = await settledInTime(answer(message), endsAt, signal)
    if (reply.kind === 'deadline') return reply
    if (reply.message === null) continue
    const replyFailure = await sendAll([reply.message])
    if (replyFailure) return failed(replyFailure)
  }
  return { kind: 'frame_budget' }
}
