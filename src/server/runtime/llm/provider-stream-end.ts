/**
 * How one provider SSE stream ended (`provider-fetch-transport.ts` `makeFetch`). A gateway can close the body cleanly on
 * a frame boundary before the turn finished: that EOF is a dropped connection, never a completed reply.
 */
import type { LlmResponseSignals } from '../../core/ports/llm-telemetry.ts'
import type { Fields } from './provider-stream-scrub.ts'

export type StreamEnd =
  /** A finish frame arrived (`finish_reason`, `response.completed` / `.incomplete`, `message_delta` stop reason). */
  | { readonly kind: 'finished'; readonly signals: LlmResponseSignals }
  /** The protocol's end marker arrived without a finish reason (some gateways omit it before `[DONE]`). */
  | { readonly kind: 'done_sentinel' }
  /** A provider error frame ended the turn; its typed failure is already recorded. */
  | { readonly kind: 'error_frame' }
  /** The body closed with none of the above: the reply is cut off. */
  | { readonly kind: 'eof_without_finish' }

/** `true` for a frame that only marks the end of the stream: `[DONE]`, or the Messages `message_stop` event. */
export function isDoneSentinel(data: Fields | '[DONE]'): boolean {
  return data === '[DONE]' || data.type === 'message_stop'
}

export function classifyStreamEnd(input: {
  readonly signals: LlmResponseSignals | null
  readonly sawDone: boolean
  readonly sawErrorFrame: boolean
}): StreamEnd {
  if (input.sawErrorFrame) return { kind: 'error_frame' }
  if (input.signals !== null) return { kind: 'finished', signals: input.signals }
  return input.sawDone ? { kind: 'done_sentinel' } : { kind: 'eof_without_finish' }
}
