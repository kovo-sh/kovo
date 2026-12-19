/**
 * C91-W1 stream-reading IR (R3-05 confirmation kernel). Pure types, zero I/O.
 *
 * Only shapes a kernel reader consumes live here: the recorded-body event-stream read and the credit-polarity event
 * fields. The WHATWG interpreter (`core/http/sse-parser.ts`) and the stream horizon / cut kinds
 * (`core/http/stream-horizon.ts`) are the host's one vocabulary; the host's sealed wire-event log
 * (`src/server/host-wire-event-log.ts`) owns the transport event union. This file never re-declares either.
 */
import type { SseEvent, SseTrailingFragment } from '../../core/http/sse-parser.ts'

/** One credited SSE event: `event` is `''` when unnamed (or named `message`); `id` is the last event id in force. */
export interface SseEventFields {
  readonly event: string
  readonly id: string
  /** Data lines joined with `\n`. */
  readonly data: string
}

/** A recorded body read as an event stream: its dispatched events and the undispatched trailing fragment. */
export type SseStreamParse =
  | { readonly kind: 'not_event_stream' }
  | {
      readonly kind: 'event_stream'
      readonly dispatched: readonly SseEvent[]
      readonly trailing: SseTrailingFragment | null
    }
