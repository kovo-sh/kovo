/**
 * C91-W1 stream-reading IR (R3-05 confirmation kernel). Pure types, zero I/O.
 *
 * Only shapes a kernel reader consumes live here: the dispatched SSE event and the capture-cut kinds that make a stream
 * horizon a cut (unread stream bytes remain, so links seen past the cut are never the whole stream). The host's sealed
 * wire-event log (`src/server/host-wire-event-log.ts`) owns the transport event union; this file never re-declares it.
 */

/** Every non-EOF horizon kind is a capture cut: unread stream bytes remain. */
export type StreamCutKind = 'idle_window' | 'event_budget' | 'byte_budget' | 'duration_window'

/** One WHATWG blank-line-dispatched SSE event: `event` is `''` when unnamed; `id` is the last event id in force. */
export interface SseEventFields {
  readonly event: string
  readonly id: string
  /** Data lines joined with `\n`. */
  readonly data: string
}
