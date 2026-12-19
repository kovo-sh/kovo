/**
 * C91-W1 polarity-split WHATWG `text/event-stream` reading (R3-05 confirmation kernel). Pure, synchronous, zero I/O.
 *
 * `parseSseStream` runs the one WHATWG interpreter (`core/http/sse-parser.ts`, the same class the bounded gateway
 * capture runs live) over a recorded body: a line ends at CRLF, LF, or CR, and an event dispatches only on a blank
 * line. At end of input the pending event is NOT dispatched, and neither is an unterminated last line. Those bytes form
 * the stream's trailing fragment.
 *
 * Credit polarity (`sseCreditEvents`): only dispatched events. A trailing fragment is dropped
 * (`sse_trailing_fragment_unobserved`), so a value that never reached a dispatched event is never credited.
 * Veto polarity (`sseVetoLinkScan`): dispatched events AND the trailing fragment are link sources, and a capture cut or a
 * trailing fragment stamps `linksTruncated: true`, so a public stream the capture did not see whole fails closed.
 */
import { sseFieldName, SseStreamParser } from '../core/http/sse-parser.ts'
import { type StreamCaptureExtent, streamExtentIsCut } from '../core/http/stream-horizon.ts'
import type { SseEventFields, SseStreamParse } from './ir/wire-event-types.ts'

const SSE_FIELDS: ReadonlySet<string> = new Set(['data', 'event', 'id', 'retry'])

/**
 * WHATWG event-stream read of a recorded body. `not_event_stream` when the first non-blank line is no SSE field, or
 * no field carries data (dispatched, pending, or a partial `data` line); the last event id persists across events.
 */
export function parseSseStream(body: string): SseStreamParse {
  const parser = new SseStreamParser()
  const dispatched = parser.push(body)
  const first = parser.firstFieldName()
  if (first !== null && !SSE_FIELDS.has(first)) return { kind: 'not_event_stream' }
  const trailing = parser.trailingFragment()
  const partialData = trailing !== null && sseFieldName(trailing.partialLine) === 'data'
  if (dispatched.length === 0 && (trailing?.data.length ?? 0) === 0 && !partialData)
    return { kind: 'not_event_stream' }
  return { kind: 'event_stream', dispatched, trailing }
}

export type SseCreditDrop = 'sse_trailing_fragment_unobserved'

/** Credit polarity: dispatched events only; `dropped` names the trailing fragment it refused to read. */
export function sseCreditEvents(parse: Extract<SseStreamParse, { kind: 'event_stream' }>): {
  readonly events: readonly SseEventFields[]
  readonly dropped: SseCreditDrop | null
} {
  // An unnamed event's WHATWG type is `message`: credit reads no event name for it (nor for an explicit `message`).
  const events = parse.dispatched.map(e => ({
    event: e.type === 'message' ? '' : e.type,
    id: e.lastEventId,
    data: e.data,
  }))
  return {
    events,
    dropped: parse.trailing === null ? null : 'sse_trailing_fragment_unobserved',
  }
}

export interface SseVetoLinkScan {
  /** Link-source texts: every dispatched event's `event` / `id` / data, then the trailing fragment raw. */
  readonly texts: readonly string[]
  /** A cut capture or a trailing fragment: a link source may be unseen, so the veto counts as linked. */
  readonly linksTruncated: boolean
}

/**
 * Veto polarity over a raw response body: dispatched events plus the trailing fragment. A body that is no event stream
 * still fails closed on a cut capture (its texts are the raw body).
 */
export function sseVetoLinkScan(body: string, extent: StreamCaptureExtent): SseVetoLinkScan {
  const parse = parseSseStream(body)
  const cut = streamExtentIsCut(extent)
  if (parse.kind === 'not_event_stream') return { texts: [body], linksTruncated: cut }
  const texts: string[] = []
  for (const ev of parse.dispatched) texts.push(ev.type, ev.lastEventId, ev.data)
  if (parse.trailing) texts.push(...parse.trailing.data, parse.trailing.partialLine)
  return { texts: texts.filter(t => t !== ''), linksTruncated: cut || parse.trailing !== null }
}
