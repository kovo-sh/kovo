/**
 * C91-W1 polarity-split WHATWG `text/event-stream` reading (R3-05 confirmation kernel). Pure, synchronous, zero I/O.
 *
 * `parseSseStream` follows the WHATWG event-stream interpretation: a line ends at CRLF, LF, or CR, and an event dispatches
 * only on a blank line. At end of input the pending event is NOT dispatched, and neither is an unterminated last line.
 * Those bytes form the stream's trailing fragment.
 *
 * Credit polarity (`sseCreditEvents`): only dispatched events. A trailing fragment is dropped
 * (`sse_trailing_fragment_unobserved`), so a value that never reached a dispatched event is never credited.
 * Veto polarity (`sseVetoLinkScan`): dispatched events AND the trailing fragment are link sources, and a capture cut or a
 * trailing fragment stamps `linksTruncated: true`, so a public stream the capture did not see whole fails closed.
 */
import type { SseEventFields, StreamCutKind } from './ir/wire-event-types.ts'

/** Undispatched tail of a stream: pending `data:` lines plus any unterminated last line (raw). */
export interface SseTrailingFragment {
  readonly data: readonly string[]
  /** Unterminated last line, raw (`''` when the input ends on a line terminator). */
  readonly partialLine: string
}

export type SseStreamParse =
  | { readonly kind: 'not_event_stream' }
  | {
      readonly kind: 'event_stream'
      readonly dispatched: readonly SseEventFields[]
      readonly trailing: SseTrailingFragment | null
    }

const SSE_FIELDS: ReadonlySet<string> = new Set(['data', 'event', 'id', 'retry'])

/** One field line -> `[name, value]` (WHATWG: one leading space after the colon is dropped). */
function fieldOf(line: string): readonly [string, string] {
  const c = line.indexOf(':')
  if (c < 0) return [line, '']
  const value = line.slice(c + 1)
  return [line.slice(0, c), value.startsWith(' ') ? value.slice(1) : value]
}

/**
 * WHATWG event-stream parse. `not_event_stream` when the first non-comment line is no SSE field, or no field carries
 * data (dispatched or pending); the last event id persists across events.
 */
export function parseSseStream(body: string): SseStreamParse {
  const dispatched: SseEventFields[] = []
  let data: string[] = [],
    event = '',
    id = '',
    firstLine = true,
    p = 0
  while (p < body.length) {
    let e = p
    while (e < body.length && body[e] !== '\n' && body[e] !== '\r') e++
    if (e === body.length) break // unterminated last line: never interpreted
    const line = body.slice(p, e)
    p = body[e] === '\r' && body[e + 1] === '\n' ? e + 2 : e + 1
    if (line === '') {
      if (data.length > 0) dispatched.push({ event, id, data: data.join('\n') })
      data = []
      event = ''
      continue
    }
    if (line.startsWith(':')) {
      firstLine = false
      continue
    }
    const [field, value] = fieldOf(line)
    if (!SSE_FIELDS.has(field)) {
      if (firstLine) return { kind: 'not_event_stream' }
      continue
    }
    firstLine = false
    if (field === 'data') data.push(value)
    else if (field === 'event') event = value
    else if (field === 'id' && !value.includes('\u0000')) id = value
  }
  const partialLine = body.slice(p)
  const partialField = partialLine.startsWith(':') ? null : fieldOf(partialLine)[0]
  if (firstLine && partialField !== null && partialLine !== '' && !SSE_FIELDS.has(partialField))
    return { kind: 'not_event_stream' }
  const partialData = partialField === 'data'
  if (dispatched.length === 0 && data.length === 0 && !partialData)
    return { kind: 'not_event_stream' }
  const pendingTail = partialLine !== '' && partialField !== null
  const trailing = data.length > 0 || pendingTail ? { data: [...data], partialLine } : null
  return { kind: 'event_stream', dispatched, trailing }
}

export type SseCreditDrop = 'sse_trailing_fragment_unobserved'

/** Credit polarity: dispatched events only; `dropped` names the trailing fragment it refused to read. */
export function sseCreditEvents(parse: Extract<SseStreamParse, { kind: 'event_stream' }>): {
  readonly events: readonly SseEventFields[]
  readonly dropped: SseCreditDrop | null
} {
  return {
    events: parse.dispatched,
    dropped: parse.trailing === null ? null : 'sse_trailing_fragment_unobserved',
  }
}

/** How much of the stream the recorded bytes hold: the whole stream, or a capture cut (unread bytes remain). */
export type SseCaptureExtent =
  | { readonly kind: 'complete_eof' }
  | { readonly kind: 'cut'; readonly by: StreamCutKind | 'broker_cut_mark' }

export interface SseVetoLinkScan {
  /** Link-source texts: every dispatched event's `event` / `id` / data, then the trailing fragment raw. */
  readonly texts: readonly string[]
  /** A cut capture or a trailing fragment: a link source may be unseen, so the veto counts as linked. */
  readonly linksTruncated: boolean
}

function extentCut(extent: SseCaptureExtent): boolean {
  switch (extent.kind) {
    case 'complete_eof':
      return false
    case 'cut':
      return true
    default:
      return assertNeverExtent(extent)
  }
}
function assertNeverExtent(extent: never): never {
  throw new TypeError(`unhandled SseCaptureExtent: ${JSON.stringify(extent)}`)
}

/**
 * Veto polarity over a raw response body: dispatched events plus the trailing fragment. A body that is no event stream
 * still fails closed on a cut capture (its texts are the raw body).
 */
export function sseVetoLinkScan(body: string, extent: SseCaptureExtent): SseVetoLinkScan {
  const parse = parseSseStream(body)
  const cut = extentCut(extent)
  if (parse.kind === 'not_event_stream') return { texts: [body], linksTruncated: cut }
  const texts: string[] = []
  for (const ev of parse.dispatched) texts.push(ev.event, ev.id, ev.data)
  if (parse.trailing) texts.push(...parse.trailing.data, parse.trailing.partialLine)
  return { texts: texts.filter(t => t !== ''), linksTruncated: cut || parse.trailing !== null }
}
