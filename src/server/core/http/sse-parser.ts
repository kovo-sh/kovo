/**
 * Pure, incremental WHATWG HTML §9.2.6 `text/event-stream` interpreter (zero dependencies, no I/O).
 *
 * Fed decoded text chunk by chunk: lines end on CRLF, LF, or CR (a CR closing one chunk and an LF opening the next
 * are one line break); one leading U+FEFF of the stream is stripped; `:` lines are comments; `event` / `data` / `id`
 * fields fill the buffers (`retry` is valid but only steers reconnection) and a blank line dispatches. Per spec an event the stream ends inside (no closing
 * blank line) is never dispatched: {@link SseStreamParser.trailingFragment} reports it instead.
 *
 * One interpreter for every reader: the bounded gateway capture (`boundary/egress/gateway-sse.ts`) and the confirmation
 * kernel's recorded-body reader (`kernel/wire-event-leaves.ts`) both run this class, so the live horizon and the sealed
 * replay never disagree about which events dispatched or what the trailing fragment is.
 */

/** One dispatched event: `type` defaults to `message`; `lastEventId` is the persisted last event ID string. */
export interface SseEvent {
  readonly type: string
  readonly data: string
  readonly lastEventId: string
}

/**
 * Undispatched tail of the bytes so far: pending `data` values (no closing blank line yet) plus a non-comment partial
 * line. Pending `event` / `id` / `retry` fields alone, or a lone partial comment line, can never become an event: no
 * fragment.
 */
export interface SseTrailingFragment {
  readonly data: readonly string[]
  /** Unterminated last line, raw (`''` when the bytes end on a line terminator). */
  readonly partialLine: string
}

const BOM = '\uFEFF'

/** WHATWG field name of one non-comment line (the text before the first colon, or the whole line). */
export function sseFieldName(line: string): string {
  const colon = line.indexOf(':')
  return colon < 0 ? line : line.slice(0, colon)
}

export class SseStreamParser {
  #line = ''
  #data = ''
  #eventType = ''
  #lastEventIdBuffer = ''
  #lastEventId = ''
  #atStreamStart = true
  #skipLeadingLf = false
  /** First non-blank line: `null` until one is seen, then a comment or its field name. */
  #firstLine:
    | { readonly kind: 'comment' }
    | { readonly kind: 'field'; readonly name: string }
    | null = null

  /** Feed the next decoded chunk; returns the events its blank lines dispatched, in order. */
  push(chunk: string): SseEvent[] {
    let text = chunk
    if (this.#atStreamStart && text.length > 0) {
      this.#atStreamStart = false
      if (text.startsWith(BOM)) text = text.slice(1)
    }
    const events: SseEvent[] = []
    let start = 0
    for (let i = 0; i < text.length; i++) {
      const ch = text.charCodeAt(i)
      if (this.#skipLeadingLf) {
        this.#skipLeadingLf = false
        if (ch === 0x0a) {
          start = i + 1
          continue
        }
      }
      if (ch !== 0x0a && ch !== 0x0d) continue
      const line = this.#line + text.slice(start, i)
      this.#line = ''
      start = i + 1
      if (ch === 0x0d) {
        if (i + 1 < text.length) {
          if (text.charCodeAt(i + 1) === 0x0a) {
            i++
            start = i + 1
          }
        } else {
          this.#skipLeadingLf = true
        }
      }
      const event = this.#processLine(line)
      if (event) events.push(event)
    }
    this.#line += text.slice(start)
    return events
  }

  /** True when the bytes so far end inside an event ({@link trailingFragment} is non-null). */
  hasTrailingFragment(): boolean {
    return this.trailingFragment() !== null
  }

  /** The undispatched tail ({@link SseTrailingFragment}), or null when the bytes end on an event boundary. */
  trailingFragment(): SseTrailingFragment | null {
    const partialField = this.#line !== '' && !this.#line.startsWith(':')
    if (this.#data === '' && !partialField) return null
    const data = this.#data === '' ? [] : this.#data.slice(0, -1).split('\n')
    return { data, partialLine: this.#line }
  }

  /**
   * Field name of the stream's first non-blank line when it is a field line (a complete line, else the partial line),
   * or null when it is a comment or none was seen: lets a sniffing reader refuse a body that opens on no SSE field.
   */
  firstFieldName(): string | null {
    if (this.#firstLine !== null)
      return this.#firstLine.kind === 'field' ? this.#firstLine.name : null
    return this.#line === '' || this.#line.startsWith(':') ? null : sseFieldName(this.#line)
  }

  #processLine(line: string): SseEvent | null {
    if (line === '') return this.#dispatch()
    if (line.startsWith(':')) {
      this.#firstLine ??= { kind: 'comment' }
      return null
    }
    const field = sseFieldName(line)
    this.#firstLine ??= { kind: 'field', name: field }
    const colon = line.indexOf(':')
    let value = colon < 0 ? '' : line.slice(colon + 1)
    if (value.startsWith(' ')) value = value.slice(1)
    switch (field) {
      case 'event':
        this.#eventType = value
        break
      case 'data':
        this.#data += `${value}\n`
        break
      case 'id':
        if (!value.includes('\u0000')) this.#lastEventIdBuffer = value
        break
      default:
        // `retry` only sets a client reconnection delay (a one-shot capture never reconnects); unknown fields are
        // ignored. Either way the line still belongs to the open event.
        break
    }
    return null
  }

  #dispatch(): SseEvent | null {
    this.#lastEventId = this.#lastEventIdBuffer
    if (this.#data === '') {
      this.#eventType = ''
      return null
    }
    const data = this.#data.endsWith('\n') ? this.#data.slice(0, -1) : this.#data
    const event: SseEvent = {
      type: this.#eventType === '' ? 'message' : this.#eventType,
      data,
      lastEventId: this.#lastEventId,
    }
    this.#data = ''
    this.#eventType = ''
    return event
  }
}
