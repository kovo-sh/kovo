/**
 * Pure, incremental WHATWG HTML §9.2.6 `text/event-stream` interpreter (zero dependencies, no I/O).
 *
 * Fed decoded text chunk by chunk: lines end on CRLF, LF, or CR (a CR closing one chunk and an LF opening the next
 * are one line break); one leading U+FEFF of the stream is stripped; `:` lines are comments; `event` / `data` / `id`
 * fields fill the buffers (`retry` is valid but only steers reconnection) and a blank line dispatches. Per spec an event the stream ends inside (no closing
 * blank line) is never dispatched: {@link SseStreamParser.hasTrailingFragment} reports it instead.
 */

/** One dispatched event: `type` defaults to `message`; `lastEventId` is the persisted last event ID string. */
export interface SseEvent {
  readonly type: string
  readonly data: string
  readonly lastEventId: string
}

const BOM = '\uFEFF'

export class SseStreamParser {
  #line = ''
  #data = ''
  #eventType = ''
  #lastEventIdBuffer = ''
  #lastEventId = ''
  #atStreamStart = true
  #skipLeadingLf = false
  #fieldsSinceDispatch = false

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

  /** True when the bytes so far end inside an event: a partial line, or field lines not yet closed by a blank line. */
  hasTrailingFragment(): boolean {
    return this.#line.length > 0 || this.#fieldsSinceDispatch
  }

  #processLine(line: string): SseEvent | null {
    if (line === '') return this.#dispatch()
    if (line.startsWith(':')) return null
    this.#fieldsSinceDispatch = true
    const colon = line.indexOf(':')
    const field = colon < 0 ? line : line.slice(0, colon)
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
    this.#fieldsSinceDispatch = false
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
