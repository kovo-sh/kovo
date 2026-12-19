/**
 * OpenCode `run --format json` stdout parsing for scripts/dispatch-worker.mjs.
 *
 * With `--format json` OpenCode writes one JSON event per line
 * (`{ type, timestamp, sessionID, part | error }`; `type` is `step_start`, `tool_use`, `text`,
 * `step_finish`, `error`, ...). The raw JSONL is teed untouched into the worker log (Pino's
 * activity pane reads it); this collector only derives the human `--- result ---` text from the
 * assistant `text` events. Output that contains no JSON events at all (an older OpenCode that
 * ignores `--format`) falls back to the raw stdout tail so the summary is never silently empty.
 */

/** Bounded tail kept for both the parsed assistant text and the raw fallback. */
export const OPENCODE_RESULT_TAIL_CHARS = 8000

/** One parsed OpenCode JSON event: only `type` is guaranteed; every other field is untrusted wire data. */
interface OpencodeEvent {
  type: string
  [field: string]: unknown
}

/** Incremental stdout collector returned by `createOpencodeResultCollector`. */
interface OpencodeResultCollector {
  push(chunk: unknown): void
  text(): string
}

const tail = (s: string): string =>
  s.length > OPENCODE_RESULT_TAIL_CHARS ? s.slice(-OPENCODE_RESULT_TAIL_CHARS) : s

const isRecord = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object'

/** Parse one stdout line into an OpenCode event, or null when it is not a JSON event object. */
export function parseOpencodeEventLine(line: unknown): OpencodeEvent | null {
  const trimmed = String(line ?? '').trim()
  if (!trimmed.startsWith('{')) return null
  let event: unknown
  try {
    event = JSON.parse(trimmed)
  } catch {
    return null // partial/non-JSON line: counted toward the raw fallback by the caller
  }
  return isRecord(event) && typeof event.type === 'string' ? (event as OpencodeEvent) : null
}

/** Human text carried by one event (assistant text, or a short error label); '' for activity-only events. */
export function opencodeEventText(event: OpencodeEvent | null | undefined): string {
  if (event?.type === 'text' && isRecord(event.part) && typeof event.part.text === 'string')
    return event.part.text
  if (event?.type === 'error') {
    const err = isRecord(event.error) ? event.error : {}
    const data = isRecord(err.data) ? err.data : {}
    const label = data.message ?? err.message ?? err.name ?? 'unknown'
    return `[opencode error] ${String(label)}`
  }
  return ''
}

/**
 * Incremental collector fed with raw stdout chunks. `text()` returns the joined assistant text
 * when any JSON event was seen, else the raw stdout tail.
 */
export function createOpencodeResultCollector(): OpencodeResultCollector {
  let pending = ''
  let raw = ''
  let parsed = ''
  let sawEvent = false
  const consume = (line: string): void => {
    const event = parseOpencodeEventLine(line)
    if (!event) return
    sawEvent = true
    const text = opencodeEventText(event).trim()
    if (text) parsed = tail(parsed ? `${parsed}\n\n${text}` : text)
  }
  return {
    push(chunk: unknown): void {
      const s = String(chunk)
      raw = tail(`${raw}${s}`)
      const lines = `${pending}${s}`.split('\n')
      pending = lines.pop() ?? ''
      for (const line of lines) consume(line)
    },
    text(): string {
      if (pending) {
        consume(pending)
        pending = ''
      }
      return sawEvent ? parsed : raw
    },
  }
}
