/**
 * The typed Opus quota outage of a reviewer session (dependency-free leaf: the trusted reviewer scripts import it
 * without the kernel review route's registry graph), plus the operator's Opus-outage probe cadence. Re-exported by
 * kernel-review-route.mts (`DECISION: R305-GEMINI-SPILLOVER`).
 */

/** R305-GEMINI-SPILLOVER retry cadence (not a cap): how long an Opus outage holds before the next Opus probe. */
export const R305_GEMINI_SPILLOVER_OPUS_RETRY_MS = 60 * 60_000

/**
 * The typed Opus outage in a reviewer session's output, else null. Claude reports a failed API call as
 * `API Error: <http status> <error JSON>`. The outage is HTTP 429 (quota) or 503 (the gateway's pinned account
 * unavailable). The detail names the status and the provider's `error.type`. Stream-json logs carry the line inside
 * a JSON string, so every JSON line's string leaves are read as well as the raw lines.
 */
export function parseOpusQuotaOutage(text: string): string | null {
  let unparsed: string | null = null
  for (const s of candidateStrings(text)) {
    const at = s.indexOf('API Error: ')
    if (at < 0) continue
    const rest = s.slice(at + 'API Error: '.length)
    const status = Number.parseInt(rest.slice(0, 3), 10)
    if (status !== 429 && status !== 503) continue
    const body = rest.slice(3).trim()
    const type = errorType(body.slice(0, body.lastIndexOf('}') + 1))
    if (type !== null) return `http=${status} type=${type}`
    unparsed ??= `http=${status} type=unparsed_body`
  }
  return unparsed
}

/** The provider's `error.type` of an API error body, or null when the body is not that JSON. */
function errorType(body: string): string | null {
  try {
    const doc = JSON.parse(body) as { error?: { type?: unknown } } | null
    return typeof doc?.error?.type === 'string' ? doc.error.type : null
  } catch (err) {
    return err instanceof SyntaxError ? null : String(err)
  }
}

function* candidateStrings(text: string): Generator<string> {
  for (const line of text.split('\n')) {
    if (!line.includes('API Error: ')) continue
    yield line
    const trimmed = line.trim()
    if (!trimmed.startsWith('{')) continue
    let doc: unknown
    try {
      doc = JSON.parse(trimmed)
    } catch {
      continue // the raw line above is the only candidate
    }
    yield* stringLeaves(doc)
  }
}

function* stringLeaves(v: unknown): Generator<string> {
  if (typeof v === 'string') yield v
  else if (Array.isArray(v)) for (const x of v) yield* stringLeaves(x)
  else if (v && typeof v === 'object') for (const x of Object.values(v)) yield* stringLeaves(x)
}
