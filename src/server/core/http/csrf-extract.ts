/**
 * One authoritative CSRF token extractor for brokered responses: double-submit cookie names, response-header
 * carriers, and HTML / JSON body sources. Pure (no I/O); the broker jar owns storage and token decoding.
 */
import { CSRF_HTML_SCAN_BUDGETS } from '../budgets/run-safety-budgets-transport.ts'
import { ANTI_FORGERY_HEADER_NAMES } from './credential-headers.ts'

/** A hidden `<input>` anti-forgery form field: the name and value a urlencoded form submit echoes back. */
export interface CsrfFormFieldToken {
  value: string
  detectedName: string
}

/**
 * A CSRF token found in a response body (the jar stamps `updatedAt` / `generation` on write). `formField` is the
 * hidden `<input>` harvested from the SAME body in its own custody slot, so a `<meta>` header token never renames or
 * re-values the form field a submit echoes (absent when the body renders no hidden CSRF input).
 */
export interface CsrfBodyToken {
  value: string
  sourceKind: 'meta' | 'hidden_input' | 'json'
  detectedName: string
  formField?: CsrfFormFieldToken
}

/** Double-submit cookie names whose value is replayed as the request CSRF header. */
export const csrfCookieNameRegex = /^(?:xsrf-token|csrf[_-]?token|_csrf|csrf)$/i

/** Response headers carrying a CSRF token (double-submit / XSRF variants), lowercased wire names. */
export const CSRF_RESPONSE_HEADER_NAMES: readonly string[] = ANTI_FORGERY_HEADER_NAMES

const csrfInputNameRegex =
  /^(?:_csrf|csrf[_-]?token|csrfmiddlewaretoken|__RequestVerificationToken|authenticity_token|_token)$/i

/** Bounded tag interiors (`[^<>]{0,1024}`) keep the scan linear on hostile `<meta <meta …` bodies. */
const CSRF_META_TAG_RE = /<meta\b[^<>]{0,1024}>/gi
const CSRF_INPUT_TAG_RE = /<input\b[^<>]{0,1024}>/gi
let csrfHtmlScanTruncationWarned = false

/** Clips the HTML CSRF scan to the registered prefix; the first clip per process emits truncation telemetry. */
function boundedCsrfHtmlScanWindow(body: string): string {
  const { maxScanChars } = CSRF_HTML_SCAN_BUDGETS
  if (body.length <= maxScanChars) return body
  if (!csrfHtmlScanTruncationWarned) {
    csrfHtmlScanTruncationWarned = true
    process.emitWarning(`CSRF HTML scan clipped to ${maxScanChars} of ${body.length} chars`, {
      code: 'KOVO_CSRF_HTML_SCAN_TRUNCATED',
    })
  }
  return body.slice(0, maxScanChars)
}

/** First `<meta>` anti-forgery header token (`csrf-token` / `xsrf-token` / …) in the scanned HTML window. */
function firstCsrfMeta(
  html: string,
  extractHtmlAttr: (tag: string, attrName: string) => string | null,
): Pick<CsrfBodyToken, 'value' | 'detectedName'> | null {
  for (const tag of html.match(CSRF_META_TAG_RE) ?? []) {
    const name = extractHtmlAttr(tag, 'name')
    if (!name || !/^(?:csrf-token|xsrf-token|_csrf|csrf_token)$/i.test(name)) continue
    const content = extractHtmlAttr(tag, 'content')
    if (content) return { value: content, detectedName: name }
  }
  return null
}

/**
 * The hidden `<input>` anti-forgery form field in the scanned HTML window: an exact canonical CSRF field name wins over
 * any earlier stem-matched hidden input (`*_token`), so an unrelated hidden token never shadows the real field.
 */
function firstHiddenCsrfField(
  html: string,
  extractHtmlAttr: (tag: string, attrName: string) => string | null,
): CsrfFormFieldToken | null {
  let stemFallback: CsrfFormFieldToken | null = null
  for (const tag of html.match(CSRF_INPUT_TAG_RE) ?? []) {
    const name = extractHtmlAttr(tag, 'name')
    if (!name) continue
    const canonical = csrfInputNameRegex.test(name)
    if (!canonical && (stemFallback || !isHiddenCsrfStem(tag, name, extractHtmlAttr))) continue
    const value = extractHtmlAttr(tag, 'value')
    if (!value) continue
    if (canonical) return { value, detectedName: name }
    stemFallback = { value, detectedName: name }
  }
  return stemFallback
}

function isHiddenCsrfStem(
  tag: string,
  name: string,
  extractHtmlAttr: (tag: string, attrName: string) => string | null,
): boolean {
  return extractHtmlAttr(tag, 'type')?.toLowerCase() === 'hidden' && /csrf|xsrf|token/i.test(name)
}

/**
 * First CSRF token in an HTML (`<meta>`, else hidden `<input>`) or JSON (top-level / `data.*`) response body; an HTML
 * body's hidden `<input>` also rides separately as `formField`.
 */
export function extractCsrfFromBody(
  mediaType: string,
  body: string,
  extractHtmlAttr: (tag: string, attrName: string) => string | null,
): CsrfBodyToken | null {
  if (!body) return null
  const lowerMedia = mediaType.toLowerCase()
  const looksHtml = lowerMedia.includes('html') || /^\s*</.test(body)
  if (looksHtml) {
    const html = boundedCsrfHtmlScanWindow(body)
    const formField = firstHiddenCsrfField(html, extractHtmlAttr)
    const meta = firstCsrfMeta(html, extractHtmlAttr)
    if (meta) return { ...meta, sourceKind: 'meta', ...(formField ? { formField } : {}) }
    if (formField) return { ...formField, sourceKind: 'hidden_input', formField }
  }
  const looksJson = lowerMedia.includes('json') || /^\s*\{/.test(body)
  if (looksJson) {
    try {
      const parsed = JSON.parse(body) as unknown
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        const rec = parsed as Record<string, unknown>
        const candidateKeys = [
          'csrfToken',
          'csrf_token',
          'xsrfToken',
          'xsrf_token',
          '_csrf',
          'csrf',
        ]
        for (const k of candidateKeys) {
          const v = rec[k]
          if (typeof v === 'string' && v.trim()) {
            return { value: v.trim(), sourceKind: 'json', detectedName: k }
          }
        }
        if (rec.data && typeof rec.data === 'object' && !Array.isArray(rec.data)) {
          const dataRec = rec.data as Record<string, unknown>
          for (const k of candidateKeys) {
            const v = dataRec[k]
            if (typeof v === 'string' && v.trim()) {
              return { value: v.trim(), sourceKind: 'json', detectedName: k }
            }
          }
        }
      }
    } catch {
      // Not valid JSON
    }
  }
  return null
}
