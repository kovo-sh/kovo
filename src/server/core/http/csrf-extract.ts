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

/**
 * Lowercased name segments split on punctuation, brackets and camelCase (`__RequestVerificationToken` →
 * `request·verification·token`, `user[adm_csrf_token]` → `user·adm·csrf·token`).
 */
function nameSegments(name: string): string[] {
  return name
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .split(/[^A-Za-z0-9]+/)
    .filter(Boolean)
    .map(s => s.toLowerCase())
}

/**
 * Structural anti-forgery carrier rank of a field / meta name. The name's head (final) segment must denote the token
 * value itself (`*_token`, `*nonce`, bare `_csrf`): descriptor and identifier heads (`csrf-param`, `_csrf_header`,
 * `record_id`, `user_uuid`, `token_type`) are never carriers. `2` = the name explicitly marks anti-forgery
 * (CSRF / XSRF, or the authenticity / request-verification framework forms); `1` = a generic token / nonce carrier.
 */
function antiForgeryNameRank(name: string): 0 | 1 | 2 {
  const segments = nameSegments(name)
  const head = segments.at(-1)
  if (!head || !/csrf|xsrf|token|nonce/.test(head)) return 0
  return /csrf|xsrf|authenticity|requestverification/.test(segments.join('')) ? 2 : 1
}

/**
 * A plain integer: an ordinal / offset (page cursor, row number), never an opaque per-session or per-form token. UUID
 * values are NOT vetoed here: per-form tokens are commonly rendered as random UUIDs. A UUID entity reference is
 * excluded by its name head (`*_uuid` / `*_id` / `guid`) or by an unmarked name.
 */
function isOrdinalValue(value: string): boolean {
  return /^[+-]?\d+$/.test(value.trim())
}

/** First `<meta>` anti-forgery token (`csrf-token` / `xsrf-token` / `_csrf` / …) in the scanned HTML window. */
function firstCsrfMeta(
  html: string,
  extractHtmlAttr: (tag: string, attrName: string) => string | null,
): Pick<CsrfBodyToken, 'value' | 'detectedName'> | null {
  for (const tag of html.match(CSRF_META_TAG_RE) ?? []) {
    const name = extractHtmlAttr(tag, 'name')
    // Only explicit CSRF/XSRF metas: `csp-nonce` / `*-token` metas carry other secrets, not request carriers.
    if (!name || antiForgeryNameRank(name) !== 2) continue
    const content = extractHtmlAttr(tag, 'content')
    if (content) return { value: content, detectedName: name }
  }
  return null
}

/**
 * The anti-forgery form field in the scanned HTML window, harvested structurally: an explicit CSRF/XSRF-marked field
 * (any input type, any opaque value — Spring renders a UUID `_csrf`) wins over every generic hidden token / nonce
 * carrier; a generic carrier must be `type="hidden"` with a non-ordinal value. Identifier-headed fields (`record_id`,
 * `user_uuid`) never rank, so a hidden object reference is never rewritten as a CSRF echo. Ties go to document order.
 */
function firstHiddenCsrfField(
  html: string,
  extractHtmlAttr: (tag: string, attrName: string) => string | null,
): CsrfFormFieldToken | null {
  let generic: CsrfFormFieldToken | null = null
  for (const tag of html.match(CSRF_INPUT_TAG_RE) ?? []) {
    const name = extractHtmlAttr(tag, 'name')
    const rank = name ? antiForgeryNameRank(name) : 0
    if (!name || rank === 0 || (rank === 1 && generic)) continue
    const value = extractHtmlAttr(tag, 'value')
    if (!value) continue
    if (rank === 2) return { value, detectedName: name }
    if (extractHtmlAttr(tag, 'type')?.toLowerCase() !== 'hidden') continue
    if (!isOrdinalValue(value)) generic = { value, detectedName: name }
  }
  return generic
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
