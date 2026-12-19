/**
 * Fetch-standard CORS safelists (sync, zero I/O, dependency-free leaf): which recorded request a cross-site page can
 * send without a CORS preflight. A CORS simple request has a safelisted method (`GET` / `HEAD` / `POST`) and only
 * browser-set or safelisted request headers whose values pass the Fetch byte rules. Shared by every cross-site
 * request-forgery sendability gate (`csrfBrowserGate`, `isCrossSiteSendableCsrfRequest`, `assessCsrfImpact`) so the
 * Fetch constants live once. Sublayer k2 (`kernel/support`), imports nothing.
 */
/** CORS-safelisted `Content-Type` essences (Fetch "CORS-safelisted request-header"). */
// @syntactic-regex: Fetch CORS-safelisted Content-Type essences (wire syntax, no vocabulary)
export const SIMPLE_MEDIA: ReadonlySet<string> = new Set([
  'application/x-www-form-urlencoded',
  'multipart/form-data',
  'text/plain',
])
/** Fetch "CORS-safelisted method": every other method is preflighted before a cross-site page may send it. */
export const isCorsSafelistedMethod = (method: string): boolean =>
  method === 'GET' || method === 'HEAD' || method === 'POST'
/** CORS-safelisted request-header names (values checked by {@link safelistedValue}). */
// @syntactic-regex: Fetch CORS-safelisted request-header names (wire syntax, no vocabulary)
const SAFELISTED_NAMES: ReadonlySet<string> = new Set([
  'accept',
  'accept-language',
  'content-language',
  'content-type',
])
/** Request headers the browser itself sets (Fetch forbidden request-header names + UA / navigation headers). */
// @syntactic-regex: Fetch forbidden / UA-set request-header names (wire syntax, no vocabulary)
const BROWSER_HEADERS: ReadonlySet<string> = new Set([
  ...['accept-charset', 'accept-encoding', 'access-control-request-headers'],
  ...['access-control-request-method', 'connection', 'content-length', 'cookie', 'cookie2'],
  ...['date', 'dnt', 'expect', 'host', 'keep-alive', 'origin', 'referer', 'set-cookie', 'te'],
  ...['trailer', 'transfer-encoding', 'upgrade', 'via', 'user-agent', 'upgrade-insecure-requests'],
  ...['sec-gpc', 'sec-purpose'],
])
const BROWSER_HEADER_PREFIXES = ['sec-fetch-', 'sec-ch-'] as const
/** Fetch: a safelisted header value longer than this is not safelisted. */
const SAFELISTED_VALUE_MAX_BYTES = 128
/** Fetch: safelisted header values summing past this make every one of them preflight-requiring. */
const SAFELISTED_TOTAL_MAX_BYTES = 1024
/** Fetch "CORS-unsafe request-header byte" (besides controls): `"():<>?@[\]{}`. */
const UNSAFE_BYTES = '"():<>?@[\\]{}'
const LANGUAGE_BYTES = ' *,-.;='

/** ASCII-only value without CORS-unsafe bytes (non-ASCII fails closed: its byte length is not its char length). */
const safeBytes = (v: string): boolean => {
  for (const ch of v) {
    const c = ch.charCodeAt(0)
    if ((c < 0x20 && c !== 0x09) || c > 0x7e || UNSAFE_BYTES.includes(ch)) return false
  }
  return true
}
const languageBytes = (v: string): boolean => {
  for (const ch of v) {
    const alnum = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')
    if (!alnum && !LANGUAGE_BYTES.includes(ch)) return false
  }
  return true
}

/** `Content-Type` essence: the part before `;`, trimmed, lower-cased. */
export const essence = (v: string): string => (v.split(';')[0] ?? '').trim().toLowerCase()

function safelistedValue(name: string, v: string): boolean {
  if (v.length > SAFELISTED_VALUE_MAX_BYTES || !safeBytes(v)) return false
  if (name === 'content-type') return SIMPLE_MEDIA.has(essence(v))
  return name === 'accept' || languageBytes(v)
}

export const isHeaderMap = (v: unknown): v is Readonly<Record<string, unknown>> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

/**
 * Lower-cased CORS-unsafe request-header names of a recorded request (sorted, unique), or `null` when the header map
 * is not host-recorded (fail closed: the probe's framing is unknown). Duplicate case-variant names are combined per
 * Fetch (`", "`) before safelist checks, and duplicate `Content-Type` is always unsafe (fails MIME parsing).
 */
export function corsUnsafeHeaderNames(headers: unknown): string[] | null {
  if (!isHeaderMap(headers)) return null
  const entries = Object.entries(headers)
  const names = new Set<string>()
  for (const [k] of entries) {
    const name = k.trim().toLowerCase()
    if (!BROWSER_HEADERS.has(name) && !BROWSER_HEADER_PREFIXES.some(p => name.startsWith(p)))
      names.add(name)
  }
  const unsafe = new Set<string>()
  const safelisted: string[] = []
  let total = 0
  for (const name of names) {
    const vals = entries.filter(([k]) => k.trim().toLowerCase() === name).map(([, v]) => v)
    const dupContentType = name === 'content-type' && vals.length !== 1
    const allStrings = vals.every((v): v is string => typeof v === 'string')
    const value = !dupContentType && allStrings ? vals.map(v => v.trim()).join(', ') : null
    if (value !== null && SAFELISTED_NAMES.has(name) && safelistedValue(name, value)) {
      safelisted.push(name)
      total += value.length
    } else unsafe.add(name)
  }
  if (total > SAFELISTED_TOTAL_MAX_BYTES) for (const n of safelisted) unsafe.add(n)
  return [...unsafe].sort()
}
