/**
 * Neutral, protocol-agnostic HTTP header reads shared by every wire codec and the Flight classifier.
 * Pure, synchronous, zero I/O, zero dependencies (kernel-reachable).
 */

export type HeaderBag = Readonly<Record<string, string>> | null | undefined

/** Shared case-insensitive header read (`''` when absent). */
export function headerCI(headers: HeaderBag, name: string): string {
  const want = name.toLowerCase()
  for (const [k, v] of Object.entries(headers ?? {}))
    if (k.trim().toLowerCase() === want && typeof v === 'string') return v.trim()
  return ''
}

/** Shared media-type rule: `content-type` is exactly `type` (parameters and case ignored). */
export function hasMediaType(headers: HeaderBag, type: string): boolean {
  return (headerCI(headers, 'content-type').split(';')[0] ?? '').trim().toLowerCase() === type
}

/**
 * RFC 9110 §12.5.1: an `Accept` value naming only generic media ranges (the any-media range, `application/*`,
 * `application/json`), each with at most `q` weights: no vendor type or media-type parameter that could select a
 * representation. An empty value or an empty list element is not generic.
 */
export const isGenericAccept = (value: string): boolean =>
  value.split(',').every(range => {
    const [type, ...params] = range.split(';').map(x => x.trim().toLowerCase())
    const generic = type === '*/*' || type === 'application/*' || type === 'application/json'
    const weight = (w: string): boolean =>
      w !== '' && [...w].every(c => '0123456789.'.includes(c)) && +w <= 1
    return generic && params.every(p => p.startsWith('q=') && weight(p.slice(2)))
  })

/** Per-exchange transport framing the client stack rewrites (body length, connection reuse, transfer coding). */
// @syntactic-regex: wire-grammar RFC 9112 §6 / §9 — message framing and connection field names
export const TRANSPORT_FRAMING_REQUEST_HEADERS: readonly string[] = Object.freeze([
  'content-length',
  'connection',
  'accept-encoding',
])

/** Per-request trace / correlation identifiers (W3C Trace Context + de-facto request ids): volatile, never identity. */
// @syntactic-regex: wire-grammar W3C Trace Context Level 1 — trace / correlation request field names
export const TRACE_CORRELATION_REQUEST_HEADERS: readonly string[] = Object.freeze([
  'x-request-id',
  'x-correlation-id',
  'x-trace-id',
  'traceparent',
  'tracestate',
])

/**
 * The one volatile-transport request-header vocabulary (core codecs and the kernel's `request-credentials.ts` read this
 * binding): headers the client stack or host rewrites on every send (trace / correlation ids, transport framing, `date`,
 * the user-agent string). Never request identity, so a control-vs-terminal differential on them alone is no
 * differential. Content negotiation (`isContentNegotiationHeader`) is deliberately NOT volatile: the kernel's
 * same-request identity checks read a different `content-type` / `accept` as a different request. `host` is excluded
 * too (a different target authority is a real differential). Lowercased wire names.
 */
// @syntactic-regex: wire-grammar RFC 9112 §6, W3C Trace Context Level 1 — volatile transport field names
export const VOLATILE_TRANSPORT_REQUEST_HEADERS: ReadonlySet<string> = new Set([
  ...TRACE_CORRELATION_REQUEST_HEADERS,
  'x-kovo-trace-id',
  'date',
  ...TRANSPORT_FRAMING_REQUEST_HEADERS,
  'user-agent',
])

/** True when `lower` (trimmed lowercase wire name) is a volatile transport / trace request header. */
export const isVolatileTransportHeader = (lower: string): boolean =>
  VOLATILE_TRANSPORT_REQUEST_HEADERS.has(lower)

/**
 * RFC 9110 §12.5 / §8.3 content-negotiation and representation-format request headers. Request identity for the kernel
 * (never volatile), but never a principal or target differential on their own: a differential-existence check (the
 * Server Action control-vs-terminal differential) skips them on top of the volatile set. Lowercased wire names.
 */
// @syntactic-regex: wire-grammar RFC 9110 §8.3 / §12 — content negotiation field names
const CONTENT_NEGOTIATION_REQUEST_HEADERS: ReadonlySet<string> = new Set([
  'content-type',
  'accept',
  'accept-language',
])

/** True when `lower` (trimmed lowercase wire name) is a content-negotiation / representation-format request header. */
export const isContentNegotiationHeader = (lower: string): boolean =>
  CONTENT_NEGOTIATION_REQUEST_HEADERS.has(lower)
