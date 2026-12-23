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

/** Per-exchange transport framing the client stack rewrites (body length, connection reuse, transfer coding). */
// @syntactic-regex: wire-grammar
export const TRANSPORT_FRAMING_REQUEST_HEADERS: readonly string[] = Object.freeze([
  'content-length',
  'connection',
  'accept-encoding',
])

/** Per-request trace / correlation identifiers (W3C Trace Context + de-facto request ids): volatile, never identity. */
// @syntactic-regex: wire-grammar
export const TRACE_CORRELATION_REQUEST_HEADERS: readonly string[] = Object.freeze([
  'x-request-id',
  'x-correlation-id',
  'x-trace-id',
  'traceparent',
  'tracestate',
])

/**
 * Volatile per-exchange request headers the client stack or host rewrites on every send (trace / correlation ids,
 * transport framing, `date`, the user-agent string and content negotiation): never request identity, so a
 * control-vs-terminal differential on them alone is no differential. `host` is deliberately excluded (a different
 * target authority is a real differential). Lowercased wire names.
 */
// @syntactic-regex: wire-grammar
export const VOLATILE_TRANSPORT_REQUEST_HEADERS: ReadonlySet<string> = new Set([
  ...TRACE_CORRELATION_REQUEST_HEADERS,
  'x-kovo-trace-id',
  ...TRANSPORT_FRAMING_REQUEST_HEADERS,
  'date',
  'user-agent',
  'content-type',
  'accept',
  'accept-language',
])

/** True when `lower` (trimmed lowercase wire name) is a volatile transport / trace request header. */
export const isVolatileTransportHeader = (lower: string): boolean =>
  VOLATILE_TRANSPORT_REQUEST_HEADERS.has(lower)
