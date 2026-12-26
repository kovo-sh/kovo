/**
 * Response-plane transport metadata (pure k2 fact-graph leaf): the header fields a server, cache or proxy adds to describe
 * the message itself, whoever asked. RFC 9110 / 9111 / 9112 framing, validator, freshness and negotiation fields, plus
 * the browser security policies. Closed by the standards' own field names, never by value.
 *
 * Response plane ONLY. The request plane keeps `isTransportHeaderKey`: a caller that sends one of these names chose its
 * value, and `signed-url-exchange.ts` / `owner-sent-capability.ts` must still see it. Never listed here: a field that
 * carries a session, credential, redirect, caller or resource identity (`Set-Cookie`, `Location`, `Content-Location`,
 * `WWW-Authenticate`, `Link`, `X-Request-Id`, `Access-Control-Allow-Origin`) or any application header.
 */
import { isTransportHeaderKey } from './predicates.ts'

// @syntactic-regex: wire-grammar RFC 9110, RFC 9111 §5, RFC 9112 §6, RFC 6797 §6.1, W3C CSP — header field names
const RESPONSE_TRANSPORT_KEYS: ReadonlySet<string> = new Set([
  // RFC 9110 negotiation, validators, message context; RFC 9111 caching; RFC 9112 framing.
  'accept-ranges',
  'age',
  'allow',
  'content-encoding',
  'content-language',
  'etag',
  'expires',
  'keep-alive',
  'last-modified',
  'retry-after',
  'server',
  'trailer',
  'transfer-encoding',
  'vary',
  'via',
  // Browser security policies.
  'content-security-policy',
  'cross-origin-embedder-policy',
  'cross-origin-opener-policy',
  'cross-origin-resource-policy',
  'permissions-policy',
  'referrer-policy',
  'strict-transport-security',
  'x-content-type-options',
  'x-frame-options',
])

/** `key` (any case) is transport metadata of a RESPONSE: its value names no caller, record or capability. */
export const isTransportResponseHeaderKey = (key: string): boolean =>
  isTransportHeaderKey(key) || RESPONSE_TRANSPORT_KEYS.has(key.trim().toLowerCase())
