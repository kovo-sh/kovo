/**
 * The one RFC 9110 / RFC 9112 lexical leaf for the transport boundary: field-name `token` syntax, field-value
 * control-character rejection, and the HTTP/1.x status-line grammar. Every header / status-line syntax check in the
 * broker and its wire clients reads one predicate below; a call site never spells its own grammar. Pure, zero I/O,
 * zero imports (keeps admission ↔ transport-config acyclic).
 */

// @syntactic-regex: rfc RFC 9110 §5.6.2 token = 1*tchar
const HTTP_TOKEN_RE = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/

/**
 * CR / LF / NUL in a field value (RFC 9110 §5.5: never valid, and the request-splitting carriers on the wire).
 * Exported as a RegExp only for the legacy `crlf` re-export in `transport-config.ts`; new callers use
 * {@link hasFieldValueCtl}.
 */
// @syntactic-regex: rfc RFC 9110 §5.5 field-value CR / LF / NUL rejection
export const FIELD_VALUE_CTL_RE = /[\r\n\0]/

// @syntactic-regex: rfc RFC 9112 §4 status-line = HTTP-version SP 3DIGIT SP [ reason-phrase ]
const STATUS_LINE_RE = /^HTTP\/1\.[01] (\d{3})(?: |$)/

/** RFC 9110 §5.6.2 `token` (header field names, WebSocket subprotocols, methods). */
export function isHttpToken(value: string): boolean {
  return value.length > 0 && HTTP_TOKEN_RE.test(value)
}

/** True when a field value carries CR, LF or NUL (RFC 9110 §5.5). */
export function hasFieldValueCtl(value: string): boolean {
  return FIELD_VALUE_CTL_RE.test(value)
}

/**
 * The status code of an HTTP/1.0 / HTTP/1.1 status line, or `null` when the line is malformed. The code is exactly
 * `3DIGIT` followed by SP or end of line (RFC 9112 §4), so `HTTP/1.1 2000` is rejected rather than read as `200`.
 */
export function parseStatusLine(line: string): number | null {
  const match = STATUS_LINE_RE.exec(line)
  return match ? Number(match[1]) : null
}
