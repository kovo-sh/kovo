/**
 * One authoritative credential-header vocabulary for the broker, redirect stripping, wire provenance, and the
 * non-AuthZ / trace-witness replayers. Lowercased wire names only; pure, zero I/O.
 *
 * Purpose-separated projections (never union one into another):
 * - Forwarding / stripping: `CREDENTIAL_HEADERS` (+ `BROKER_OWNED_HEADERS` framing).
 * - Principal identity: `isPrincipalCredentialHeader` = forwarding vocabulary + broker/vault-attested custody names.
 * - Session capture (browser personas): `isSessionCaptureHeader` = forwarding vocabulary + anti-forgery replay names.
 * - Redaction / scrubbing: `isRedactionCandidateHeader` = broad auth-like stems, where over-inclusion is harmless.
 */

/** RFC 7235 / RFC 6265 credential carriers (request + response side). */
const RFC_CREDENTIAL_HEADERS: ReadonlySet<string> = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'set-cookie',
])

/** Credential-bearing request headers: stripped cross-origin, never cloned into an anon control, never attested. */
export const CREDENTIAL_HEADERS: ReadonlySet<string> = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'x-api-key',
  'x-auth-token',
  'x-access-token',
  'x-session-token',
])

/** Headers the broker owns on the wire (persona injection + framing): never copied from a recorded frame. */
export const BROKER_OWNED_HEADERS: ReadonlySet<string> = new Set([
  ...CREDENTIAL_HEADERS,
  'content-length',
  'host',
])

/**
 * Principal-identity projection: the forwarding vocabulary plus custody header names the broker / vault attested
 * for this exchange (e.g. a persona's `apikey` or `private-token`). Rotating anti-forgery or locale headers are never
 * attested credentials, so they drop out without any name list.
 */
export function isPrincipalCredentialHeader(
  name: string,
  attestedHeaderNames: ReadonlySet<string>,
): boolean {
  const lower = name.trim().toLowerCase()
  return CREDENTIAL_HEADERS.has(lower) || attestedHeaderNames.has(lower)
}

/** Anti-forgery headers a browser session must replay; capture-only, never principal identity. */
const SESSION_CAPTURE_REPLAY_HEADERS: ReadonlySet<string> = new Set([
  'x-csrf-token',
  'x-xsrf-token',
])

/** Browser-session capture projection: request credentials (cookies ride the jar) plus anti-forgery replay names. */
export function isSessionCaptureHeader(name: string): boolean {
  const lower = name.trim().toLowerCase()
  return (
    (lower !== 'cookie' && CREDENTIAL_HEADERS.has(lower)) ||
    SESSION_CAPTURE_REPLAY_HEADERS.has(lower)
  )
}

const REDACTION_STEM_RE = /csrf|xsrf|token|secret|api[-_]?key|session|auth/i

/** Redaction projection: RFC carriers, the forwarding vocabulary, and broad auth-like stems (over-inclusion is harmless). */
export function isRedactionCandidateHeader(name: string): boolean {
  const lower = name.trim().toLowerCase()
  return (
    RFC_CREDENTIAL_HEADERS.has(lower) ||
    CREDENTIAL_HEADERS.has(lower) ||
    REDACTION_STEM_RE.test(lower)
  )
}
