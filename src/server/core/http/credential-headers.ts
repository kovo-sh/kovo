/**
 * One authoritative credential-header vocabulary for the broker, redirect stripping, wire provenance, and the
 * non-AuthZ / trace-witness replayers. Lowercased wire names only; pure, zero I/O.
 *
 * Purpose-separated projections (never union one into another):
 * - Forwarding / stripping: `CREDENTIAL_HEADERS` (+ `BROKER_OWNED_HEADERS` framing).
 * - Principal identity: `isPrincipalCredentialHeader` = forwarding vocabulary + broker/vault-attested custody names.
 * - Session capture (browser personas): `isSessionCaptureHeader` = forwarding vocabulary + anti-forgery replay names.
 * - Redaction / scrubbing: `isRedactionCandidateHeader` = broad auth-like stems, where over-inclusion is harmless.
 * - Never-credential deny-set: `NON_CREDENTIAL_SHAPING_HEADERS` / `isNonCredentialShapingHeader` (framing, routing,
 *   tenant / role / mode selectors) — an attestation can never promote one of these to a credential.
 */
import { PROTOCOL_FRAMING_HEADERS } from '../../protocol/operation-ir.ts'

/** RFC 7235 / RFC 6265 request-side credential carriers (`Authorization`, `Proxy-Authorization`, `Cookie`). */
// @syntactic-regex: wire-grammar RFC 9110 §11.6.2 / §11.7.2, RFC 6265 §5.4
export const RFC_REQUEST_CREDENTIAL_HEADERS: readonly string[] = Object.freeze([
  'authorization',
  'proxy-authorization',
  'cookie',
])

/** RFC 7235 / RFC 6265 credential carriers (request + response side). */
// @syntactic-regex: wire-grammar RFC 9110 §11.6.2 / §11.7.2, RFC 6265 §4.1 / §5.4
export const RFC_CREDENTIAL_HEADERS: ReadonlySet<string> = new Set([
  ...RFC_REQUEST_CREDENTIAL_HEADERS,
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
 * Fetch / user-agent baseline request headers: names a browser sets on every request itself (target, origin, content
 * negotiation, caching), never a credential. The shared core of the kernel's per-oracle transport allowlists; each
 * extends it with its own purpose-specific names. Lowercased wire names.
 */
// @syntactic-regex: wire-grammar RFC 9110, RFC 6454 — user-agent baseline request field names (target, origin, negotiation)
export const USER_AGENT_BASELINE_REQUEST_HEADERS: readonly string[] = Object.freeze([
  'host',
  'origin',
  'referer',
  'accept',
  'accept-language',
  'accept-encoding',
  'user-agent',
  'connection',
  'cache-control',
])

export {
  TRACE_CORRELATION_REQUEST_HEADERS,
  TRANSPORT_FRAMING_REQUEST_HEADERS,
} from './header-read.ts'

/**
 * Principal-identity projection: the forwarding vocabulary plus custody header names the broker / vault attested
 * for this exchange (e.g. a persona's `apikey` or `private-token`). An attestation never promotes a request-shaping
 * header (`isNonCredentialShapingHeader`, e.g. a vault-exported `x-csrf-token`) to identity, matching the kernel's
 * fail-closed filter: otherwise one cookie persona would fingerprint differently on a GET and a CSRF-bearing POST.
 */
export function isPrincipalCredentialHeader(
  name: string,
  attestedHeaderNames: ReadonlySet<string>,
): boolean {
  const lower = name.trim().toLowerCase()
  return (
    CREDENTIAL_HEADERS.has(lower) ||
    (attestedHeaderNames.has(lower) && !isNonCredentialShapingHeader(lower))
  )
}

/** Canonical anti-forgery (CSRF / XSRF) request + response header names, lowercased wire names. */
export const ANTI_FORGERY_HEADER_NAMES: readonly string[] = Object.freeze([
  'x-csrf-token',
  'x-xsrf-token',
  'x-csrftoken',
  'csrf-token',
  'xsrf-token',
])

/**
 * RFC / Fetch request-shaping headers that are NEVER principal credentials, whatever an attestation claims: HTTP framing
 * and content negotiation, origin / routing, protocol framing (`PROTOCOL_FRAMING_HEADERS`), method override and
 * anti-forgery replay. Exact lowercase wire names.
 */
// @syntactic-regex: wire-grammar RFC 9110 — request-shaping field names (framing, negotiation, routing, override, replay)
const RFC_SHAPING_REQUEST_HEADERS: readonly string[] = Object.freeze([
  'host',
  'origin',
  'referer',
  'accept',
  'content-type',
  'content-length',
  'content-encoding',
  'transfer-encoding',
  'connection',
  'upgrade',
  'te',
  'expect',
  'range',
  'via',
  'forwarded',
  'user-agent',
  'cache-control',
  'pragma',
  'x-real-ip',
  'x-requested-with',
  'x-http-method-override',
  'x-http-method',
  'x-method-override',
  ...PROTOCOL_FRAMING_HEADERS,
  ...ANTI_FORGERY_HEADER_NAMES,
])

/**
 * Custom tenant / role / mode / impersonation selector request headers: never credentials, so they stay request-shaping
 * differences (the kernel's attestation deny-set), but unlike `RFC_SHAPING_REQUEST_HEADERS` they are app vocabulary,
 * not RFC / Fetch grammar, and stay tenant-context candidates (`isTenantContextHeaderName`). Only ever a deny-set (a name
 * here can never be promoted to a credential) and a candidate seed: no authorization verdict reads this list.
 */
// @syntactic-regex: wire-grammar `isTenantContextHeaderName` — exact request-header names; deny-set only, never a credential
export const TENANCY_ROLE_SELECTOR_HEADERS: readonly string[] = Object.freeze([
  'x-tenant',
  'x-tenant-id',
  'x-org-id',
  'x-organization-id',
  'x-workspace-id',
  'x-account-id',
  'x-role',
  'x-user-role',
  'x-mode',
  'x-impersonate',
  'x-impersonate-user',
])

/**
 * Never-credential deny-set: RFC / Fetch request shaping plus the tenant / role selector headers. The kernel filters
 * broker attestations against this set fail-closed (`kernel/support/request-credentials.ts`), so these names always
 * stay request-shaping differences.
 */
export const NON_CREDENTIAL_SHAPING_HEADERS: ReadonlySet<string> = new Set([
  ...RFC_SHAPING_REQUEST_HEADERS,
  ...TENANCY_ROLE_SELECTOR_HEADERS,
])

/** Shaping header families matched by prefix (content negotiation, conditional requests, fetch metadata, proxies). */
const NON_CREDENTIAL_SHAPING_PREFIXES: readonly string[] = [
  'accept-',
  'content-',
  'if-',
  'sec-',
  'access-control-',
  'x-forwarded-',
  'next-router-',
]

const RFC_SHAPING_REQUEST_HEADER_SET: ReadonlySet<string> = new Set(RFC_SHAPING_REQUEST_HEADERS)

/** True when `lower` (trimmed lowercase wire name) is pure RFC / Fetch request shaping (no app selector vocabulary). */
export function isRfcShapingHeader(lower: string): boolean {
  return (
    RFC_SHAPING_REQUEST_HEADER_SET.has(lower) ||
    NON_CREDENTIAL_SHAPING_PREFIXES.some(p => lower.startsWith(p))
  )
}

/** True when `lower` (trimmed lowercase wire name) is a request-shaping header that can never carry a credential. */
export function isNonCredentialShapingHeader(lower: string): boolean {
  return NON_CREDENTIAL_SHAPING_HEADERS.has(lower) || isRfcShapingHeader(lower)
}

/** Anti-forgery headers a browser session must replay; capture-only, never principal identity. */
const SESSION_CAPTURE_REPLAY_HEADERS: ReadonlySet<string> = new Set(ANTI_FORGERY_HEADER_NAMES)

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

/**
 * Canonical framework anti-forgery form-field wire names (exact, case-insensitive): `_csrf` / `csrf` / `csrf_token` /
 * `csrf-token` / `csrftoken`, the `xsrf` variants, `csrfmiddlewaretoken`, `authenticity_token`,
 * `__RequestVerificationToken`, `_token` and `anti_forgery_token`.
 */
// @syntactic-regex: wire-grammar `classifyAntiForgeryFormField` — exact anti-forgery form-field names, whole-name match
const CANONICAL_ANTI_FORGERY_FIELD_RE =
  /^(?:_?csrf(?:[_-]?token)?|csrfmiddlewaretoken|_token|_?xsrf(?:[_-]?token)?|authenticity_token|__requestverificationtoken|anti_?forgery_?token)$/i

/**
 * Last syntactic segment of a form field name, split on punctuation, brackets and camelCase (`user[formToken]` →
 * `token`, `token_type` → `type`, `tokentype` → `tokentype`).
 */
function finalFieldNameSegment(name: string): string | undefined {
  return name
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .split(/[^A-Za-z0-9]+/)
    .filter(Boolean)
    .at(-1)
    ?.toLowerCase()
}

/**
 * An anti-forgery form field: a canonical framework name, or a generic field whose final name segment is `token` with an
 * opaque (`generic_token`) or plain-integer (`ordinal_token`) value. The host harvests only `canonical` and
 * `generic_token`; the kernel's token-absence veto fails closed on every variant (a numeric nonce is still a token).
 */
export type AntiForgeryFormField = 'canonical' | 'generic_token' | 'ordinal_token'

/**
 * The one anti-forgery form-field classifier shared by the host harvester (core/http/csrf-extract.ts) and the receipt
 * kernel's token-absence veto, so a field the host harvests as a token can never read as token-less in the kernel. A
 * canonical name carries any non-empty value; a generic `*token` field (`form_token`, `formToken`) with a plain-integer
 * value is `ordinal_token` (a page cursor to the harvester, still a possible numeric nonce to the kernel veto);
 * `token_type` / `record_id` never qualify.
 */
export function classifyAntiForgeryFormField(
  name: string,
  value: string,
): AntiForgeryFormField | null {
  const v = value.trim()
  if (v.length === 0) return null
  if (CANONICAL_ANTI_FORGERY_FIELD_RE.test(name.trim())) return 'canonical'
  if (finalFieldNameSegment(name) !== 'token') return null
  return /^[+-]?\d+$/.test(v) ? 'ordinal_token' : 'generic_token'
}
