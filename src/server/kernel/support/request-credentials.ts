/**
 * C32-W1-K2 / C49 request-credential helpers for the fact graph and the dynamic RBAC / tenancy premises (pure kernel
 * support).
 *
 * Credential identity lives in request headers only: the canonical forwarding vocabulary of
 * `core/http/credential-headers.ts` plus the custody header names the broker / vault attested for that exchange
 * (`FactExchange.attestedAuthHeaders`). Everything else a request carries is request identity. Attested names are
 * filtered fail-closed against the core `NON_CREDENTIAL_SHAPING_HEADERS` deny-set: a framing, routing, tenant- or role-selector
 * header can never be laundered into a credential, so it always stays a request-shaping difference.
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import {
  isNonCredentialShapingHeader,
  isPrincipalCredentialHeader,
} from '../../core/http/credential-headers.ts'
import type { FactExchange } from '../fact-graph/types.ts'

/** RFC 9110 `token` grammar over lowercase names; anything else is not a header name and never attests. */
const HEADER_TOKEN_RE = /^[!#$%&'*+.^_`|~0-9a-z-]+$/

/**
 * R3-05 (C49): pre-C49 kernel custody names outside the forwarding set. They stay credentials when unattested, so a
 * producer that does not thread attestation never reads them as anonymous or request-shaping (attestation only adds).
 */
const KERNEL_CRED_FLOOR: ReadonlySet<string> = new Set(['api-key', 'private-token', 'x-token'])

const VOLATILE_REQ_HDRS: ReadonlySet<string> = new Set([
  'x-request-id',
  'x-correlation-id',
  'x-trace-id',
  'x-kovo-trace-id',
  'traceparent',
  'tracestate',
  'date',
  'content-length',
  'connection',
  'accept-encoding',
  'user-agent',
])

/** Host-added volatile transport / trace header (lowercase wire name): never custody, never request identity. */
export const isVolatileTransportHeader = (lower: string): boolean => VOLATILE_REQ_HDRS.has(lower)

/** Header names that can never carry a principal credential: request-shaping or volatile transport (lowercase wire name). */
const isKnownNonCredentialHeader = (lower: string): boolean =>
  isNonCredentialShapingHeader(lower) || isVolatileTransportHeader(lower)

/**
 * Canonical broker-attested auth header names: trimmed, lowercased, RFC 9110 tokens only, deduplicated and sorted.
 * Shaping and volatile transport headers are dropped fail-closed (they stay request-identity differences).
 */
export function canonicalAttestedAuthHeaders(
  raw: readonly unknown[] | null | undefined,
): readonly string[] {
  const out = new Set<string>()
  for (const name of raw ?? []) {
    if (typeof name !== 'string') continue
    const lower = name.trim().toLowerCase()
    if (!HEADER_TOKEN_RE.test(lower) || isKnownNonCredentialHeader(lower)) continue
    out.add(lower)
  }
  return Object.freeze([...out].sort())
}

/**
 * Principal-credential predicate for one exchange: the canonical forwarding vocabulary, the kernel floor, plus that
 * exchange's own attested custody names. Shaping headers are rejected again here so a hand-built fact cannot smuggle one in.
 */
export function exchangeAuthHeaderPredicate(
  ex: Pick<FactExchange, 'attestedAuthHeaders'>,
): (name: string) => boolean {
  const attested = new Set(canonicalAttestedAuthHeaders(ex.attestedAuthHeaders))
  return name => {
    const lower = name.trim().toLowerCase()
    return (
      lower.length > 0 &&
      !isNonCredentialShapingHeader(lower) &&
      (KERNEL_CRED_FLOOR.has(lower) || isPrincipalCredentialHeader(lower, attested))
    )
  }
}

/** The request-header plane of an exchange: all that credential and header-parity checks read. */
export type HeaderPlane = Pick<FactExchange, 'requestHeaders' | 'attestedAuthHeaders'>

/** Sorted `[name, trimmedValue]` pairs of the exchange's non-empty principal-credential request headers. */
export function credentialHeaderEntries(ex: HeaderPlane): Array<[string, string]> {
  const isAuth = exchangeAuthHeaderPredicate(ex)
  return Object.entries(ex.requestHeaders)
    .filter(([h, v]) => isAuth(h) && v.trim())
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
}

/**
 * Request-header parity modulo credentials and volatile transport headers. Each side drops only its own credential
 * headers, so a header one side attests but the other merely carries (or any one-sided shaping header such as a mode
 * or role selector) is a mismatch.
 */
export function nonCredHeadersMatch(a: HeaderPlane, b: HeaderPlane): boolean {
  const collect = (ex: HeaderPlane): Map<string, string> => {
    const isAuth = exchangeAuthHeaderPredicate(ex)
    const out = new Map<string, string>()
    for (const [k, v] of Object.entries(ex.requestHeaders)) {
      const lk = k.trim().toLowerCase()
      if (!lk || isAuth(lk) || VOLATILE_REQ_HDRS.has(lk)) continue
      out.set(lk, v.trim())
    }
    return out
  }
  const am = collect(a),
    bm = collect(b)
  return am.size === bm.size && [...am].every(([k, v]) => bm.get(k) === v)
}
