/**
 * Broker circuit-breaker status exemptions: which target responses are bounded APPLICATION evidence rather than
 * host/route outage signals. Origin-down gateway/edge statuses (502–504, 520–526), timeouts, and transport failures
 * are NEVER exempt — they always count toward `broker.circuit_open`.
 */
import { PROBE_INDUCED_EXEMPT_HTTP_STATUSES } from '../../target-load-policy.ts'

/**
 * Plain 500/501 are application-level errors (parser/DB/template exceptions that differential and error probing
 * provoke by design), never availability evidence: they are accounted but never trip a route or origin breaker.
 * Exemption is status-only — no probe-class or payload heuristics. Origin-down gateway/edge 5xx
 * (`ORIGIN_DOWN_HTTP_STATUSES`) and transport failures are NEVER exempt.
 */
export function isApplicationErrorStatus(status: number): boolean {
  return PROBE_INDUCED_EXEMPT_HTTP_STATUSES.has(status)
}

/** True for a `POST` carrying a (non-empty) Next.js `Next-Action` Server Action header (case-insensitive name). */
export function isServerActionPost(method: string | null | undefined, headers: Readonly<Record<string, string | undefined>> | undefined): boolean {
  if (typeof method !== 'string' || method.trim().toUpperCase() !== 'POST' || !headers) return false
  return Object.entries(headers).some(([name, value]) => name.trim().toLowerCase() === 'next-action' && typeof value === 'string' && value.trim().length > 0)
}

/**
 * C11-A: an HTTP 500 to a `POST` + `Next-Action` request is an application-level Server Action exception (e.g. an
 * unauthenticated caller or a mismatched action payload throws inside the action), NOT a host outage — it never counts
 * toward the origin or route breaker. Every other status (502/503/504, regular 500s, ...) is unaffected.
 */
export function isServerActionApplicationError(status: number, serverActionPost: boolean | undefined): boolean {
  return serverActionPost === true && status === 500
}
