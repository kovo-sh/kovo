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
