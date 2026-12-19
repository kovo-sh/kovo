/**
 * Round-scoped broker Retry-After policy (`layer: verify`). A proof round of a rate-limit route (`xff_ratelimit_bypass`,
 * `anti_abuse_parity`, `app_stated_limits`) measures the target's own limiter: its 429 IS the evidence, and its
 * differential arms must reach the wire back-to-back. Honoring a declared `Retry-After` (e.g. 20s) between arms would
 * refill the target's bucket and exhaust the round clock before the varied arm runs, so those rounds send every hop as
 * a broker `rawRateLimitProbe`: the 429 returns as-is and a Retry-After never delays admission. Every other round (and
 * every explore round) keeps normal broker 429 pacing. The policy derives only from the DECLARED oracle's resolved
 * route, never from wire content.
 */
import type { RuntimeHttpRequest } from '../../core/ports/kovo-scan-runtime.ts'
import { assertNever } from '../../run-status.ts'
import { resolveOracleRoute, settlementOracleName } from './prove-oracle-routing.ts'
import { APP_STATED_LIMITS_ORACLE } from './prove-app-stated-limits-route.ts'
import { XFF_RATELIMIT_ORACLE } from './prove-xff-ratelimit-route.ts'

/** `honor`: broker 429 pacing + Retry-After admission waits; `raw_429`: a rate-limit probe round (see module doc). */
export type RoundRetryAfterPolicy = 'honor' | 'raw_429'

/** Canonical `--prove` name of the anti-abuse burst route (registry row in `oracle-spec-registry.ts`). */
const ANTI_ABUSE_PARITY_ROUTE = 'anti_abuse_parity'

/** The Retry-After policy of round `round` of the declared `oracle` (explore rounds and undeclared oracles honor it). */
export function roundRetryAfterPolicyOf(
  round: 0 | 1 | 2,
  input: { readonly oracle?: string | undefined },
): RoundRetryAfterPolicy {
  if (round === 0 || input.oracle === undefined) return 'honor'
  const canonical = resolveOracleRoute(settlementOracleName(input.oracle))?.canonical
  return canonical === XFF_RATELIMIT_ORACLE ||
    canonical === ANTI_ABUSE_PARITY_ROUTE ||
    canonical === APP_STATED_LIMITS_ORACLE
    ? 'raw_429'
    : 'honor'
}

/** The send-request fields a hop of a round under `policy` carries to the broker. */
export function retryAfterWireOf(
  policy: RoundRetryAfterPolicy,
): Pick<RuntimeHttpRequest, 'rawRateLimitProbe'> {
  switch (policy) {
    case 'honor':
      return {}
    case 'raw_429':
      return { rawRateLimitProbe: true }
    default:
      return assertNever(policy)
  }
}
