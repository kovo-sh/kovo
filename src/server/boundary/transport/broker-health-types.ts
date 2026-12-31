/**
 * Per-origin, per-route and aggregate rate-bucket health records of the request broker. Split out of
 * `broker-types.ts` (behavior-preserving), which re-exports every public symbol here.
 */
import type { DeclaredQuotaPolicy } from './rate-limit-headers.ts'

export type AggregateRateBucket = {
  tokens: number
  lastRefill: number
  lastUsed: number
  inFlight: number
}

export type OriginHealth = {
  /** The origin answered an application response at least once (`markOriginAnswered`); never reset by a later outage. */
  answered: boolean
  errors5xx: number[]
  errors429: number[]
  openReason?: string | undefined
  openUntil?: number | undefined
  /** Consecutive trips drive the per-origin exponential backoff. */
  consecutiveOpens: number
  /** Last computed backoff (exposed for tests/diagnostics). */
  backoffMs: number
  /** 5xx observations attributable to our own active injection/parser probes (never trips). */
  probeInduced5xx: number[]
  tokens: number
  lastRefill: number
  inFlight: number
  /** Adaptive rate cap after 429 pressure; recovers toward the configured cap on healthy responses. */
  adaptiveRps?: number | undefined
  retryAfterUntil?: number | undefined
  /** Last AIMD 429 pace step (`stepThrottlePacing`); its echo credits expire with the circuit window. */
  throttlePacedAt?: number | undefined
  /** Requests already in flight at that pace step whose responses are echoes (never re-pace nor charge the breaker). */
  throttleEchoCredit?: number | undefined
  /** Consecutive origin 429-exhaustion pacing cooldowns (doubles the cooldown); reset by a healthy response. */
  throttleCooldowns?: number | undefined
  /** Last AIMD decrease or `+1` recovery step; `stepThrottleRecovery` waits one recovery window after it. */
  adaptiveStepAt?: number | undefined
  /** Latest server-declared windowed quota (`parseRateLimitHeaders`); caps AIMD recovery and sets its window. */
  declaredQuota?: DeclaredQuotaPolicy | undefined
}

/**
 * Route-scoped `429` cooldown keyed by `routeCircuitKey`: a single throttled route waits out its own Retry-After /
 * backoff while sibling routes keep flowing; only >= 2 distinct throttled templates escalate origin-wide.
 */
export type RouteThrottleHealth = {
  readonly origin: string
  readonly template: string
  /** Admission deadline for THIS route only (Retry-After, else the doubling circuit backoff). */
  retryAfterUntil: number
  /** Last ambient (non-self-induced) 429 on this route; the escalation window reads it. */
  lastAmbient429At: number
  /** Consecutive throttles on this route (drives the backoff when no Retry-After is sent). */
  consecutive: number
}

export type RouteHealth = {
  failures: number[]
  openUntil?: number | undefined
  cooldownMs: number
  halfOpen: boolean
  consecutiveOpens: number
}
