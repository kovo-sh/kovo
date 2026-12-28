/** Options of the circuit breaker router (`provider-circuit.ts`) and how they resolve against its defaults. */
import type { ProviderFailbackPolicy } from './provider-circuit-failback.ts'

export interface ProviderCircuitBreakerOptions {
  now?: () => number
  windowMs?: number
  cooldownMs?: number
  maxCooldownMs?: number
  consecutiveFailureThreshold?: number
  errorRateThreshold?: number
  minCallsForErrorRate?: number
  stallTimeoutMs?: number
  maxStickySessions?: number
  /** Lease after which an unreported `HALF_OPEN` probe slot is reclaimed (self-healing). */
  probeLeaseMs?: number
  /** Bound on tracked provider records (oldest inserted evicted on overflow). */
  maxTrackedProviders?: number
  /** Bound on sliding-window samples retained per provider. */
  maxWindowSamples?: number
  /** Base `OPEN` cooldown for a stall-timeout trip (default: `cooldownMs`). */
  stallCooldownMs?: number
  /**
   * Independent stall attempts inside `windowMs` (reset by a success or another failure kind) that trip the circuit
   * (default `1`: legacy single-stall trip). A single stall past the rolling served-latency p99 always trips.
   */
  stallTripThreshold?: number
  /** Cap on the escalated stall cooldown (default: `maxCooldownMs`). */
  maxStallCooldownMs?: number
  /** Quiet period after which stall strikes reset; `0` (default) resets strikes on any success. */
  stallStrikeDecayMs?: number
  /** Consecutive `rate_limited` failures that trip the circuit (default: `consecutiveFailureThreshold`). */
  rateLimitTripThreshold?: number
  /** Base `OPEN` cooldown for a rate-limit trip (default: `cooldownMs`; `Retry-After` still honored). */
  rateLimitCooldownMs?: number
  /** A `rate_limited` failure this soon after the last counted 429 strike is the same burst (default `0`: every 429). */
  rateLimitStrikeSpacingMs?: number
  /** Consecutive `server` (5xx) failures that trip the circuit (default: `consecutiveFailureThreshold`). */
  serverErrorTripThreshold?: number
  /** Failback demotion bounds; `null` (default) keeps pure candidate order (per-call `providerPool` routers). */
  failback?: ProviderFailbackPolicy | null
  /** Turn-boundary fallback pin release bounds; `null` (default) keeps every routable pin (no failback release). */
  fallbackPin?: ProviderFallbackPinPolicy | null
}

/** Fallback sticky-pin release bounds (`PROVIDER_FALLBACK_PIN_BOUNDS`). */
export interface ProviderFallbackPinPolicy {
  readonly slowFallbackLatencyRatio: number
  /** Longest a demotion holds the lead back behind a slow fallback (default: the `failback` policy's `floorMs`). */
  readonly slowFallbackProbeCooldownMs?: number
}

/** The router's defaults: every option that does not derive from another one. */
export type ProviderCircuitDefaults = Readonly<
  Required<
    Omit<
      ProviderCircuitBreakerOptions,
      | 'now'
      | 'stallCooldownMs'
      | 'maxStallCooldownMs'
      | 'stallStrikeDecayMs'
      | 'stallTripThreshold'
      | 'rateLimitTripThreshold'
      | 'rateLimitCooldownMs'
      | 'rateLimitStrikeSpacingMs'
      | 'serverErrorTripThreshold'
      | 'failback'
      | 'fallbackPin'
    >
  >
>

export interface ProviderCircuitConfig {
  windowMs: number
  cooldownMs: number
  maxCooldownMs: number
  consecutiveFailureThreshold: number
  errorRateThreshold: number
  minCallsForErrorRate: number
  stallTimeoutMs: number
  maxStickySessions: number
  probeLeaseMs: number
  maxTrackedProviders: number
  maxWindowSamples: number
  stallCooldownMs: number
  maxStallCooldownMs: number
  stallStrikeDecayMs: number
  stallTripThreshold: number
  rateLimitTripThreshold: number
  rateLimitCooldownMs: number
  rateLimitStrikeSpacingMs: number
  serverErrorTripThreshold: number
  failback: ProviderFailbackPolicy | null
  fallbackPin: ProviderFallbackPinPolicy | null
}

function finiteAtLeast(value: number | undefined, fallback: number, min: number): number {
  return typeof value === 'number' && Number.isFinite(value) ? Math.max(min, value) : fallback
}

export function resolveConfig(
  options: ProviderCircuitBreakerOptions,
  d: ProviderCircuitDefaults,
): ProviderCircuitConfig {
  const cooldownMs = finiteAtLeast(options.cooldownMs, d.cooldownMs, 0)
  const rate = finiteAtLeast(options.errorRateThreshold, d.errorRateThreshold, 0)
  const maxCooldownMs = Math.max(
    cooldownMs,
    finiteAtLeast(options.maxCooldownMs, d.maxCooldownMs, 0),
  )
  const consecutiveFailureThreshold = Math.floor(
    finiteAtLeast(options.consecutiveFailureThreshold, d.consecutiveFailureThreshold, 1),
  )
  const stallCooldownMs = finiteAtLeast(options.stallCooldownMs, cooldownMs, 0)
  return {
    windowMs: finiteAtLeast(options.windowMs, d.windowMs, 1),
    cooldownMs,
    maxCooldownMs,
    consecutiveFailureThreshold,
    errorRateThreshold: Math.min(1, rate),
    minCallsForErrorRate: Math.floor(
      finiteAtLeast(options.minCallsForErrorRate, d.minCallsForErrorRate, 1),
    ),
    stallTimeoutMs: finiteAtLeast(options.stallTimeoutMs, d.stallTimeoutMs, 0),
    maxStickySessions: Math.floor(finiteAtLeast(options.maxStickySessions, d.maxStickySessions, 1)),
    probeLeaseMs: finiteAtLeast(options.probeLeaseMs, d.probeLeaseMs, 0),
    maxTrackedProviders: Math.floor(
      finiteAtLeast(options.maxTrackedProviders, d.maxTrackedProviders, 1),
    ),
    maxWindowSamples: Math.floor(finiteAtLeast(options.maxWindowSamples, d.maxWindowSamples, 1)),
    stallCooldownMs,
    maxStallCooldownMs: Math.max(
      stallCooldownMs,
      finiteAtLeast(options.maxStallCooldownMs, maxCooldownMs, 0),
    ),
    stallStrikeDecayMs: finiteAtLeast(options.stallStrikeDecayMs, 0, 0),
    stallTripThreshold: Math.floor(finiteAtLeast(options.stallTripThreshold, 1, 1)),
    rateLimitTripThreshold: Math.floor(
      finiteAtLeast(options.rateLimitTripThreshold, consecutiveFailureThreshold, 1),
    ),
    rateLimitCooldownMs: finiteAtLeast(options.rateLimitCooldownMs, cooldownMs, 0),
    rateLimitStrikeSpacingMs: finiteAtLeast(options.rateLimitStrikeSpacingMs, 0, 0),
    serverErrorTripThreshold: Math.floor(
      finiteAtLeast(options.serverErrorTripThreshold, consecutiveFailureThreshold, 1),
    ),
    failback: options.failback ?? null,
    fallbackPin: options.fallbackPin ?? null,
  }
}
