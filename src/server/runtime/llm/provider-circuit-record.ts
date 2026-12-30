/** Per-provider state the circuit breaker router (`provider-circuit.ts`) keeps, one record per profile. */
import type { ProviderCircuitConfig } from './provider-circuit-config.ts'
import {
  createFailbackDemotionState,
  type FailbackDemotionState,
} from './provider-circuit-failback.ts'
import type { ProviderCircuitFailureKind } from './provider-circuit-failure.ts'

export type ProviderCircuitState = 'CLOSED' | 'OPEN' | 'HALF_OPEN'

export interface ProviderCircuitOutcome {
  atMs: number
  ok: boolean
  retryableError: boolean
}

export interface ProviderCircuitRecord {
  state: ProviderCircuitState
  outcomes: ProviderCircuitOutcome[]
  consecutiveFailures: number
  consecutiveOpens: number
  trips: number
  cooldownUntilMs: number | null
  halfOpenProbeInFlight: boolean
  probeClaimedAtMs: number | null
  /** Stall trips not yet decayed (escalates the stall cooldown across intermittent successes). */
  stallStrikes: number
  lastStallAtMs: number | null
  lastTripAtMs: number | null
  /** When the latest failure that counted as a strike was observed (episode boundary for overlapping attempts). */
  lastCountedFailureAtMs: number | null
  /** Trailing streak of same-kind failures (reset on success, a different kind, or window expiry). */
  kindStreak: { kind: ProviderCircuitFailureKind; count: number; lastAtMs: number } | null
  /** Rolling successful-turn latency samples (newest last, bounded by `maxWindowSamples`) behind `rollingLatencyP99Ms`. */
  latencySamples: number[]
  /** When a turn was routed here to collect the first latency sample (`null`: none in flight; leased like a probe). */
  firstSampleClaimedAtMs: number | null
  /** Failback demotion state (`failback` policy only). */
  failback: FailbackDemotionState
  /** Flapping state of the profile's streams (`failback` policy only). */
  flapping: StreamFlappingState
}

/** Independent stream drops / stalls of one profile, and until when they keep sessions off it. */
export interface StreamFlappingState {
  /** The latest faults inside the rolling window, newest last (never more than the policy's threshold). */
  faultsAtMs: readonly number[]
  untilMs: number | null
}

/**
 * Note ONE independent stream drop or stall (the router already deduplicated overlapping evidence). Successes in between
 * do not reset the count: a provider that cuts every few streams still serves the others. `threshold` faults inside
 * `windowMs` mark the profile as flapping for `cooldownMs`; a further fault that still meets the threshold restarts it.
 */
export function noteStreamFault(
  state: StreamFlappingState,
  policy: {
    readonly windowMs: number
    readonly threshold: number
    readonly cooldownMs: number
  },
  now: number,
): void {
  const recent = state.faultsAtMs.filter(at => now - at <= policy.windowMs)
  state.faultsAtMs = [...recent, now].slice(-policy.threshold)
  if (state.faultsAtMs.length >= policy.threshold) state.untilMs = now + policy.cooldownMs
}

/** Whether the profile's streams are flapping at `now`; the cooldown's end makes it a normal candidate again. */
export function isFlapping(rec: ProviderCircuitRecord | undefined, now: number): boolean {
  const until = rec?.flapping.untilMs ?? null
  return until !== null && now < until
}

/** Whether a turn is already collecting the profile's first latency sample; an unreported claim lapses after `leaseMs`. */
export function isFirstSampleInFlight(
  rec: ProviderCircuitRecord | undefined,
  leaseMs: number,
  now: number,
): boolean {
  const claimedAtMs = rec?.firstSampleClaimedAtMs ?? null
  return claimedAtMs !== null && now - claimedAtMs < leaseMs
}

export function emptyRecord(): ProviderCircuitRecord {
  return {
    state: 'CLOSED',
    outcomes: [],
    consecutiveFailures: 0,
    consecutiveOpens: 0,
    trips: 0,
    cooldownUntilMs: null,
    halfOpenProbeInFlight: false,
    probeClaimedAtMs: null,
    stallStrikes: 0,
    lastStallAtMs: null,
    lastTripAtMs: null,
    lastCountedFailureAtMs: null,
    kindStreak: null,
    latencySamples: [],
    firstSampleClaimedAtMs: null,
    failback: createFailbackDemotionState(),
    flapping: { faultsAtMs: [], untilMs: null },
  }
}

/** Whether the failure streak or the window's error rate trips the circuit. */
export function shouldTrip(rec: ProviderCircuitRecord, c: ProviderCircuitConfig): boolean {
  if (rec.consecutiveFailures >= c.consecutiveFailureThreshold) return true
  const windowCalls = rec.outcomes.length
  if (windowCalls < c.minCallsForErrorRate) return false
  const windowErrors = rec.outcomes.reduce((n, o) => n + (o.ok ? 0 : 1), 0)
  return windowErrors / windowCalls >= c.errorRateThreshold
}

/** Whether a same-kind streak trips the circuit at that kind's own threshold. */
export function kindStreakTrips(
  kind: ProviderCircuitFailureKind,
  streak: number,
  c: ProviderCircuitConfig,
): boolean {
  if (kind === 'rate_limited') return streak >= c.rateLimitTripThreshold
  if (kind === 'server') return streak >= c.serverErrorTripThreshold
  return false
}

/** The `OPEN` cooldown of a trip, before any `Retry-After`; a stall trip also counts one more stall strike on `rec`. */
export function tripBackoffMs(
  rec: ProviderCircuitRecord,
  now: number,
  cause: ProviderCircuitFailureKind | 'stall',
  c: ProviderCircuitConfig,
): number {
  if (cause === 'stall' || cause === 'stall_timeout') {
    if (
      c.stallStrikeDecayMs > 0 &&
      rec.lastStallAtMs !== null &&
      now - rec.lastStallAtMs > c.stallStrikeDecayMs
    )
      rec.stallStrikes = 0
    rec.stallStrikes++
    rec.lastStallAtMs = now
    // Legacy parity: with default options strikes <= consecutiveOpens, so the curve is unchanged.
    const exponent = Math.max(rec.consecutiveOpens, rec.stallStrikes) - 1
    return Math.min(c.maxStallCooldownMs, c.stallCooldownMs * 2 ** exponent)
  }
  const base = cause === 'rate_limited' ? c.rateLimitCooldownMs : c.cooldownMs
  return Math.min(c.maxCooldownMs, base * 2 ** (rec.consecutiveOpens - 1))
}

export interface ProviderCircuitProviderSnapshot {
  state: ProviderCircuitState
  trips: number
  consecutiveFailures: number
  consecutiveOpens: number
  windowCalls: number
  windowErrors: number
  errorRate: number
  cooldownUntilMs: number | null
  halfOpenProbeInFlight: boolean
}

export interface ProviderCircuitTotals {
  trips: number
  stickyHits: number
  stickyFailovers: number
  avoidedRetries: number
  allOpenFallbacks: number
  activeStickySessions: number
}

export interface ProviderCircuitRouterSnapshot {
  providers: Record<string, ProviderCircuitProviderSnapshot>
  totals: ProviderCircuitTotals
}
