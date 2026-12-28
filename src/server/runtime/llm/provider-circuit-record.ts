/** Per-provider state the circuit breaker router (`provider-circuit.ts`) keeps, one record per profile. */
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
    failback: createFailbackDemotionState(),
    flapping: { faultsAtMs: [], untilMs: null },
  }
}
