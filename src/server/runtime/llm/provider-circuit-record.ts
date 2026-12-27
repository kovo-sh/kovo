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
  }
}
