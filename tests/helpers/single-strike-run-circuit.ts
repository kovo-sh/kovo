/**
 * Single-strike run-circuit options for tests that pin POST-trip mechanics (sibling preemption, cooling-profile skips,
 * all-cooling fail-available ordering, cooling-sibling waits) rather than the trip thresholds themselves. The production
 * `RUN_SHARED_COOLDOWN_POLICY` is load-aware (2 independent stalls or one past the rolling p99; 3 AIMD-spaced 429
 * strikes) and is pinned by `tests/flash-failover-hygiene.test.ts` and `tests/run-provider-cooldown.test.ts`.
 * Apply with `runProviderCircuit(runId, SINGLE_STRIKE_TRIP)` BEFORE the driver first touches the run's circuit.
 */
import type { ProviderCircuitBreakerOptions } from '../../src/server/engine/provider-circuit-breaker.ts'

export const SINGLE_STRIKE_TRIP: Readonly<ProviderCircuitBreakerOptions> = Object.freeze({
  stallTripThreshold: 1,
  rateLimitTripThreshold: 1,
  rateLimitStrikeSpacingMs: 0,
})
