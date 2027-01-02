/**
 * The typed provider failures the circuit breaker router (`provider-circuit.ts`) records, and how severe each one is for
 * the profile's health.
 */

/** Typed provider failure kinds (superset of the runtime `ProviderFailureKind`). */
export type ProviderCircuitFailureKind =
  | 'rate_limited'
  | 'quota'
  | 'auth'
  | 'server'
  | 'stall'
  | 'stall_timeout'
  | 'stream_drop'
  | 'context_overflow'
  | 'request_rejected'
  | 'request_size_limit'
  | 'no_allowed_host'
  | 'other'

export interface ProviderCircuitFailureInput {
  kind: ProviderCircuitFailureKind
  status?: number | null
  retryAfterMs?: number | null
  /** Observed no-token stall duration; trips immediately once `>= stallTimeoutMs`. */
  stallDurationMs?: number | null
  isStallTimeout?: boolean
  /** Hard (non-transient) failure flag from the typed classifier (telemetry only; never trips alone). */
  hard?: boolean
  /**
   * When the failed request reached the provider (its permit grant). A request sent before the profile's last counted
   * failure (or latest failback fault) was observed overlaps that episode: it never strikes, trips, or escalates.
   */
  startedAtMs?: number
}

type FailureSeverity = 'neutral' | 'retryable' | 'stall'

export function classifyFailure(
  failure: ProviderCircuitFailureInput,
  stallTimeoutMs: number,
): FailureSeverity {
  // The request's own fault or the user's settings, never the profile's health.
  if (
    failure.kind === 'context_overflow' ||
    failure.kind === 'request_rejected' ||
    failure.kind === 'request_size_limit' ||
    failure.kind === 'no_allowed_host'
  )
    return 'neutral'
  if (failure.kind === 'stall_timeout' || failure.isStallTimeout === true) return 'stall'
  if (
    failure.kind === 'stall' &&
    typeof failure.stallDurationMs === 'number' &&
    failure.stallDurationMs >= stallTimeoutMs
  )
    return 'stall'
  return 'retryable'
}
