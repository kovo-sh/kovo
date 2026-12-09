/**
 * R3-14 / W1-C: LLM provider failure handoff and transport retry/backoff.
 *
 * Extracted verbatim (W1-C, D5=B demotion) from the confirmation-kernel file
 * `src/server/retry-governor.ts`, which now keeps ONLY the pure typed oracle
 * remediation/verdict helpers. This module is runtime-layer state and must never be
 * reachable from a confirmation verdict root.
 *
 * Owns:
 *   1. Typed provider failure codes (`ProviderFailureCode`) and persisted profile failure
 *      metadata (`PersistedProviderFailureMeta`) so circuits switch on stored typed codes
 *      rather than re-classifying redacted/truncated `lastError` prose.
 *   2. The transient profile-failure handoff cache (keyed by profileId, never runId).
 *   3. Provider transport retry eligibility and backoff calculation.
 */
import { FAILURE_POLICY } from './failure-policy.ts'

export type ProviderFailureCode =
  | 'quota'
  | 'auth'
  | 'rate_limited'
  | 'server'
  | 'stall'
  | 'stream_drop'
  | 'context_overflow'

const PROVIDER_FAILURE_CODE_SET: ReadonlySet<string> = new Set<ProviderFailureCode>([
  'quota',
  'auth',
  'rate_limited',
  'server',
  'stall',
  'stream_drop',
  'context_overflow',
])

export function isProviderFailureCode(value: unknown): value is ProviderFailureCode {
  return typeof value === 'string' && PROVIDER_FAILURE_CODE_SET.has(value)
}

export interface PersistedProviderFailureMeta {
  readonly kind: ProviderFailureCode
  readonly hard: boolean
  readonly status: number | null
  readonly recordedAt: number
}

// ---------------------------------------------------------------------------
// Transient profile-failure handoff cache (keyed by profileId, never runId)
// ---------------------------------------------------------------------------

const PROFILE_FAILURE_HANDOFF_TTL_MS = 30_000
const latestProfileFailureMeta = new Map<string, PersistedProviderFailureMeta>()

/**
 * Record the typed failure metadata for `profileId` at the point of production inside
 * `provider.ts` right before invoking `onProfileFailure`, so downstream persistence in
 * `model-settings.ts` receives the typed code even across legacy `(id, errString, hard)` hooks.
 */
export function noteLatestProviderFailureForProfile(
  profileId: string,
  meta: PersistedProviderFailureMeta,
): void {
  if (!profileId) return
  latestProfileFailureMeta.set(profileId, meta)
}

/** Read (without clearing) a recent typed profile failure recorded for `profileId`. */
export function peekLatestProviderFailureForProfile(
  profileId: string,
  nowMs = Date.now(),
): PersistedProviderFailureMeta | null {
  const entry = latestProfileFailureMeta.get(profileId)
  if (!entry) return null
  if (nowMs - entry.recordedAt > PROFILE_FAILURE_HANDOFF_TTL_MS) {
    latestProfileFailureMeta.delete(profileId)
    return null
  }
  return entry
}

/** Consume and clear a recent typed profile failure recorded for `profileId`. */
export function consumeLatestProviderFailureForProfile(
  profileId: string,
  nowMs = Date.now(),
): PersistedProviderFailureMeta | null {
  const entry = peekLatestProviderFailureForProfile(profileId, nowMs)
  latestProfileFailureMeta.delete(profileId)
  return entry
}

// ---------------------------------------------------------------------------
// Provider transport retry backoff & eligibility (single authoritative helper)
// ---------------------------------------------------------------------------

export function shouldRetryProviderTransport(input: {
  retryable: boolean
  hard: boolean
  isLastCandidate: boolean
  transientAttempts: number
  maxTransportRetries: number
}): boolean {
  return (
    input.retryable
    && !input.hard
    && input.isLastCandidate
    && input.transientAttempts < input.maxTransportRetries
  )
}

export function computeProviderRetryBackoffMs(input: {
  retryAfterMs?: number
  attempt: number
  baseMs: number
  maxBackoffMs?: number
  maxRetryAfterMs?: number
}): number {
  const maxRetryAfterMs = input.maxRetryAfterMs ?? FAILURE_POLICY.transport.maxRetryAfterSleepMs
  if (input.retryAfterMs !== undefined && Number.isFinite(input.retryAfterMs) && input.retryAfterMs >= 0) {
    return Math.min(maxRetryAfterMs, Math.max(0, Math.floor(input.retryAfterMs)))
  }
  const maxBackoffMs = input.maxBackoffMs ?? FAILURE_POLICY.transport.maxBackoffMs
  const exp = Math.max(0, Math.floor(input.attempt) - 1)
  return Math.max(0, Math.floor(Math.min(maxBackoffMs, input.baseMs * 2 ** exp)))
}
