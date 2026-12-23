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
import { LLM_POOL_COOLDOWN_WAIT_BOUNDS } from '../../core/budgets/run-safety-budgets-llm.ts'
import { liveHostRuntime } from '../../core/fx/host-runtime.ts'
import type { RuntimeEnv } from '../../core/fx/runtime-env.ts'
import { FAILURE_POLICY } from './failure-policy.ts'

export type ProviderFailureCode =
  | 'quota'
  | 'auth'
  | 'rate_limited'
  | 'server'
  | 'stall'
  | 'stream_drop'
  | 'context_overflow'

/** Every `ProviderFailureCode` exactly once: a new union member is a compile error until it is listed here. */
const PROVIDER_FAILURE_CODES: Readonly<Record<ProviderFailureCode, true>> = {
  quota: true,
  auth: true,
  rate_limited: true,
  server: true,
  stall: true,
  stream_drop: true,
  context_overflow: true,
}

export function isProviderFailureCode(value: unknown): value is ProviderFailureCode {
  return typeof value === 'string' && Object.hasOwn(PROVIDER_FAILURE_CODES, value)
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
  nowMs = liveHostRuntime.wallNow(),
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
  nowMs = liveHostRuntime.wallNow(),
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

/** Clamp an injected `RuntimeEnv.random()` draw into `[0, 1]` (a misbehaving source never widens a bound). */
function unitDraw(random: RuntimeEnv['random']): number {
  const r = random()
  return Number.isFinite(r) ? Math.min(1, Math.max(0, r)) : 0
}

/**
 * Transport retry backoff. A provider `Retry-After` is honored as sent (clamped to `maxRetryAfterMs`); otherwise the
 * exponential ceiling `cap = min(maxBackoffMs, baseMs * 2^(attempt-1))` is drawn with floored full jitter,
 * `uniform[min(baseMs, cap), cap]` from the injected `random` (`RuntimeEnv.random`). Concurrent retries of the same
 * provider then spread across the window instead of re-hitting it in lockstep, and never retry sooner than `baseMs`.
 */
export function computeProviderRetryBackoffMs(input: {
  retryAfterMs?: number
  attempt: number
  baseMs: number
  maxBackoffMs?: number
  maxRetryAfterMs?: number
  random: RuntimeEnv['random']
}): number {
  const maxRetryAfterMs = input.maxRetryAfterMs ?? FAILURE_POLICY.transport.maxRetryAfterSleepMs
  if (input.retryAfterMs !== undefined && Number.isFinite(input.retryAfterMs) && input.retryAfterMs >= 0) {
    return Math.min(maxRetryAfterMs, Math.max(0, Math.floor(input.retryAfterMs)))
  }
  const maxBackoffMs = input.maxBackoffMs ?? FAILURE_POLICY.transport.maxBackoffMs
  const exp = Math.max(0, Math.floor(input.attempt) - 1)
  const capMs = Math.max(0, Math.min(maxBackoffMs, input.baseMs * 2 ** exp))
  const floorMs = Math.max(0, Math.min(input.baseMs, capMs))
  return Math.floor(floorMs + unitDraw(input.random) * (capMs - floorMs))
}

/**
 * Pool sibling-cooldown wake time: the soonest sibling's `waitMs` plus a jittered spread
 * (`LLM_POOL_COOLDOWN_WAIT_BOUNDS.wakeSpreadMaxMs` / `wakeSpreadFraction`) past its `recoversAtMs`, so concurrent calls
 * parked on one cooldown wake staggered. The spread never pushes the sleep past `budgetLeftMs` (the call's remaining
 * `maxTotalWaitMs`); the result is always >= `waitMs`.
 */
export function spreadSiblingWakeMs(input: {
  waitMs: number
  budgetLeftMs: number
  random: RuntimeEnv['random']
}): number {
  const { wakeSpreadMaxMs, wakeSpreadFraction } = LLM_POOL_COOLDOWN_WAIT_BOUNDS
  const waitMs = Math.max(0, input.waitMs)
  const spreadMs = Math.min(wakeSpreadMaxMs, waitMs * wakeSpreadFraction, Math.max(0, input.budgetLeftMs - waitMs))
  return waitMs + Math.floor(unitDraw(input.random) * spreadMs)
}
