/**
 * R3-14 / W1-C: LLM provider failure codes and transport retry/backoff.
 *
 * Extracted verbatim (W1-C, D5=B demotion) from the confirmation-kernel file
 * `src/server/retry-governor.ts`, which now keeps ONLY the pure typed oracle
 * remediation/verdict helpers. This module is runtime-layer state and must never be
 * reachable from a confirmation verdict root.
 *
 * Owns:
 *   1. Typed provider failure codes (`ProviderFailureCode`), so circuits switch on typed codes rather than
 *      re-classifying redacted/truncated `lastError` prose.
 *   2. Provider transport retry eligibility and backoff calculation.
 */
import { LLM_POOL_COOLDOWN_WAIT_BOUNDS } from '../../core/budgets/run-safety-budgets-llm.ts'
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
  | 'request_rejected'
  | 'request_size_limit'
  | 'no_allowed_host'

/** Every `ProviderFailureCode` exactly once: a new union member is a compile error until it is listed here. */
const PROVIDER_FAILURE_CODES: Readonly<Record<ProviderFailureCode, true>> = {
  quota: true,
  auth: true,
  rate_limited: true,
  server: true,
  stall: true,
  stream_drop: true,
  context_overflow: true,
  request_rejected: true,
  request_size_limit: true,
  no_allowed_host: true,
}

export function isProviderFailureCode(value: unknown): value is ProviderFailureCode {
  return typeof value === 'string' && Object.hasOwn(PROVIDER_FAILURE_CODES, value)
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

/** Wait before the one same-profile retry of a peak-load rejection: the provider's `Retry-After`, else uniform jitter. */
export function computePeakLoadRetryMs(input: {
  retryAfterMs?: number
  random: RuntimeEnv['random']
}): number {
  if (input.retryAfterMs !== undefined) return Math.max(0, Math.floor(input.retryAfterMs))
  const { minMs, maxMs } = FAILURE_POLICY.transport.peakLoadRetryJitterMs
  return Math.floor(minMs + unitDraw(input.random) * (maxMs - minMs))
}

/**
 * Pool sibling-cooldown wake time: the soonest sibling's `waitMs` plus a jittered spread
 * (`LLM_POOL_COOLDOWN_WAIT_BOUNDS.wakeSpreadMaxMs` / `wakeSpreadFraction`) past its `recoversAtMs`, so concurrent calls
 * parked on one cooldown wake staggered. The spread never pushes the sleep past `budgetLeftMs` (the call's remaining
 * `maxTotalWaitMs`); the result is always >= `waitMs`.
 */
function spreadSiblingWakeMs(input: {
  waitMs: number
  budgetLeftMs: number
  random: RuntimeEnv['random']
}): number {
  const { wakeSpreadMaxMs, wakeSpreadFraction } = LLM_POOL_COOLDOWN_WAIT_BOUNDS
  const waitMs = Math.max(0, input.waitMs)
  const spreadMs = Math.min(wakeSpreadMaxMs, waitMs * wakeSpreadFraction, Math.max(0, input.budgetLeftMs - waitMs))
  return waitMs + Math.floor(unitDraw(input.random) * spreadMs)
}

/** The planned sleep until the soonest cooling sibling of an exhausted round can serve again. */
export interface SiblingCooldownWait {
  readonly profileId: string
  /** When that sibling recovers. */
  readonly recoversInMs: number
  /** The sleep: `recoversInMs` plus the jittered wake spread. */
  readonly waitMs: number
}

/**
 * Pure plan of the sibling cooldown wait, shared by `providerPool` and the v9 turn driver: the soonest recovery among
 * the untried `siblings` (first wins a tie), or `null` when none recovers within `budgetLeftMs`.
 */
export function planSiblingCooldownWait(input: {
  siblings: readonly { readonly profileId: string; readonly recoversInMs: number }[]
  budgetLeftMs: number
  random: RuntimeEnv['random']
}): SiblingCooldownWait | null {
  const { siblings, budgetLeftMs, random } = input
  if (siblings.length === 0) return null
  const soonest = siblings.reduce((best, s) => (s.recoversInMs < best.recoversInMs ? s : best))
  if (soonest.recoversInMs > budgetLeftMs) return null
  const waitMs = spreadSiblingWakeMs({ waitMs: soonest.recoversInMs, budgetLeftMs, random })
  return { profileId: soonest.profileId, recoversInMs: soonest.recoversInMs, waitMs }
}
