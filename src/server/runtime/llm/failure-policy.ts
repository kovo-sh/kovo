/**
 * W1-C: single declarative LLM provider failure policy (`FAILURE_POLICY`).
 *
 * Before W1-C the same provider failure facts were duplicated across four modules:
 *   - HTTP status -> (kind, retryable, hard, user-facing message) in `classifyProviderFailure`
 *     AND again (messages only) in `makeFetch`, plus `isTransientHttpStatus`;
 *   - kind -> default (retryable, hard) in the `ProviderFailureError` constructor;
 *   - rate-limit cooldown clamps (15s default / 1s min / 300s max) in BOTH `provider-stream.ts`
 *     (vendor burst-cooldown constants) and `model-settings.ts` (`RATE_LIMIT_*_COOLDOWN_MS`);
 *   - the 10-minute hard circuit in BOTH `provider.ts` and `model-settings.ts`, and the transient
 *     half-open/backoff schedule in `model-settings.ts`;
 *   - the 10s Retry-After sleep cap / 4s exponential cap in BOTH `provider.ts` and
 *     `retry-backoff.ts`.
 *
 * This module is the one authoritative table. It is pure (type-only imports, no clock reads,
 * no module-level mutable state); every helper takes `now` explicitly so `providerPool` and the
 * profile circuit stay deterministic under test.
 */
import type { ErrorFrame } from './provider-core-errors.ts'
import type { ProviderFailureCode } from './retry-backoff.ts'

/** Per-kind defaults applied when a producer does not override `retryable` / `hard`. */
export interface FailureKindPolicy {
  /** Same-provider transport retry is allowed by default. */
  readonly retryable: boolean
  /** Hard failures open the long circuit and are never transport-retried. */
  readonly hard: boolean
  /** Pool failover to the next candidate is allowed (context overflow would just repeat). */
  readonly failover: boolean
}

/** Typed HTTP status rule: which failure an upstream status maps to. */
export interface FailureStatusRule {
  readonly statuses?: readonly number[]
  readonly range?: readonly [min: number, max: number]
  readonly kind: ProviderFailureCode
  readonly retryable: boolean
  readonly hard: boolean
  /** Whether the provider's `Retry-After` hint is carried on the typed failure. */
  readonly carriesRetryAfter: boolean
  /** Fixed user-facing message; `null` uses the generic `HTTP <status>` message. */
  readonly message: string | null
}

export interface RateLimitCooldownPolicy {
  readonly defaultMs: number
  readonly minMs: number
  readonly maxMs: number
}

export interface TransientCooldownPolicy {
  /** First consecutive soft failure: half-open probe window. */
  readonly firstFailureMs: number
  /** Subsequent failures: `baseMs * 2^(streak - 2)` capped at `maxMs`. */
  readonly baseMs: number
  readonly maxMs: number
}

/**
 * Persisted `stall` quarantine: the first stall is `half_open` (one slow reasoning pause never removes a profile from
 * `selectProfilePool`); from the second consecutive strike it is `open`, so later cells route straight to the next
 * profile in `priority DESC`. Strike N uses `escalationMs[min(N, length) - 1]`.
 */
export interface StallCooldownPolicy {
  readonly escalationMs: readonly number[]
}

export interface FailurePolicy {
  readonly kinds: Readonly<Record<ProviderFailureCode, FailureKindPolicy>>
  readonly statuses: readonly FailureStatusRule[]
  readonly cooldown: {
    readonly hardMs: number
    readonly rateLimit: RateLimitCooldownPolicy
    readonly transient: TransientCooldownPolicy
    readonly stall: StallCooldownPolicy
  }
  readonly transport: {
    /** Longest provider `Retry-After` hint honored as a same-provider sleep. */
    readonly maxRetryAfterSleepMs: number
    /** Cap on exponential transport backoff when no `Retry-After` is present. */
    readonly maxBackoffMs: number
    /** Longest `Retry-After` worth one wait on the same profile instead of a cold failover (peak-load rejections). */
    readonly maxWarmRetryAfterMs: number
    /** Uniform jitter window of that one wait when the provider sent no `Retry-After`. */
    readonly peakLoadRetryJitterMs: { readonly minMs: number; readonly maxMs: number }
  }
}

export const FAILURE_POLICY: FailurePolicy = Object.freeze({
  kinds: Object.freeze({
    rate_limited: Object.freeze({ retryable: true, hard: false, failover: true }),
    quota: Object.freeze({ retryable: false, hard: true, failover: true }),
    auth: Object.freeze({ retryable: false, hard: true, failover: true }),
    server: Object.freeze({ retryable: true, hard: false, failover: true }),
    stall: Object.freeze({ retryable: true, hard: false, failover: true }),
    stream_drop: Object.freeze({ retryable: true, hard: false, failover: true }),
    context_overflow: Object.freeze({ retryable: false, hard: false, failover: false }),
    request_rejected: Object.freeze({ retryable: false, hard: false, failover: false }),
    request_size_limit: Object.freeze({ retryable: false, hard: false, failover: false }),
    no_allowed_host: Object.freeze({ retryable: false, hard: true, failover: true }),
  }),
  statuses: Object.freeze([
    Object.freeze({ statuses: Object.freeze([402]), kind: 'quota', retryable: false, hard: true, carriesRetryAfter: false, message: 'The provider quota or credit balance was exhausted.' }),
    Object.freeze({ statuses: Object.freeze([401, 403]), kind: 'auth', retryable: false, hard: true, carriesRetryAfter: false, message: 'The provider rejected the API key.' }),
    Object.freeze({ statuses: Object.freeze([429]), kind: 'rate_limited', retryable: true, hard: false, carriesRetryAfter: true, message: 'The provider rate limit was reached.' }),
    Object.freeze({ statuses: Object.freeze([404]), kind: 'server', retryable: false, hard: true, carriesRetryAfter: false, message: 'The provider endpoint or model was not found.' }),
    // Request Timeout, Conflict, Too Early: the same request may succeed on a retry or on a sibling profile.
    Object.freeze({
      statuses: Object.freeze([408, 409, 425]),
      kind: 'server',
      retryable: true,
      hard: false,
      carriesRetryAfter: true,
      message: null,
    }),
    Object.freeze({ range: Object.freeze([500, 599] as const), kind: 'server', retryable: true, hard: false, carriesRetryAfter: true, message: null }),
  ] as FailureStatusRule[]),
  cooldown: Object.freeze({
    hardMs: 10 * 60_000,
    rateLimit: Object.freeze({ defaultMs: 15_000, minMs: 1_000, maxMs: 300_000 }),
    transient: Object.freeze({ firstFailureMs: 15_000, baseMs: 30_000, maxMs: 5 * 60_000 }),
    stall: Object.freeze({ escalationMs: Object.freeze([60_000, 180_000, 300_000]) }),
  }),
  transport: Object.freeze({
    maxRetryAfterSleepMs: 10_000,
    maxBackoffMs: 4_000,
    maxWarmRetryAfterMs: 8_000,
    peakLoadRetryJitterMs: Object.freeze({ minMs: 500, maxMs: 2_500 }),
  }),
})

/** Default `(retryable, hard, failover)` for a typed failure kind. */
export function failureKindPolicy(kind: ProviderFailureCode, policy: FailurePolicy = FAILURE_POLICY): FailureKindPolicy {
  return policy.kinds[kind]
}

/** The status rule an upstream HTTP status maps to, or `null` when the status is not a typed provider failure. */
export function resolveStatusFailureRule(status: number, policy: FailurePolicy = FAILURE_POLICY): FailureStatusRule | null {
  for (const rule of policy.statuses) {
    if (rule.statuses?.includes(status)) return rule
    if (rule.range && status >= rule.range[0] && status <= rule.range[1]) return rule
  }
  return null
}

/** HTTP status of a provider overload (Anthropic `overloaded_error`): peak load, unlike every other `server` status. */
const OVERLOADED_STATUS = 529

/** Whether the provider refused the request for load alone (429 rate limit or 529 overload), so it may serve it shortly. */
export function isPeakLoadRejection(failure: {
  readonly kind: ProviderFailureCode
  readonly status?: number
}): boolean {
  return failure.kind === 'rate_limited' || (failure.kind === 'server' && failure.status === OVERLOADED_STATUS)
}

/**
 * Whether a streamed error frame reports a fault the same request may outlive on the same profile. Read from the frame's
 * typing alone: a stream that broke without a frame, a hard failure and a 4xx refusal other than 429 never qualify.
 */
export function isRetryableErrorFrame(failure: {
  readonly kind: ProviderFailureCode
  readonly hard: boolean
  readonly errorFrame?: Pick<ErrorFrame, 'status'>
}): boolean {
  const { kind, hard, errorFrame } = failure
  if (errorFrame === undefined || hard) return false
  const { status } = errorFrame
  if (status !== null && status >= 400 && status < 500 && status !== 429) return false
  return kind === 'rate_limited' || kind === 'server' || kind === 'stream_drop'
}

/** Clamp a provider `Retry-After` / burst hint into the bounded rate-limit cooldown window. */
export function clampRateLimitCooldownMs(
  retryAfterMs: number | null | undefined,
  policy: FailurePolicy = FAILURE_POLICY,
): number {
  const { defaultMs, minMs, maxMs } = policy.cooldown.rateLimit
  const raw = typeof retryAfterMs === 'number' && Number.isFinite(retryAfterMs) ? retryAfterMs : defaultMs
  return Math.max(minMs, Math.min(maxMs, Math.floor(raw)))
}

export interface ProfileCooldownInput {
  readonly now: number
  readonly hard: boolean
  readonly kind: ProviderFailureCode | null
  readonly burstExhausted: boolean
  /** Consecutive soft-failure streak INCLUDING this failure (ignored for hard failures). */
  readonly streak: number
  readonly retryAfterMs: number | null
  /** Absolute cooldown handed off by the producer (burst headers / pool), if any. */
  readonly cooldownUntilMs: number | null
}

export interface ProfileCooldownDecision {
  readonly healthState: 'open' | 'half_open'
  readonly cooldownUntil: number
  /** Whether this failure counts toward (and should increment) the soft-failure streak. */
  readonly countsTowardStreak: boolean
}

/**
 * Persisted per-profile circuit decision (`recordProfileFailure`): hard -> long open circuit;
 * rate-limited / burst-exhausted -> bounded open cooldown honoring handed-off hints; stall -> half-open
 * on the first strike, then open (`cooldown.stall` escalation); other soft failures -> half-open first, then
 * exponential open backoff.
 */
export function decideProfileCooldown(input: ProfileCooldownInput, policy: FailurePolicy = FAILURE_POLICY): ProfileCooldownDecision {
  const { now } = input
  if (input.hard) {
    return { healthState: 'open', cooldownUntil: now + policy.cooldown.hardMs, countsTowardStreak: false }
  }
  if (input.kind === 'rate_limited' || input.burstExhausted) {
    const { minMs, maxMs } = policy.cooldown.rateLimit
    const until = input.cooldownUntilMs !== null && input.cooldownUntilMs > now
      ? Math.max(now + minMs, Math.min(now + maxMs, Math.floor(input.cooldownUntilMs)))
      : now + clampRateLimitCooldownMs(input.retryAfterMs, policy)
    return { healthState: 'open', cooldownUntil: until, countsTowardStreak: true }
  }
  if (input.kind === 'stall') {
    const steps = policy.cooldown.stall.escalationMs
    const stepMs = steps[Math.min(steps.length, Math.max(1, input.streak)) - 1] ?? policy.cooldown.transient.maxMs
    return { healthState: input.streak <= 1 ? 'half_open' : 'open', cooldownUntil: now + stepMs, countsTowardStreak: true }
  }
  const { firstFailureMs, baseMs, maxMs } = policy.cooldown.transient
  if (input.streak <= 1) {
    return { healthState: 'half_open', cooldownUntil: now + firstFailureMs, countsTowardStreak: true }
  }
  return { healthState: 'open', cooldownUntil: now + Math.min(maxMs, baseMs * 2 ** (input.streak - 2)), countsTowardStreak: true }
}

/**
 * Pool-local cooldown handed off with a typed in-flight failure (`providerPool`): hard ->
 * long circuit, rate-limited -> clamped `Retry-After`, other soft failures -> none (the persisted
 * streak circuit decides).
 */
export function poolFailureCooldownUntilMs(
  failure: { readonly kind: ProviderFailureCode; readonly hard: boolean; readonly retryAfterMs?: number },
  now: number,
  policy: FailurePolicy = FAILURE_POLICY,
): number | null {
  if (failure.hard) return now + policy.cooldown.hardMs
  if (failure.kind === 'rate_limited') return now + clampRateLimitCooldownMs(failure.retryAfterMs, policy)
  return null
}
