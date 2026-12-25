/**
 * Provider option/config types, transport tunables, cost + transcript-token estimation, and the
 * telemetry / proactive-cooldown helpers shared by the facade, stream, and pool modules.
 */
import { createHash } from 'node:crypto'
import type { ProviderSettings, RoleAffinity, ThinkingLevel } from '../../../domain.ts'
import type { EgressDeniedError } from '../../boundary/egress/gateway.ts'
import type { HostRuntime } from '../../core/fx/host-runtime.ts'
import type { ProviderFailureKind, UsageCallback } from '../../core/ports/llm-judge.ts'
import type { ProviderCircuitBreakerRouter } from '../../engine/provider-circuit-breaker.ts'
import {
  resolveBillingPricing,
  resolveCacheWriteCostPerMtok,
  type ProviderCallPurpose,
  type ProviderRuntimePolicy,
} from '../../provider-runtime-policy.ts'
import { assertNever } from '../../run-status.ts'
import { clampRateLimitCooldownMs } from './failure-policy.ts'
import type { LlmConcurrencyGovernor } from './llm-concurrency-governor.ts'
import { ProviderFailureError } from './provider-core-errors.ts'
import type { SseToolCallArgTracker } from './provider-core-tool-args.ts'
import type { ProviderStreamTelemetry, SecretSource } from './provider-stream.ts'
import type { ProviderResponseCooldown } from './provider-transport-hooks.ts'
import {
  recordProviderUsageTelemetry,
  recordTurnContext,
  type ProviderUsageTelemetryInput,
} from './token-telemetry.ts'

function nonNegativeTokens(value: unknown): number {
  return typeof value === 'number' && Number.isFinite(value) && value > 0 ? value : 0
}

export type Protocol = 'openai-responses' | 'anthropic-messages' | 'openai-completions'

export const providerId = 'kovo'

export const defaultMaxRequestBytes = 4 * 1024 * 1024

export const maxRequestBytesCeiling = 12 * 1024 * 1024

export const defaultFirstEventTimeoutMs = 45_000

export const defaultIdleTimeoutMs = 60_000

export const defaultTotalTimeoutMs = 600_000

export const defaultMaxCalls = 220

export const defaultMaxTransportRetries = 2

export const defaultTransportRetryBaseMs = 350

export type ProviderCall = {
  scenario: string
  endpoint: string
  request: Record<string, unknown>
  status: number
  contentType: string
  body: string
}

export type CallRecorder = (call: ProviderCall) => void

export type TelemetryCallback = (event: ProviderUsageTelemetryInput) => void

export type ProviderConfig = Pick<ProviderSettings, 'endpoint' | 'model' | 'protocol' | 'key'> &
  Partial<ProviderSettings>

export interface ProviderFailureCallbackMeta {
  kind?: ProviderFailureKind | null
  status?: number | null
  retryAfterMs?: number | null
  /** Absolute cooldown the producer already applied (pool / burst headers). */
  cooldownUntilMs?: number | null
  burstExhausted?: boolean
}

/**
 * Stream timeout source (SEAM-ADT): `policy` recomputes first-event / idle / total windows per failover candidate
 * from `ProviderRuntimePolicy`; `explicit` pins all three windows for every candidate. No silently ignored overrides.
 */
export type ProviderTimeouts =
  | { readonly kind: 'policy' }
  | {
      readonly kind: 'explicit'
      readonly firstEventMs: number
      readonly idleMs: number
      readonly totalMs: number
    }

/** Transport-default explicit windows for callers that opt out of per-candidate policy timeouts. */
export const defaultExplicitProviderTimeouts: ProviderTimeouts = Object.freeze({
  kind: 'explicit',
  firstEventMs: defaultFirstEventTimeoutMs,
  idleMs: defaultIdleTimeoutMs,
  totalMs: defaultTotalTimeoutMs,
})

export interface ResolvedProviderTimeouts {
  readonly firstEventMs: number
  readonly idleMs: number
  readonly totalMs: number
}

/** The single timeout resolver for `makeFetch` and the stream wiring (exhaustive over `ProviderTimeouts`). */
export function resolveProviderTimeouts(
  timeouts: ProviderTimeouts,
  candidatePolicy: Pick<
    ProviderRuntimePolicy,
    'firstEventTimeoutMs' | 'idleTimeoutMs' | 'totalTimeoutMs'
  >,
): ResolvedProviderTimeouts {
  switch (timeouts.kind) {
    case 'policy':
      return {
        firstEventMs: candidatePolicy.firstEventTimeoutMs,
        idleMs: candidatePolicy.idleTimeoutMs,
        totalMs: candidatePolicy.totalTimeoutMs,
      }
    case 'explicit':
      return {
        firstEventMs: timeouts.firstEventMs,
        idleMs: timeouts.idleMs,
        totalMs: timeouts.totalMs,
      }
    default:
      return assertNever(timeouts, 'Unknown provider timeouts kind')
  }
}

/**
 * Test/embedder transport seams, passed as a separate trailing argument to `provider()` / `providerPool()` /
 * `testProvider()` so production `ProviderOptions` can never circumvent `EgressGateway.egressFetchStream`.
 */
export interface ProviderTestSeams {
  /** Replaces the egress gateway transport entirely (tests / in-process embedders only). */
  readonly fetch?: typeof fetch
  /** Deterministic DNS resolver handed to `EgressGateway` for SSRF / rebinding tests. */
  readonly resolveHost?: (hostname: string) => Promise<string[]>
}

export const noProviderTestSeams: ProviderTestSeams = Object.freeze({})

export type ProviderOptions = {
  signal?: AbortSignal
  /** Clock + timer source of every provider wait, watchdog and cooldown (default: `liveHostRuntime`). */
  readonly runtime?: HostRuntime
  /** Run-scoped in-flight governor for every candidate (default: the process-wide one of each profile). */
  readonly governor?: LlmConcurrencyGovernor
  /** Optional session identifier propagated to prompt_cache_key and session-affinity headers. */
  sessionId?: string
  /**
   * Prompt tokens this session last served on THIS profile (its warm cached prefix). An aborted / preempted attempt
   * without a usage frame bills that prefix at the cached rate instead of the full prompt at the uncached rate.
   */
  estimatedCachedInputTokens?: number
  circuitBreaker?: ProviderCircuitBreakerRouter // V9-A5: shared sticky-session circuit-breaker router (`providerPool` default: one per pool).
  investigatorId?: string // V9-A5: persistent investigator affinity key (preferred over `sessionId` for sticky circuit routing).
  record?: CallRecorder
  secrets?: SecretSource
  maxCalls?: number
  /** Bounded transient 429/5xx transport retry cap (separate from logical `maxCalls` turn budget). */
  maxTransportRetries?: number
  /** Base exponential backoff delay in ms for transient transport retries (default 350ms). */
  transportRetryBaseMs?: number
  maxRequestBytes?: number
  responseLimit?: number
  /** Stream timeout source; see `ProviderTimeouts`. */
  timeouts: ProviderTimeouts
  thinkingLevel?: ThinkingLevel
  roleAffinity?: RoleAffinity
  /** Logical caller purpose used by `resolveProviderRuntimePolicy` across failover candidates. */
  purpose?: ProviderCallPurpose
  /** Optional split `stallAborts` vs `slowTurns` stream telemetry tracker. */
  streamTelemetry?: ProviderStreamTelemetry
  /** Optional observer invoked whenever `ProviderRuntimePolicy` is resolved for a candidate (including failovers). */
  onCandidatePolicy?: (policy: ProviderRuntimePolicy, candidate: ProviderConfig) => void
  beforeCall?: () => void
  onUsage?: UsageCallback
  /** Optional run ID for structured per-run token, cost, cache, stall, and truncation telemetry. */
  runId?: string
  /** Optional direct telemetry sink for provider usage, retry, stall, and truncation events. */
  onTelemetry?: TelemetryCallback
  /** Called in real time on each upstream SSE data frame (resets no-token stall watchdogs). */
  onStreamActivity?: () => void
  /** Called once per attempt right after its process-wide AIMD permit is granted (time queued locally is not provider time). */
  onPermitGranted?: () => void
  onProfileSuccess?: (profileId: string) => void
  onProfileFailure?: (
    profileId: string,
    err: string,
    hard: boolean,
    meta?: ProviderFailureCallbackMeta,
  ) => void
}

/** OpenAI clamps `prompt_cache_key` to 64 chars; longer keys collide once truncated. */
const PROMPT_CACHE_KEY_LIMIT_CHARS = 64

/**
 * Wire-boundary session key: keys within the 64-char `prompt_cache_key` clamp pass through unchanged (v9 keys are
 * already bounded by `engine/v9-session-key.ts`); any longer key becomes a digest-suffixed 64-char form, so
 * truncation can never merge `hunter-1` with `hunter-1x`.
 */
export function compactWireSessionKey(key: string | undefined): string | undefined {
  if (!key || key.length <= PROMPT_CACHE_KEY_LIMIT_CHARS) return key
  const digest = createHash('sha256').update(key).digest('hex').slice(0, 16)
  return `${key.slice(0, PROMPT_CACHE_KEY_LIMIT_CHARS - digest.length - 1)}~${digest}`
}

/** `{ cacheWriteInputTokens }` telemetry field when the usage snapshot reports cache writes, else `{}`. */
export function cacheWriteTelemetry(usage: { cacheWriteInputTokens?: number }): {
  cacheWriteInputTokens?: number
} {
  return usage.cacheWriteInputTokens ? { cacheWriteInputTokens: usage.cacheWriteInputTokens } : {}
}

/** `estimateCostUsd` over an SSE usage snapshot (cache reads + cache writes). */
export function estimateUsageCostUsd(
  profile: ProviderConfig,
  usage: {
    inputTokens: number
    outputTokens: number
    cachedInputTokens: number
    cacheWriteInputTokens?: number
  },
): number {
  return estimateCostUsd(
    profile,
    usage.inputTokens,
    usage.outputTokens,
    usage.cachedInputTokens,
    usage.cacheWriteInputTokens,
  )
}

/**
 * Token-rate USD estimate. `inputTokens` is the total prompt count; `cachedInputTokens` bill at the cached rate,
 * `cacheWriteInputTokens` at the explicit cache-write rate (default 1.25x input), and the rest at the input rate.
 */
export function estimateCostUsd(
  profile: ProviderConfig,
  inputTokens: number,
  outputTokens: number,
  cachedInputTokens = 0,
  cacheWriteInputTokens = 0,
): number {
  const pricing = resolveBillingPricing(profile)
  const cached = Math.max(0, Math.min(inputTokens, cachedInputTokens))
  const cacheWrite = Math.max(0, Math.min(inputTokens - cached, cacheWriteInputTokens || 0))
  const uncached = Math.max(0, inputTokens - cached - cacheWrite)
  return (
    (uncached * pricing.inputCostPerMtok +
      cached * pricing.cachedInputCostPerMtok +
      cacheWrite * resolveCacheWriteCostPerMtok(profile, pricing) +
      outputTokens * pricing.outputCostPerMtok) /
    1_000_000
  )
}

/**
 * Usage of an attempt aborted / stalled before a usage frame: the outbound request bytes (~4 bytes/token) are the
 * prompt, of which the caller's served-prefix hint (clamped to the prompt) bills as cached input.
 * Residual Heuristic (Debt): bytes/4 (and the stream's `deltaChars / 4` output estimate) are not tokenizer counts;
 * telemetry tags every such attempt `usageProvenance: 'estimated'` so it never enters measured cache-rate math.
 */
export function estimateAbortUsage(
  requestBytes: number,
  estimatedCachedInputTokens: number | undefined,
): { inputTokens: number; cachedInputTokens: number; outputTokens: number } {
  const inputTokens = Math.max(1, Math.ceil(nonNegativeTokens(requestBytes) / 4))
  const cachedInputTokens = Math.min(
    inputTokens,
    Math.floor(nonNegativeTokens(estimatedCachedInputTokens)),
  )
  return { inputTokens, cachedInputTokens, outputTokens: 0 }
}

function estimateValueChars(
  value: unknown,
  cache: WeakMap<object, number>,
  cacheObjects: boolean,
  depth = 0,
): number {
  if (typeof value === 'string') return value.length + 2
  if (typeof value === 'number' || typeof value === 'boolean') return 8
  if (value === null || value === undefined) return 4
  if (typeof value !== 'object' || depth > 16) return 8

  if (cacheObjects) {
    const cached = cache.get(value)
    if (cached !== undefined) return cached
  }

  let total = 2
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      total += estimateValueChars(value[i], cache, true, depth + 1) + 1
    }
  } else {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      total += k.length + 4 + estimateValueChars(v, cache, true, depth + 1)
    }
  }
  if (cacheObjects) {
    cache.set(value, total)
  }
  return total
}

/**
 * Incremental transcript token estimator backed by a per-session `WeakMap` cache.
 * Avoids synchronous full-transcript serialization on every LLM turn:
 * previously seen message & tool objects hit the cache in O(1), measuring only new turns.
 */
export function createTranscriptTokenEstimator(): {
  estimate(transcript: unknown): number
  readonly cacheHits: number
  readonly cacheMisses: number
} {
  const cache = new WeakMap<object, number>()
  let hits = 0
  let misses = 0

  const measureEntry = (entry: unknown): number => {
    if (entry && typeof entry === 'object') {
      const cached = cache.get(entry)
      if (cached !== undefined) {
        hits += 1
        return cached
      }
      misses += 1
      return estimateValueChars(entry, cache, true, 0)
    }
    return estimateValueChars(entry, cache, false, 0)
  }

  return {
    get cacheHits() {
      return hits
    },
    get cacheMisses() {
      return misses
    },
    estimate(transcript: unknown): number {
      if (!transcript || typeof transcript !== 'object') {
        return Math.ceil(estimateValueChars(transcript, cache, false, 0) / 3.5)
      }
      const rec = transcript as Record<string, unknown>
      let chars = 2
      for (const [k, v] of Object.entries(rec)) {
        chars += k.length + 4
        if (Array.isArray(v)) {
          chars += 2
          for (let i = 0; i < v.length; i++) {
            chars += measureEntry(v[i]) + 1
          }
        } else {
          chars += estimateValueChars(v, cache, false, 1)
        }
      }
      return Math.ceil(chars / 3.5)
    },
  }
}

export interface ResolvedSessionAffinity {
  readonly headers: Readonly<Record<string, string>>
  readonly sessionId?: string
}

/** What failed the latest attempt, captured before `pi-ai` flattens throws to text. */
export interface AttemptFailureState {
  error?: ProviderFailureError
  /** The gateway's own denial: never a provider failure, so it is carried apart from `error`. */
  egressDenied?: EgressDeniedError
}

export interface MakeFetchInternalOptions {
  /** Charge logical turn budget (`callCounter.count++`) inside `makeFetch` (true for single `provider()`, false for `providerPool()`). */
  chargeLogicalTurn?: boolean
  /** Retry transient 429/5xx HTTP errors inside `makeFetch` without incrementing `callCounter` (true for single `provider()`). */
  retryTransientInFetch?: boolean
  /** Optional per-call tracker that captures raw tool-call JSON parse errors before stream redaction. */
  argTracker?: SseToolCallArgTracker
  /** Optional per-attempt marker set when `makeFetch` emits telemetry for this HTTP attempt. */
  attemptTelemetryState?: { recorded: boolean }
  /** Optional per-attempt typed failure carrier populated by `makeFetch` for `providerPool` / callers. */
  attemptFailureState?: AttemptFailureState
  /** Optional per-attempt proactive cooldown carrier populated by transport hooks from 2xx headers. */
  attemptBurstCooldownState?: { cooldown?: ProviderResponseCooldown }
  /** Session affinity (merged hook headers + compacted session id) resolved ONCE per call by `makeCallContext`. */
  affinity: ResolvedSessionAffinity
  /** Resolved per-candidate `ProviderRuntimePolicy` (recomputed per failover candidate). */
  candidatePolicy?: ProviderRuntimePolicy
  /** Test/embedder transport seams (`noProviderTestSeams` in production). */
  testSeams: ProviderTestSeams
}

/**
 * Facade-owned transport seam for the split provider modules. `makeFetch` (egress, env-tuned
 * timeouts) and `classifyProviderFailure` stay in `provider.ts`; the facade passes one frozen
 * host into `provider-core-stream.ts` / `provider-core-pool.ts` so no sub-module imports it back.
 */
export interface ProviderCoreHost {
  readonly makeFetch: (
    settings: ProviderConfig,
    scenario: string,
    options: ProviderOptions,
    callCounter: { count: number; maxCalls: number },
    profileId: string | undefined,
    internal: MakeFetchInternalOptions,
  ) => typeof fetch
  readonly classifyProviderFailure: (
    error: unknown,
    opts?: {
      status?: number
      retryAfterMs?: number
      emitted?: boolean
      profileId?: string
      body?: string
    },
  ) => ProviderFailureError | null
}

/**
 * Single-profile `ProviderCoreHost` keeping its latest attempt's typed failure (HTTP status, in-stream `error` /
 * `response.failed` frame, drop, stall) and egress gateway denial.
 */
export interface AttemptAwareHost {
  readonly host: ProviderCoreHost
  readonly lastFailure: () => ProviderFailureError | null
  readonly lastEgressDenial: () => EgressDeniedError | null
}

/** A typed provider stall, or the DOM `TimeoutError` of an expired deadline; never the abort reason's wording. */
export function isStallAbortReason(reason: unknown): boolean {
  if (reason instanceof ProviderFailureError) return reason.kind === 'stall'
  return reason instanceof Error && reason.name === 'TimeoutError'
}

export function createTelemetryEmitter(
  options: Pick<ProviderOptions, 'runId' | 'onTelemetry'>,
  defaults?: Pick<ProviderUsageTelemetryInput, 'profileId' | 'providerName' | 'model' | 'workerId'>,
) {
  const normalizedRunId = typeof options.runId === 'string' ? options.runId.trim() : ''
  const hasRunId = normalizedRunId.length > 0
  const onTelemetry = options.onTelemetry
  if (!hasRunId && !onTelemetry) return undefined
  const effectiveRunId = hasRunId ? normalizedRunId : '__unscoped__'
  return (event: Omit<ProviderUsageTelemetryInput, 'runId'>) => {
    const payload: ProviderUsageTelemetryInput = {
      runId: effectiveRunId,
      ...defaults,
      ...event,
    }
    if (hasRunId) {
      try {
        recordProviderUsageTelemetry(payload)
        // Every usage-bearing model call is one turn for the prompt-size quartile and per-worker buckets;
        // `recordTurnContext` drops estimated (aborted-attempt) usage so it never skews their cache-hit rates.
        if (nonNegativeTokens(payload.inputTokens) > 0) {
          recordTurnContext({
            runId: effectiveRunId,
            ...(payload.usageProvenance !== undefined
              ? { usageProvenance: payload.usageProvenance }
              : {}),
            ...(payload.workerId !== undefined ? { workerId: payload.workerId } : {}),
            profileId: payload.profileId,
            inputTokens: payload.inputTokens,
            cachedInputTokens: payload.cachedInputTokens,
            cacheWriteInputTokens: payload.cacheWriteInputTokens,
            outputTokens: payload.outputTokens,
            reasoningTokens: payload.reasoningTokens,
            ...(payload.elapsedMs !== undefined ? { elapsedMs: payload.elapsedMs } : {}),
            ...(payload.ttftMs !== undefined ? { ttftMs: payload.ttftMs } : {}),
          })
        }
      } catch {
        /* telemetry must never throw */
      }
    }
    if (onTelemetry) {
      try {
        onTelemetry(payload)
      } catch {
        /* telemetry observer must never throw */
      }
    }
  }
}

export function resolveProviderEndpoint(
  settings: Pick<ProviderConfig, 'endpoint' | 'protocol'>,
): string {
  if (settings.protocol === 'responses') return settings.endpoint + '/responses'
  if (settings.protocol === 'chat-completions') return settings.endpoint + '/chat/completions'
  return settings.endpoint.replace(/\/v1$/, '') + '/v1/messages'
}

export function notifyProactiveBurstCooldown(
  profileId: string | undefined,
  status: number,
  burst: ProviderResponseCooldown,
  now: number,
  onProfileFailure?: ProviderOptions['onProfileFailure'],
): number {
  const cooldownUntilMs = now + clampRateLimitCooldownMs(burst.cooldownMs)
  if (profileId) {
    onProfileFailure?.(profileId, burst.reason, false, {
      kind: 'rate_limited',
      status,
      retryAfterMs: burst.cooldownMs,
      cooldownUntilMs,
      burstExhausted: true,
    })
  }
  return cooldownUntilMs
}
