/**
 * Provider option/config types, transport tunables, cost estimation, and the
 * telemetry / proactive-cooldown helpers shared by the facade, stream, and pool modules.
 */
import { createHash } from 'node:crypto'
import type {
  ProviderProtocol,
  ProviderRouting,
  ProviderSettings,
  RoleAffinity,
  ThinkingLevel,
} from '../../../domain.ts'
import type { EgressDeniedError } from '../../boundary/egress/gateway.ts'
import {
  LLM_CHARS_PER_TOKEN,
  LLM_REQUEST_DEFAULT_MAX_BYTES,
} from '../../core/budgets/run-safety-budgets-llm.ts'
import type { HostRuntime } from '../../core/fx/host-runtime.ts'
import type {
  LlmCallAsk,
  LlmCallHold,
  LlmCallRates,
  LlmSpendMeter,
} from '../../core/ports/llm-spend.ts'
import type { ProviderFailureKind, UsageCallback, UsageEvent } from '../../core/ports/llm-judge.ts'
import {
  resolveBillingPricing,
  resolveCacheWriteCostPerMtok,
  type ProviderCallPurpose,
  type ProviderRuntimePolicy,
} from '../../provider-runtime-policy.ts'
import { assertNever } from '../../run-status.ts'
import type { CallInput } from './counted-input.ts'
import { clampRateLimitCooldownMs } from './failure-policy.ts'
import type { LlmConcurrencyGovernor } from './llm-concurrency-governor.ts'
import type { ProviderCircuitBreakerRouter } from './provider-circuit.ts'
import { ProviderFailureError, type LlmCallOverBudgetError } from './provider-core-errors.ts'
import type { EventLoopDelayMonitor } from './provider-core-telemetry.ts'
import type { SseToolCallArgTracker } from './provider-core-tool-args.ts'
import type { ProviderStreamTelemetry, SecretSource } from './provider-stream.ts'
import { redactProviderText } from './provider-stream-scrub.ts'
import type { SseUsageAccumulator } from './provider-stream-usage.ts'
import type { ProviderResponseCooldown } from './provider-transport-hooks.ts'
import type { ReasoningAdaptation } from './provider-wire-capabilities.ts'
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

export const defaultMaxRequestBytes = LLM_REQUEST_DEFAULT_MAX_BYTES

export const maxRequestBytesCeiling = 12 * 1024 * 1024

export const defaultFirstEventTimeoutMs = 45_000

export const defaultIdleTimeoutMs = 60_000

export const defaultTotalTimeoutMs = 600_000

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
  Partial<Omit<ProviderSettings, 'providerRouting'>> & {
    /** The stored routing; `max_price` is added per call (`provider-routing.ts#cappedAt`), never stored. */
    readonly providerRouting?:
      | (ProviderRouting & {
          readonly max_price?: { readonly prompt: number; readonly completion: number }
        })
      | null
  }

/** A reasoning adaptation and the model and wire protocol it happened on. */
export type ReasoningAdaptationEvent = ReasoningAdaptation & {
  readonly model: string
  readonly protocol: ProviderProtocol
}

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

/** What one attempt waited for its AIMD permit, and the governor it found when it asked. */
export interface LlmPermitGrant {
  readonly permitWaitMs: number
  readonly governorLimit: number
  readonly governorQueued: number
}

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
  /** The run's money meter. Every caller that spends a run's budget passes it; only calls outside any run have none. */
  readonly spend?: LlmSpendMeter
  /** Observes each charge (metrics, telemetry); the run's budget is charged through `spend` alone. */
  onUsage?: UsageCallback
  /** Optional run ID for structured per-run token, cost, cache, stall, and truncation telemetry. */
  runId?: string
  /** Optional direct telemetry sink for provider usage, retry, stall, and truncation events. */
  onTelemetry?: TelemetryCallback
  /** Called when a refused reasoning knob is renegotiated or stripped before the request is re-sent. Must not throw. */
  onReasoningAdaptation?: (event: ReasoningAdaptationEvent) => void
  /** Called in real time on each upstream SSE data frame (resets no-token stall watchdogs). */
  onStreamActivity?: () => void
  /** Called once per attempt right after its process-wide AIMD permit is granted (time queued locally is not provider time). */
  onPermitGranted?: (grant: LlmPermitGrant) => void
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

/** Cost telemetry of a settled attempt: the USD, where it came from, and the upstream provider that charged it. */
export function costTelemetry(
  usage: AttemptUsageSettlement['usage'],
): Pick<ProviderUsageTelemetryInput, 'costUsd' | 'costSource' | 'upstreamProvider'> {
  const { costUsd, costSource, upstreamProvider } = usage
  return {
    costUsd,
    ...(costSource !== undefined ? { costSource } : {}),
    ...(upstreamProvider !== undefined ? { upstreamProvider } : {}),
  }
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
 * The dearest rates one call may be charged at, cache writes included. `listed`: the dearest upstream a router may fail over
 * to (`null`: not known, so the profile's own prices). Money is set aside at these rates, and OpenRouter is told to go no
 * dearer (`provider-routing.ts#cappedAt`).
 */
export function callCeilingRates(
  profile: ProviderConfig,
  listed: LlmCallRates | null,
): LlmCallRates {
  const pricing = resolveBillingPricing(profile)
  return {
    inputPerMtok: Math.max(
      pricing.inputCostPerMtok,
      pricing.cachedInputCostPerMtok,
      resolveCacheWriteCostPerMtok(profile, pricing),
      listed?.inputPerMtok ?? 0,
    ),
    outputPerMtok: Math.max(pricing.outputCostPerMtok, listed?.outputPerMtok ?? 0),
  }
}

/**
 * The most one call can cost, in USD: the most tokens its input can have (`counted-input.ts`; never priced as cached, a
 * provider may miss its cache) and the whole output ceiling, reasoning included, at {@link callCeilingRates}.
 */
export function maxCallCostUsd(
  profile: ProviderConfig,
  mostInputTokens: number,
  maxOutputTokens: number,
  listed: LlmCallRates | null,
): number {
  const { inputPerMtok, outputPerMtok } = callCeilingRates(profile, listed)
  return (mostInputTokens * inputPerMtok + maxOutputTokens * outputPerMtok) / 1_000_000
}

/** {@link maxCallCostUsd} as the run's meter is asked for it, which may lower the output ceiling. */
export function callAskOf(
  profile: ProviderConfig,
  purpose: ProviderCallPurpose,
  mostInputTokens: number,
  outputTokens: number,
  listed: LlmCallRates | null,
): LlmCallAsk {
  return {
    purpose,
    inputUsd: maxCallCostUsd(profile, mostInputTokens, 0, listed),
    outputTokens,
    usdPerOutputToken: maxCallCostUsd(profile, 0, 1, listed),
  }
}

/** The output ceiling a request body carries; one without any may fill the model's whole window. */
export function requestedOutputTokens(
  payload: Readonly<Record<string, unknown>>,
  contextWindow: number,
): number {
  const {
    max_output_tokens: responses,
    max_completion_tokens: chat,
    max_tokens: messages,
  } = payload
  const asked = [responses, chat, messages].filter(
    (n): n is number => typeof n === 'number' && Number.isFinite(n) && n > 0,
  )
  return asked.length > 0 ? Math.max(...asked) : contextWindow
}

/**
 * Usage of an attempt aborted / stalled before a usage frame: the outbound request bytes at the registered
 * `LLM_CHARS_PER_TOKEN` are the prompt, of which the caller's served-prefix hint (clamped to the prompt) bills as cached
 * input. Telemetry tags every such attempt `usageProvenance: 'estimated'` (never measured cache-rate math).
 */
export function estimateAbortUsage(
  requestBytes: number,
  estimatedCachedInputTokens: number | undefined,
): { inputTokens: number; cachedInputTokens: number; outputTokens: number } {
  const inputTokens = Math.max(1, Math.ceil(nonNegativeTokens(requestBytes) / LLM_CHARS_PER_TOKEN))
  const cachedInputTokens = Math.min(
    inputTokens,
    Math.floor(nonNegativeTokens(estimatedCachedInputTokens)),
  )
  return { inputTokens, cachedInputTokens, outputTokens: 0 }
}

/** The usage event of one settled HTTP 2xx attempt; `reported` is false when it billed nothing worth reporting. */
export interface AttemptUsageSettlement {
  readonly usage: Omit<UsageEvent, 'profileId'>
  readonly reported: boolean
}

/**
 * Bill one accepted attempt: the provider's own cost first, then its token counts at the profile's rates. A `failed`
 * attempt (abort, stall, drop, error frame) without a usage frame is estimated from the outbound request plus the output
 * streamed so far, and marked as an estimate.
 */
export function settleAttemptUsage(
  settings: ProviderConfig,
  accumulator: SseUsageAccumulator,
  abortUsage: ReturnType<typeof estimateAbortUsage>,
  failed: boolean,
): AttemptUsageSettlement {
  const snapshot = accumulator.snapshot(settings.protocol)
  const reasoningTokens = accumulator.reasoningSnapshot()
  const reportedCostUsd = accumulator.reportedCostSnapshot()
  const deltaChars = accumulator.streamedDeltaCharsSnapshot()
  const hasTokens = snapshot.inputTokens > 0 || snapshot.outputTokens > 0
  const { inputTokens, cachedInputTokens, outputTokens } = snapshot
  const upstream = accumulator.upstreamProviderSnapshot()
  const served =
    upstream === null ? {} : { upstreamProvider: redactProviderText(upstream, settings.key) }
  const measured = {
    inputTokens,
    cachedInputTokens,
    outputTokens,
    ...(reasoningTokens > 0 ? { reasoningTokens } : {}),
    ...served,
  }
  // A reported $0 beside billed tokens is "no price", not free.
  if (reportedCostUsd !== undefined && (reportedCostUsd > 0 || !hasTokens)) {
    const usage = {
      ...measured,
      costUsd: reportedCostUsd,
      costSource: 'provider_reported' as const,
    }
    return { usage, reported: true }
  }
  if (hasTokens || reasoningTokens > 0 || (deltaChars === 0 && !failed)) {
    const costUsd = estimateUsageCostUsd(settings, snapshot)
    return { usage: { ...measured, costUsd, costSource: 'token_rates' }, reported: hasTokens }
  }
  const estimated = {
    ...abortUsage,
    outputTokens: deltaChars > 0 ? Math.max(1, Math.ceil(deltaChars / LLM_CHARS_PER_TOKEN)) : 0,
  }
  const costUsd = estimateUsageCostUsd(settings, { ...snapshot, ...estimated })
  const usage = {
    ...estimated,
    ...served,
    costUsd,
    costEstimated: true,
    costSource: 'abort_delta_estimate' as const,
  }
  return { usage, reported: true }
}

export interface ResolvedSessionAffinity {
  readonly headers: Readonly<Record<string, string>>
  readonly sessionId?: string
}

/** What the transport learned about one attempt, captured before `pi-ai` flattens throws to text. */
export interface ProviderAttemptState {
  /** The attempt's typed failure (HTTP status, in-stream `error` / `response.failed` frame, drop, stall). */
  failure?: ProviderFailureError
  /** What the run set aside for this attempt, and the dearest rates it was sized at (`null` = outside any run). */
  readonly budget: {
    readonly hold: LlmCallHold
    readonly listed: LlmCallRates | null
    readonly input: CallInput
  } | null
  /** The exact request no longer fitted the run's budget, so it was never sent (no provider failure). */
  overBudget?: LlmCallOverBudgetError
  /** The gateway's own denial: never a provider failure, so it is carried apart from `failure`. */
  egressDenied?: EgressDeniedError
  /** Proactive cooldown declared by the headers of a 2xx response. */
  burstCooldown?: ProviderResponseCooldown
  /** The provider answered with a 2xx event stream: a later fault may fail over, but never re-sends to this profile. */
  streamAccepted: boolean
  /** Model output reached Kovo (buffered until the turn is redacted): the attempt is past the safe failover window. */
  outputStarted: boolean
  /** Whether the transport already emitted telemetry for this attempt. */
  telemetryRecorded: boolean
  readonly permit: LlmPermitGrant
  /** The host's own event-loop delay from the permit grant to `release`. */
  readonly loopDelay: EventLoopDelayMonitor
}

/** Per-attempt wiring of `makeFetch`, resolved once by `openProfileStream`. */
export interface MakeFetchInternalOptions {
  /** Written by the transport, read by whoever settles the attempt. */
  readonly attempt: ProviderAttemptState
  /** Captures raw tool-call JSON parse errors before stream redaction. */
  readonly argTracker: SseToolCallArgTracker
  /** Session affinity: merged hook headers + compacted session id. */
  readonly affinity: ResolvedSessionAffinity
  readonly candidatePolicy: ProviderRuntimePolicy
  /** Test/embedder transport seams (`noProviderTestSeams` in production). */
  readonly testSeams: ProviderTestSeams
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
