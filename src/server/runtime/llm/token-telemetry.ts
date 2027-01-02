/**
 * Per-Run Structured Cost, Token, Cache & Reliability Telemetry Accumulator (Gap #4).
 *
 * Tracks bounded, secret-free per-run economics in memory:
 *  - Input / cached / uncached / output / reasoning token counts and prompt-cache hit rate
 *  - Total USD spend vs. retry / stall / truncated-tool-call waste USD
 *  - Provider stall, retry, and truncated-tool-call counts
 *
 * Never stores raw prompts, wire bodies, headers, tool arguments, tool bodies, or secrets.
 */
import type { UsageCostSource } from '../../core/ports/llm-judge.ts'
import {
  LLM_COUNTERS,
  LLM_FINISH_COUNTERS,
  LLM_STALL_COUNTERS,
  type LlmFinishReason,
  type LlmStallPhase,
  type LlmUsageProvenance,
} from '../../core/ports/llm-telemetry.ts'
import { registerRunDisposer } from '../../run-disposers.ts'
import { RUN_WORKER_CONCURRENCY_HARD_CEILINGS } from '../../run-safety-budgets.ts'

export const MAX_TRACKED_RUN_TELEMETRY = 512
const MAX_RUN_ID_CHARS = 128
const MAX_PROVIDER_KEY_CHARS = 96
const MAX_PROVIDERS_PER_RUN_TELEMETRY = 64
const OVERFLOW_PROVIDER_BUCKET = '__other__'
/** Turns of workers past the per-run bucket ceiling fold here, so `workerBuckets` cardinality stays bounded. */
const WORKER_TELEMETRY_OVERFLOW_BUCKET = '_overflow'
const CONTROL_OR_SPACE_RE = /[\s\0-\x1f\x7f]+/g
const CONTROL_CHAR_RE = /[\0-\x1f\x7f]+/g

export type ProviderUsageTelemetryOutcome =
  | 'ok'
  | 'stalled'
  | 'retried'
  | 'truncated'
  | 'aborted'
  | 'error'

export interface ProviderUsageTelemetryInput {
  runId: string
  /** Optional provider profile ID for per-provider telemetry breakdown. */
  profileId?: string
  /** Optional human-readable provider profile name for per-provider telemetry breakdown. */
  providerName?: string
  /** Optional model identifier for per-provider telemetry breakdown. */
  model?: string
  inputTokens?: number
  cachedInputTokens?: number
  uncachedInputTokens?: number
  /** Prompt tokens written to the provider prompt cache (Anthropic `cache_creation_input_tokens`). */
  cacheWriteInputTokens?: number
  outputTokens?: number
  reasoningTokens?: number
  /**
   * Source of the token fields above. `estimated` tokens (abort / stall before a usage frame) land only in
   * `estimatedUsage`, never in the measured totals or cache-hit-rate denominators; absent means a provider usage frame.
   */
  usageProvenance?: LlmUsageProvenance
  costUsd?: number
  /** Where `costUsd` came from; only `provider_reported` counts as an actual upstream charge. */
  costSource?: UsageCostSource
  /** Upstream provider the router (OpenRouter) reports as having served this attempt. */
  upstreamProvider?: string
  /**
   * Set when `upstreamProvider` was learned after its attempt was recorded: that attempt's cost. Only the upstream
   * breakdown changes; run totals keep what the attempt was billed at.
   */
  lateUpstreamCost?: { readonly costUsd: number; readonly reported: boolean }
  /** Outcome classification for this provider call attempt. */
  outcome?: ProviderUsageTelemetryOutcome
  /** Explicit marker that this attempt stalled (first-event, idle, or no-token watchdog timeout). */
  stalled?: boolean
  /** Which watchdog ended the stalled attempt (feeds `llm.stall.<phase>`; implies `stalled`). */
  stallPhase?: LlmStallPhase
  /** Explicit marker that this attempt was retried or failed over. */
  retried?: boolean
  /** Explicit retry count increment when a single call aggregates retries (default 1 when `retried` is true). */
  retryCount?: number
  /** Truncated/malformed tool calls observed on this attempt (`boolean` or count). */
  truncatedToolCalls?: number | boolean
  /** Set false when attributing a retry/failover marker onto an already-counted stalled attempt. */
  countCall?: boolean
  /** Optional wall-clock duration of the attempt (ms); feeds per-turn latency buckets. */
  elapsedMs?: number
  /** Stream start → first substantive frame (ms); feeds per-turn TTFT buckets. */
  ttftMs?: number
  /** Attested worker identity of the call (its session-affinity key); feeds per-worker `workerBuckets`. */
  workerId?: string
  /** Normalized terminal finish bucket of a completed response (absent when no terminal frame arrived). */
  finish?: LlmFinishReason
  /** The response was an explicit refusal or a `content_filter` finish. */
  refused?: boolean
  /** The completed response carried neither text nor tool calls, and no refusal. */
  empty?: boolean
  /** HTTP 429 responses observed on this attempt (`boolean` or count). */
  http429?: number | boolean
  /** Backoff (`Retry-After` / exponential) ms slept before the retry this attempt triggered. */
  retryWaitMs?: number
  /** Ms the attempt queued for its profile's AIMD permit; on the attempt's first record only. */
  permitWaitMs?: number
  /** The governor's in-flight limit when the attempt asked for its permit. */
  governorLimit?: number
  /** Calls already queued on that governor when the attempt asked. */
  governorQueued?: number
  /** Innermost error `code` under a failed attempt's `cause` chain (`ECONNRESET`, `UND_ERR_SOCKET`). */
  errorCauseCode?: string
  /** Longest event-loop delay of this process during a failed attempt (ms); absent when never sampled. */
  maxEventLoopDelayMs?: number
  /** `responses` request bodies whose grouped tool replay was interleaved (`responses-grouped-tool-replay.ts`). */
  groupedToolReplayInterleaved?: number
}

/** Attempts one upstream provider served behind a router profile. */
export interface UpstreamProviderTelemetryStats {
  calls: number
  /** Everything billed to those attempts, token-rate estimates included. */
  costUsd: number
  /** The part of `costUsd` the provider itself reported (`usage.cost`). */
  reportedCostUsd: number
}

export interface ProviderTelemetryBreakdownEntry {
  calls: number
  retries: number
  stalls: number
  inputTokens: number
  cachedInputTokens: number
  outputTokens: number
  costUsd: number
  cacheHitRate: number
  /** Keyed by upstream provider name; empty when no response named one. */
  upstreamProviders: Record<string, UpstreamProviderTelemetryStats>
}

interface ProviderBreakdownAccumulator {
  calls: number
  retries: number
  stalls: number
  inputTokens: number
  cachedInputTokens: number
  uncachedInputTokens: number
  outputTokens: number
  costUsd: number
  upstreamProviders: Map<string, UpstreamProviderTelemetryStats>
}

/** Per-turn prompt-size quartile buckets (prompt tokens). */
export const TURN_CONTEXT_BUCKETS = ['0-64K', '64-128K', '128-200K', '200-400K', '400K+'] as const
export type TurnContextBucket = (typeof TURN_CONTEXT_BUCKETS)[number]
const TURN_CONTEXT_BUCKET_UPPER = [65_536, 131_072, 200_000, 400_000, Number.POSITIVE_INFINITY] as const

export interface TurnContextTelemetryInput {
  runId: string
  workerId?: string
  turn?: number
  profileId?: string
  /** Total prompt tokens for the turn (uncached + cache reads + cache writes). */
  inputTokens?: number
  cachedInputTokens?: number
  cacheWriteInputTokens?: number
  outputTokens?: number
  reasoningTokens?: number
  /** Source of the token fields (absent = a provider usage frame); `estimated` turns are never bucketed. */
  usageProvenance?: LlmUsageProvenance
  /** Time to first streamed token (ms). */
  ttftMs?: number
  /** Wall-clock turn duration (ms). */
  elapsedMs?: number
}

export interface TurnContextBucketStats {
  turns: number
  inputTokens: number
  cachedInputTokens: number
  cacheWriteInputTokens: number
  cacheHitRate: number
  avgTtftMs: number
  maxTtftMs: number
  avgElapsedMs: number
  maxElapsedMs: number
}

export interface TurnContextTelemetrySummary {
  turns: number
  maxInputTokens: number
  buckets: Record<TurnContextBucket, TurnContextBucketStats>
}

interface TurnContextBucketAccumulator {
  turns: number
  inputTokens: number
  cachedInputTokens: number
  cacheWriteInputTokens: number
  ttftSamples: number
  ttftTotalMs: number
  maxTtftMs: number
  elapsedSamples: number
  elapsedTotalMs: number
  maxElapsedMs: number
}

/** Per-worker prompt token / cache-reuse totals from `recordTurnContext` (turns that attested a `workerId`). */
export interface WorkerTokenTelemetryStats {
  turns: number
  inputTokens: number
  cachedInputTokens: number
  cacheWriteInputTokens: number
  outputTokens: number
  reasoningTokens: number
  /** `cachedInputTokens / inputTokens`, or `0` when the worker reported no prompt tokens. */
  cacheHitRate: number
}

type WorkerTokenTelemetryAccumulator = Omit<WorkerTokenTelemetryStats, 'cacheHitRate'>

/** Host-estimated usage of attempts that ended before a provider usage frame (`usageProvenance: 'estimated'`). */
export interface EstimatedUsageTelemetryStats {
  attempts: number
  inputTokens: number
  cachedInputTokens: number
  outputTokens: number
}

export interface RunTokenTelemetrySummary {
  runId: string
  inputTokens: number
  cachedInputTokens: number
  /** Prompt tokens written to the provider prompt cache (subset of `uncachedInputTokens`). */
  cacheWriteInputTokens: number
  uncachedInputTokens: number
  outputTokens: number
  reasoningTokens: number
  /**
   * Prompt-cache hit rate: `cachedInputTokens / (cachedInputTokens + uncachedInputTokens)`, or `0` when zero input
   * tokens. Measured usage only: estimated attempts are reported in `estimatedUsage`.
   */
  cacheHitRate: number
  totalCostUsd: number
  /** Cost spent on stalled, retried, truncated-tool-call, or errored/aborted provider attempts. */
  retryStallWasteUsd: number
  providerCalls: number
  providerRetries: number
  providerStalls: number
  /** Stalled attempts per watchdog phase (attempts that attested a `stallPhase`). */
  stallPhases: Record<LlmStallPhase, number>
  /** Host-estimated (never measured) usage of attempts aborted before a usage frame. */
  estimatedUsage: EstimatedUsageTelemetryStats
  truncatedToolCalls: number
  /** HTTP 429 responses observed across every provider attempt. */
  http429: number
  /** Total retry backoff ms slept on provider back-pressure. */
  retryWaitMs: number
  /** Responses that were explicit refusals or `content_filter` finishes. */
  refusals: number
  contentFilterFinishes: number
  /** Completed responses with neither text nor tool calls (and no refusal). */
  emptyResponses: number
  /** Responses cut off by the output-token limit. */
  lengthFinishes: number
  /** Per-provider token, cost, cache, retry, and stall breakdown keyed by provider name / profile ID / model. */
  providerBreakdown: Record<string, ProviderTelemetryBreakdownEntry>
  /** Per-turn prompt-size quartile latency / cache stats from `recordTurnContext`. */
  turnContext: TurnContextTelemetrySummary
  /**
   * Per-worker token & cache-hit buckets keyed by attested `workerId`, bounded by the registered
   * `RUN_WORKER_CONCURRENCY_HARD_CEILINGS.maxWorkerConcurrency`; later workers fold into `_overflow`.
   */
  workerBuckets: Record<string, WorkerTokenTelemetryStats>
}

/**
 * A run's telemetry read: `measured` carries the recorded summary; `unavailable` (invalid run id, never recorded, or
 * already disposed / evicted) is never zero-filled, so a missing run is never reported as a measured `0`.
 */
export type RunTelemetryLookup =
  | { readonly kind: 'unavailable'; readonly runId: string; readonly reason: 'invalid_run_id' | 'not_tracked' }
  | { readonly kind: 'measured'; readonly summary: RunTokenTelemetrySummary }

interface RunTokenTelemetryState {
  inputTokens: number
  cachedInputTokens: number
  cacheWriteInputTokens: number
  uncachedInputTokens: number
  outputTokens: number
  reasoningTokens: number
  totalCostUsd: number
  retryStallWasteUsd: number
  providerCalls: number
  providerRetries: number
  providerStalls: number
  stallPhases: Record<LlmStallPhase, number>
  estimatedUsage: EstimatedUsageTelemetryStats
  truncatedToolCalls: number
  http429: number
  retryWaitMs: number
  refusals: number
  contentFilterFinishes: number
  emptyResponses: number
  lengthFinishes: number
  providerBreakdown: Map<string, ProviderBreakdownAccumulator>
  turnBuckets: TurnContextBucketAccumulator[]
  maxTurnInputTokens: number
  workerBuckets: Map<string, WorkerTokenTelemetryAccumulator>
}

const runTelemetryStore = new Map<string, RunTokenTelemetryState>()

function normalizeRunId(runId: string): string {
  if (typeof runId !== 'string') return ''
  const cleaned = runId.trim().replace(CONTROL_OR_SPACE_RE, '_').slice(0, MAX_RUN_ID_CHARS)
  return cleaned
}

/**
 * The ONE prompt-cache hit-rate formula of every summary level (run, provider, turn bucket, worker): measured cache
 * reads over measured prompt tokens (reads + uncached). Estimated usage never reaches either operand.
 */
function cacheHitRateOf(cachedInputTokens: number, uncachedInputTokens: number): number {
  const denominator = cachedInputTokens + uncachedInputTokens
  return denominator > 0 ? cachedInputTokens / denominator : 0
}

function nonNegInt(value: unknown): number {
  if (typeof value !== 'number' || !Number.isFinite(value) || value <= 0) return 0
  return Math.floor(value)
}

function nonNegFloat(value: unknown): number {
  if (typeof value !== 'number' || !Number.isFinite(value) || value <= 0) return 0
  return value
}

/** A bounded single-line label for a provider name read off the wire or a profile; `null` when there is none. */
export function providerTelemetryLabel(value: unknown): string | null {
  if (typeof value !== 'string') return null
  return value.replace(CONTROL_CHAR_RE, ' ').trim().slice(0, MAX_PROVIDER_KEY_CHARS) || null
}

/** `name`, or the shared overflow bucket once `buckets` holds the per-run provider ceiling. */
function boundedProviderKey(buckets: ReadonlyMap<string, unknown>, name: string): string {
  return buckets.has(name) || buckets.size < MAX_PROVIDERS_PER_RUN_TELEMETRY ? name : OVERFLOW_PROVIDER_BUCKET
}

function sanitizeProviderKey(input: Pick<ProviderUsageTelemetryInput, 'providerName' | 'profileId' | 'model'>): string | null {
  const candidate = [input.providerName, input.profileId, input.model].find(
    v => typeof v === 'string' && v.trim().length > 0,
  )
  return providerTelemetryLabel(candidate)
}

type RunSignalCounts = Pick<
  RunTokenTelemetrySummary,
  'http429' | 'retryWaitMs' | 'refusals' | 'contentFilterFinishes' | 'emptyResponses' | 'lengthFinishes'
>

function emptySignalCounts(): RunSignalCounts {
  return { http429: 0, retryWaitMs: 0, refusals: 0, contentFilterFinishes: 0, emptyResponses: 0, lengthFinishes: 0 }
}

/** Fold one attempt's back-pressure + finish / refusal / empty-response signals into the run counters. */
function recordSignalCounts(state: RunSignalCounts, input: ProviderUsageTelemetryInput): void {
  state.http429 += typeof input.http429 === 'number' ? nonNegInt(input.http429) : input.http429 ? 1 : 0
  state.retryWaitMs += nonNegInt(input.retryWaitMs)
  if (input.refused) state.refusals += 1
  if (input.empty) state.emptyResponses += 1
  if (input.finish === 'content_filter') state.contentFilterFinishes += 1
  if (input.finish === 'length') state.lengthFinishes += 1
}

function emptyStallPhases(): Record<LlmStallPhase, number> {
  return { first_event: 0, idle: 0, deadline: 0 }
}

function emptyEstimatedUsage(): EstimatedUsageTelemetryStats {
  return { attempts: 0, inputTokens: 0, cachedInputTokens: 0, outputTokens: 0 }
}

function createEmptyState(): RunTokenTelemetryState {
  return {
    inputTokens: 0,
    cachedInputTokens: 0,
    cacheWriteInputTokens: 0,
    uncachedInputTokens: 0,
    outputTokens: 0,
    reasoningTokens: 0,
    totalCostUsd: 0,
    retryStallWasteUsd: 0,
    providerCalls: 0,
    providerRetries: 0,
    providerStalls: 0,
    stallPhases: emptyStallPhases(),
    estimatedUsage: emptyEstimatedUsage(),
    truncatedToolCalls: 0,
    ...emptySignalCounts(),
    providerBreakdown: new Map(),
    turnBuckets: TURN_CONTEXT_BUCKETS.map(() => createEmptyTurnBucket()),
    maxTurnInputTokens: 0,
    workerBuckets: new Map(),
  }
}

function createEmptyTurnBucket(): TurnContextBucketAccumulator {
  return {
    turns: 0,
    inputTokens: 0,
    cachedInputTokens: 0,
    cacheWriteInputTokens: 0,
    ttftSamples: 0,
    ttftTotalMs: 0,
    maxTtftMs: 0,
    elapsedSamples: 0,
    elapsedTotalMs: 0,
    maxElapsedMs: 0,
  }
}

/** Quartile bucket index for a turn's total prompt tokens. */
export function turnContextBucketFor(inputTokens: number): TurnContextBucket {
  const tokens = nonNegInt(inputTokens)
  const index = TURN_CONTEXT_BUCKET_UPPER.findIndex(upper => tokens < upper)
  return TURN_CONTEXT_BUCKETS[index < 0 ? TURN_CONTEXT_BUCKETS.length - 1 : index]!
}

function getOrCreateRunState(runId: string): RunTokenTelemetryState {
  const existing = runTelemetryStore.get(runId)
  if (existing) {
    // Refresh insertion order for bounded LRU eviction.
    runTelemetryStore.delete(runId)
    runTelemetryStore.set(runId, existing)
    return existing
  }
  while (runTelemetryStore.size >= MAX_TRACKED_RUN_TELEMETRY) {
    const oldestKey = runTelemetryStore.keys().next().value
    if (oldestKey === undefined) break
    runTelemetryStore.delete(oldestKey)
  }
  const created = createEmptyState()
  runTelemetryStore.set(runId, created)
  return created
}

/**
 * Record structured token, prompt-cache, cost, stall, retry, and tool-call truncation telemetry
 * for a single provider attempt under `input.runId`.
 */
export function recordProviderUsageTelemetry(input: ProviderUsageTelemetryInput): void {
  const runId = normalizeRunId(input.runId)
  if (!runId) return
  if (input.lateUpstreamCost && !runTelemetryStore.has(runId)) return // the run was disposed meanwhile

  const state = getOrCreateRunState(runId)
  if (input.usageProvenance === 'estimated') {
    recordEstimatedUsage(state, input)
    return
  }

  const rawCached = nonNegInt(input.cachedInputTokens)
  let addInput = 0
  let addCached = 0
  let addUncached = 0

  if (input.uncachedInputTokens !== undefined) {
    addUncached = nonNegInt(input.uncachedInputTokens)
    addCached = rawCached
    const explicitInput = nonNegInt(input.inputTokens)
    addInput = Math.max(explicitInput, addCached + addUncached)
  } else {
    addInput = nonNegInt(input.inputTokens)
    addCached = Math.min(addInput, rawCached)
    addUncached = Math.max(0, addInput - addCached)
  }

  const addCacheWrite = Math.min(addUncached, nonNegInt(input.cacheWriteInputTokens))
  const addOutput = nonNegInt(input.outputTokens)
  const addReasoning = nonNegInt(input.reasoningTokens)
  const addCost = nonNegFloat(input.costUsd)

  const isStalled = Boolean(input.stalled || input.stallPhase || input.outcome === 'stalled')
  const isRetried = Boolean(input.retried || input.outcome === 'retried')
  const explicitRetryCount = nonNegInt(input.retryCount)
  const addRetries = isRetried ? Math.max(1, explicitRetryCount) : 0

  const addTruncated = typeof input.truncatedToolCalls === 'number'
    ? nonNegInt(input.truncatedToolCalls)
    : (input.truncatedToolCalls ? 1 : (input.outcome === 'truncated' ? 1 : 0))

  const isWastedAttempt =
    isStalled
    || isRetried
    || addTruncated > 0
    || input.outcome === 'aborted'
    || input.outcome === 'error'

  state.inputTokens += addInput
  state.cachedInputTokens += addCached
  state.cacheWriteInputTokens += addCacheWrite
  state.uncachedInputTokens += addUncached
  state.outputTokens += addOutput
  state.reasoningTokens += addReasoning
  state.totalCostUsd += addCost
  if (isWastedAttempt) {
    state.retryStallWasteUsd += addCost
  }
  if (input.countCall !== false) {
    state.providerCalls += 1
  }
  if (isStalled) {
    state.providerStalls += 1
  }
  if (input.stallPhase) state.stallPhases[input.stallPhase] += 1
  state.providerRetries += addRetries
  state.truncatedToolCalls += addTruncated
  recordSignalCounts(state, input)

  const rawProviderKey = sanitizeProviderKey(input)
  if (rawProviderKey) {
    const providerKey = boundedProviderKey(state.providerBreakdown, rawProviderKey)
    let entry = state.providerBreakdown.get(providerKey)
    if (!entry) {
      entry = {
        calls: 0,
        retries: 0,
        stalls: 0,
        inputTokens: 0,
        cachedInputTokens: 0,
        uncachedInputTokens: 0,
        outputTokens: 0,
        costUsd: 0,
        upstreamProviders: new Map(),
      }
      state.providerBreakdown.set(providerKey, entry)
    }
    if (input.countCall !== false) entry.calls += 1
    entry.retries += addRetries
    if (isStalled) entry.stalls += 1
    entry.inputTokens += addInput
    entry.cachedInputTokens += addCached
    entry.uncachedInputTokens += addUncached
    entry.outputTokens += addOutput
    entry.costUsd += addCost
    recordUpstreamProvider(entry, input, addCost)
  }
}

function recordUpstreamProvider(
  entry: ProviderBreakdownAccumulator,
  input: ProviderUsageTelemetryInput,
  costUsd: number,
): void {
  const name = providerTelemetryLabel(input.upstreamProvider)
  if (name === null) return
  const key = boundedProviderKey(entry.upstreamProviders, name)
  const upstream = entry.upstreamProviders.get(key) ?? { calls: 0, costUsd: 0, reportedCostUsd: 0 }
  const late = input.lateUpstreamCost
  const charged = late ? nonNegFloat(late.costUsd) : costUsd
  if (late || input.countCall !== false) upstream.calls += 1
  upstream.costUsd += charged
  if (late ? late.reported : input.costSource === 'provider_reported')
    upstream.reportedCostUsd += charged
  entry.upstreamProviders.set(key, upstream)
}

/**
 * An attempt whose tokens are host estimates: billed (total + waste USD, call / stall / retry counts) but its tokens
 * stay out of every measured total and cache-hit-rate denominator, so estimates never skew measured cache rates.
 */
function recordEstimatedUsage(state: RunTokenTelemetryState, input: ProviderUsageTelemetryInput): void {
  const inputTokens = nonNegInt(input.inputTokens)
  state.estimatedUsage.attempts += 1
  state.estimatedUsage.inputTokens += inputTokens
  state.estimatedUsage.cachedInputTokens += Math.min(inputTokens, nonNegInt(input.cachedInputTokens))
  state.estimatedUsage.outputTokens += nonNegInt(input.outputTokens)
  const { uncachedInputTokens: _estimated, ...attempt } = input
  recordProviderUsageTelemetry({
    ...attempt,
    usageProvenance: 'measured',
    inputTokens: 0,
    cachedInputTokens: 0,
    cacheWriteInputTokens: 0,
    outputTokens: 0,
  })
}

/**
 * Record one worker turn's prompt size, cache reuse, and latency into its quartile bucket. Totals for tokens /
 * cost stay owned by `recordProviderUsageTelemetry` (no double counting); this only feeds `turnContext`.
 * An attested `workerId` also feeds the bounded per-worker bucket (`workerBuckets`); `turn` / `profileId` are accepted
 * for call-site symmetry but never stored (bounded memory).
 */
export function recordTurnContext(input: TurnContextTelemetryInput): void {
  const runId = normalizeRunId(input.runId)
  if (!runId || input.usageProvenance === 'estimated') return
  const state = getOrCreateRunState(runId)
  const inputTokens = nonNegInt(input.inputTokens)
  const cached = Math.min(inputTokens, nonNegInt(input.cachedInputTokens))
  const cacheWrite = Math.min(inputTokens - cached, nonNegInt(input.cacheWriteInputTokens))
  const bucket = state.turnBuckets[TURN_CONTEXT_BUCKETS.indexOf(turnContextBucketFor(inputTokens))]!
  bucket.turns += 1
  bucket.inputTokens += inputTokens
  bucket.cachedInputTokens += cached
  bucket.cacheWriteInputTokens += cacheWrite
  if (typeof input.ttftMs === 'number' && Number.isFinite(input.ttftMs) && input.ttftMs >= 0) {
    bucket.ttftSamples += 1
    bucket.ttftTotalMs += input.ttftMs
    bucket.maxTtftMs = Math.max(bucket.maxTtftMs, input.ttftMs)
  }
  if (typeof input.elapsedMs === 'number' && Number.isFinite(input.elapsedMs) && input.elapsedMs >= 0) {
    bucket.elapsedSamples += 1
    bucket.elapsedTotalMs += input.elapsedMs
    bucket.maxElapsedMs = Math.max(bucket.maxElapsedMs, input.elapsedMs)
  }
  state.maxTurnInputTokens = Math.max(state.maxTurnInputTokens, inputTokens)
  const worker = workerBucketFor(state, input.workerId)
  if (worker) {
    worker.turns += 1
    worker.inputTokens += inputTokens
    worker.cachedInputTokens += cached
    worker.cacheWriteInputTokens += cacheWrite
    worker.outputTokens += nonNegInt(input.outputTokens)
    worker.reasoningTokens += nonNegInt(input.reasoningTokens)
  }
}

/** The worker's bucket, or the shared overflow bucket once the run holds the registered worker ceiling. */
function workerBucketFor(state: RunTokenTelemetryState, workerId: unknown): WorkerTokenTelemetryAccumulator | null {
  if (typeof workerId !== 'string') return null
  const key = workerId.replace(CONTROL_CHAR_RE, ' ').trim().slice(0, MAX_PROVIDER_KEY_CHARS)
  if (!key) return null
  const existing = state.workerBuckets.get(key)
  if (existing) return existing
  const atCeiling = state.workerBuckets.size >= RUN_WORKER_CONCURRENCY_HARD_CEILINGS.maxWorkerConcurrency
  const bucketKey = atCeiling ? WORKER_TELEMETRY_OVERFLOW_BUCKET : key
  const bucket = state.workerBuckets.get(bucketKey) ?? {
    turns: 0,
    inputTokens: 0,
    cachedInputTokens: 0,
    cacheWriteInputTokens: 0,
    outputTokens: 0,
    reasoningTokens: 0,
  }
  state.workerBuckets.set(bucketKey, bucket)
  return bucket
}

function summarizeWorkerBuckets(state: RunTokenTelemetryState): Record<string, WorkerTokenTelemetryStats> {
  const out = new Map<string, WorkerTokenTelemetryStats>()
  for (const [workerId, acc] of state.workerBuckets) {
    out.set(workerId, { ...acc, cacheHitRate: cacheHitRateOf(acc.cachedInputTokens, acc.inputTokens - acc.cachedInputTokens) })
  }
  return Object.fromEntries(out)
}

function summarizeTurnContext(state: RunTokenTelemetryState): TurnContextTelemetrySummary {
  const buckets = new Map<TurnContextBucket, TurnContextBucketStats>()
  let turns = 0
  TURN_CONTEXT_BUCKETS.forEach((label, index) => {
    const acc = state.turnBuckets[index]!
    turns += acc.turns
    buckets.set(label, {
      turns: acc.turns,
      inputTokens: acc.inputTokens,
      cachedInputTokens: acc.cachedInputTokens,
      cacheWriteInputTokens: acc.cacheWriteInputTokens,
      cacheHitRate: cacheHitRateOf(acc.cachedInputTokens, acc.inputTokens - acc.cachedInputTokens),
      avgTtftMs: acc.ttftSamples > 0 ? acc.ttftTotalMs / acc.ttftSamples : 0,
      maxTtftMs: acc.maxTtftMs,
      avgElapsedMs: acc.elapsedSamples > 0 ? acc.elapsedTotalMs / acc.elapsedSamples : 0,
      maxElapsedMs: acc.maxElapsedMs,
    })
  })
  return {
    turns,
    maxInputTokens: state.maxTurnInputTokens,
    buckets: Object.fromEntries(buckets) as Record<TurnContextBucket, TurnContextBucketStats>,
  }
}

/**
 * A fresh, secret-free structured snapshot of the run's token & cost telemetry, or `unavailable` for an invalid,
 * unknown, or already-disposed run. Never allocates state.
 */
export function lookupRunTokenTelemetry(runId: string): RunTelemetryLookup {
  const normalized = normalizeRunId(runId)
  if (!normalized) return { kind: 'unavailable', runId: normalized, reason: 'invalid_run_id' }
  const state = runTelemetryStore.get(normalized)
  if (!state) return { kind: 'unavailable', runId: normalized, reason: 'not_tracked' }
  const providerBreakdown = new Map<string, ProviderTelemetryBreakdownEntry>()
  for (const [providerKey, stats] of state.providerBreakdown.entries()) {
    providerBreakdown.set(providerKey, {
      calls: stats.calls,
      retries: stats.retries,
      stalls: stats.stalls,
      inputTokens: stats.inputTokens,
      cachedInputTokens: stats.cachedInputTokens,
      outputTokens: stats.outputTokens,
      costUsd: stats.costUsd,
      cacheHitRate: cacheHitRateOf(stats.cachedInputTokens, stats.uncachedInputTokens),
      upstreamProviders: Object.fromEntries(
        [...stats.upstreamProviders].map(([name, upstream]) => [name, { ...upstream }]),
      ),
    })
  }
  const summary: RunTokenTelemetrySummary = {
    runId: normalized,
    inputTokens: state.inputTokens,
    cachedInputTokens: state.cachedInputTokens,
    cacheWriteInputTokens: state.cacheWriteInputTokens,
    uncachedInputTokens: state.uncachedInputTokens,
    outputTokens: state.outputTokens,
    reasoningTokens: state.reasoningTokens,
    cacheHitRate: cacheHitRateOf(state.cachedInputTokens, state.uncachedInputTokens),
    totalCostUsd: state.totalCostUsd,
    retryStallWasteUsd: state.retryStallWasteUsd,
    providerCalls: state.providerCalls,
    providerRetries: state.providerRetries,
    providerStalls: state.providerStalls,
    stallPhases: { ...state.stallPhases },
    estimatedUsage: { ...state.estimatedUsage },
    truncatedToolCalls: state.truncatedToolCalls,
    http429: state.http429,
    retryWaitMs: state.retryWaitMs,
    refusals: state.refusals,
    contentFilterFinishes: state.contentFilterFinishes,
    emptyResponses: state.emptyResponses,
    lengthFinishes: state.lengthFinishes,
    providerBreakdown: Object.fromEntries(providerBreakdown),
    turnContext: summarizeTurnContext(state),
    workerBuckets: summarizeWorkerBuckets(state),
  }
  return { kind: 'measured', summary }
}

const microUsd = (usd: number): number => Math.round(usd * 1_000_000)

/**
 * The 20 canonical LLM telemetry counters of a measured run summary, zeros included, under the canonical
 * `LLM_COUNTERS` / `llm.stall.*` / `llm.finish.*` keys: the record the seam bridge flushes durably at `close()`.
 */
export function runLlmTelemetryCounters(s: RunTokenTelemetrySummary): Readonly<Record<string, number>> {
  const entries: readonly (readonly [string, number])[] = [
    [LLM_COUNTERS.calls, s.providerCalls],
    [LLM_COUNTERS.inputTokens, s.inputTokens],
    [LLM_COUNTERS.cachedInputTokens, s.cachedInputTokens],
    [LLM_COUNTERS.cacheWriteInputTokens, s.cacheWriteInputTokens],
    [LLM_COUNTERS.outputTokens, s.outputTokens],
    [LLM_COUNTERS.reasoningTokens, s.reasoningTokens],
    [LLM_COUNTERS.http429, s.http429],
    [LLM_COUNTERS.retryWaitMs, s.retryWaitMs],
    [LLM_COUNTERS.retries, s.providerRetries],
    [LLM_COUNTERS.refusals, s.refusals],
    [LLM_COUNTERS.emptyResponses, s.emptyResponses],
    [LLM_COUNTERS.retryStallWasteMicroUsd, microUsd(s.retryStallWasteUsd)],
    [LLM_COUNTERS.costMicroUsd, microUsd(s.totalCostUsd)],
    [LLM_COUNTERS.truncatedToolCalls, s.truncatedToolCalls],
    [LLM_COUNTERS.estimatedAttempts, s.estimatedUsage.attempts],
    [LLM_FINISH_COUNTERS.content_filter, s.contentFilterFinishes],
    [LLM_FINISH_COUNTERS.length, s.lengthFinishes],
    [LLM_STALL_COUNTERS.first_event, s.stallPhases.first_event],
    [LLM_STALL_COUNTERS.idle, s.stallPhases.idle],
    [LLM_STALL_COUNTERS.deadline, s.stallPhases.deadline],
  ]
  return Object.fromEntries(entries)
}

export function getTrackedRunTelemetryCount(): number {
  return runTelemetryStore.size
}

/**
 * Dispose all in-memory telemetry for `runId` (idempotent; prevents unbounded per-run retention).
 */
export function disposeRunTokenTelemetry(runId: string): boolean {
  const normalized = normalizeRunId(runId)
  if (!normalized) return false
  return runTelemetryStore.delete(normalized)
}

registerRunDisposer('token-telemetry:run-store', runId => {
  disposeRunTokenTelemetry(runId)
})
