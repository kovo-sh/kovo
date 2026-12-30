/**
 * Canonical LLM signal telemetry vocabulary of the production provider path (`runtime/llm/provider*.ts` →
 * `token-telemetry.ts`), which arena cells share through `runCell`: one set of counter keys, one finish-bucket enum,
 * and one refusal / empty-response classifier.
 *
 * Finish buckets are normalized wire-protocol enum values (Chat Completions `finish_reason`, Responses
 * `status` / `incomplete_details.reason`, Messages `stop_reason`), never free text.
 */

/** Normalized terminal finish bucket of one provider response. */
export type LlmFinishReason = 'stop' | 'tool_calls' | 'length' | 'content_filter' | 'other'

/** Canonical runtime counter keys (`bump(key, delta)`) for provider usage, back-pressure, and response signals. */
export const LLM_COUNTERS = {
  calls: 'llm.calls',
  inputTokens: 'llm.input_tokens',
  outputTokens: 'llm.output_tokens',
  cachedInputTokens: 'llm.cached_input_tokens',
  /** Prompt tokens written to the provider prompt cache (subset of the uncached prompt tokens). */
  cacheWriteInputTokens: 'llm.cache_write_input_tokens',
  reasoningTokens: 'llm.reasoning_tokens',
  http429: 'llm.http_429',
  retryWaitMs: 'llm.retry_wait_ms',
  /** Ms attempts queued for a permit of their profile's local concurrency governor. */
  permitWaitMs: 'llm.permit_wait_ms',
  retries: 'llm.retries',
  profileFailovers: 'llm.profile_failovers',
  refusals: 'llm.refusals',
  emptyResponses: 'llm.empty_responses',
  /** USD (in micro-dollars) spent on stalled / retried / truncated / errored attempts. */
  retryStallWasteMicroUsd: 'llm.retry_stall_waste_micro_usd',
  /** Total provider spend in micro-dollars (measured + estimated attempts). */
  costMicroUsd: 'llm.cost_micro_usd',
  truncatedToolCalls: 'llm.truncated_tool_calls',
  /** Attempts whose tokens are host estimates (aborted before a usage frame), kept out of measured totals. */
  estimatedAttempts: 'llm.estimated_attempts',
} as const

/**
 * Where an attempt's token counts came from: `measured` = the provider's terminal usage frame; `estimated` = a host
 * estimate for an attempt aborted / stalled before any usage frame. Estimated tokens are billed but never mixed into
 * measured token totals or prompt-cache hit-rate denominators.
 */
export type LlmUsageProvenance = 'measured' | 'estimated'

/**
 * Which watchdog ended a stalled attempt:
 *  - `first_event`: no substantive frame arrived before the first-event window closed;
 *  - `idle`: the stream went silent mid-body past the idle window;
 *  - `deadline`: the total-attempt deadline or an upstream stall watchdog aborted the attempt.
 */
export type LlmStallPhase = 'first_event' | 'idle' | 'deadline'

/** `llm.stall.<phase>` counter key per stall phase (exhaustive over `LlmStallPhase`). */
export const LLM_STALL_COUNTERS: Readonly<Record<LlmStallPhase, `llm.stall.${LlmStallPhase}`>> = {
  first_event: 'llm.stall.first_event',
  idle: 'llm.stall.idle',
  deadline: 'llm.stall.deadline',
}

/** `llm.finish.<bucket>` counter key per finish bucket. */
export const LLM_FINISH_COUNTERS: Readonly<
  Record<LlmFinishReason, `llm.finish.${LlmFinishReason}`>
> = {
  stop: 'llm.finish.stop',
  tool_calls: 'llm.finish.tool_calls',
  length: 'llm.finish.length',
  content_filter: 'llm.finish.content_filter',
  other: 'llm.finish.other',
}

/** Structured outcome signals of one completed provider response. */
export interface LlmResponseSignals {
  readonly finish: LlmFinishReason
  /** Explicit refusal (a refusal delta / content part / `refusal` stop reason) or a `content_filter` finish. */
  readonly refused: boolean
  /** Neither text nor tool calls, and no refusal. */
  readonly empty: boolean
}

/** The single refusal / empty-response classifier over a response's observed facts. */
export function classifyLlmResponseSignals(facts: {
  readonly finish: LlmFinishReason
  readonly explicitRefusal: boolean
  readonly hasText: boolean
  readonly hasToolCalls: boolean
}): LlmResponseSignals {
  const refused = facts.explicitRefusal || facts.finish === 'content_filter'
  const empty = !refused && !facts.hasText && !facts.hasToolCalls
  return { finish: facts.finish, refused, empty }
}

/** Chat Completions `finish_reason` → finish bucket (`function_call` is the legacy tool-call finish). */
export function chatCompletionsFinishReason(raw: unknown): LlmFinishReason {
  switch (raw) {
    case 'stop':
    case 'tool_calls':
    case 'length':
    case 'content_filter':
      return raw
    case 'function_call':
      return 'tool_calls'
    default:
      return 'other'
  }
}

/** Responses API terminal `response` object (`status` + `incomplete_details.reason`) → finish bucket. */
export function responsesFinishReason(
  response: Readonly<Record<string, unknown>>,
  hasToolCalls: boolean,
): LlmFinishReason {
  if (response.status === 'completed') return hasToolCalls ? 'tool_calls' : 'stop'
  if (response.status !== 'incomplete') return 'other'
  const details = response.incomplete_details
  const reason =
    typeof details === 'object' && details !== null
      ? (details as Record<string, unknown>).reason
      : undefined
  if (reason === 'max_output_tokens') return 'length'
  if (reason === 'content_filter') return 'content_filter'
  return 'other'
}

/** Anthropic Messages `stop_reason` → finish bucket (`refusal` is a content-filter style stop). */
export function messagesFinishReason(raw: unknown): LlmFinishReason {
  switch (raw) {
    case 'end_turn':
    case 'stop_sequence':
      return 'stop'
    case 'tool_use':
      return 'tool_calls'
    case 'max_tokens':
      return 'length'
    case 'refusal':
      return 'content_filter'
    default:
      return 'other'
  }
}
