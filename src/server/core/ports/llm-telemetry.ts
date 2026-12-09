/**
 * Canonical LLM signal telemetry vocabulary shared by the production provider path (`runtime/llm/provider*.ts` →
 * `token-telemetry.ts`) and the arena scan runtime (`app/kovo-scan-runtime-*.ts`): one set of counter keys, one
 * finish-bucket enum, and one refusal / empty-response classifier, so prod and arena never drift.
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
  http429: 'llm.http_429',
  retryWaitMs: 'llm.retry_wait_ms',
  retries: 'llm.retries',
  profileFailovers: 'llm.profile_failovers',
  refusals: 'llm.refusals',
  emptyResponses: 'llm.empty_responses',
} as const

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
