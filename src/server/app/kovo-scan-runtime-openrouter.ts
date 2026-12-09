/**
 * OpenRouter / OpenAI-compatible LLM port for the hosted `KovoScanRuntime` (`responses` & `chat-completions`):
 * exact `spendUsd` tracking, `budgetUsd` enforcement, bounded `429/5xx` retries, and the `$KOVO_DATA_DIR`
 * priority-pool failover resolution. Extracted from `kovo-scan-runtime-adapter.ts`.
 */
import { egressFetch } from '../boundary/egress/gateway.ts'
import { isLocalModelEnvEnabled } from '../../domain.ts'
import { LlmBudgetExceededError, LlmUpstreamHttpError } from '../core/ports/kovo-scan-runtime.ts'
import {
  createFailoverLlmPort,
  readUpstreamErrorBody,
  resolveEnabledProfilesFromDataDir,
  runtimeLlmRetryCounters,
  upstreamProfileHttpError,
} from './kovo-scan-runtime-llm-pool.ts'
import {
  buildChatCompletionsPayload,
  buildResponsesPayload,
  normalizeToolCallArguments,
} from './kovo-scan-runtime-llm-wire.ts'
import {
  reasoningUnsupportedRetryBody,
  withReasoningCapability,
} from '../runtime/llm/reasoning-capability.ts'
import type {
  KovoScanRuntimeOptions,
  RuntimeLlmPort,
  RuntimeLlmProfileConfig,
  RuntimeLlmRequest,
  RuntimeLlmResponse,
  RuntimeLlmToolCall,
  RuntimeLlmUsage,
} from './kovo-scan-runtime-adapter.ts'

const LLM_RETRY_DEPTH = 3
const LLM_RETRY_BASE_MS = 400
const LLM_RETRY_MAX_MS = 8_000
const LLM_TIMEOUT_MS = 90_000

function computeUsageUsd(
  config: RuntimeLlmProfileConfig,
  usageRaw: Record<string, unknown> | undefined,
): RuntimeLlmUsage {
  const inputTokens = Number(usageRaw?.input_tokens ?? usageRaw?.prompt_tokens ?? 0) || 0
  const outputTokens = Number(usageRaw?.output_tokens ?? usageRaw?.completion_tokens ?? 0) || 0
  const inputDetails = (usageRaw?.input_tokens_details ?? usageRaw?.prompt_tokens_details) as
    | Record<string, unknown>
    | undefined
  const cachedInputTokens = Number(inputDetails?.cached_tokens ?? 0) || 0
  const uncachedInput = Math.max(0, inputTokens - cachedInputTokens)
  const providerCost = usageRaw?.cost
  const computedCost =
    (uncachedInput * config.inputCostPerMtok +
      cachedInputTokens * config.cachedInputCostPerMtok +
      outputTokens * config.outputCostPerMtok) /
    1_000_000
  const costUsd =
    typeof providerCost === 'number' && Number.isFinite(providerCost) && providerCost >= 0
      ? providerCost
      : computedCost
  return { inputTokens, cachedInputTokens, outputTokens, costUsd }
}

/** Fixed finish buckets metered as `llm.finish.<bucket>` (protocol enum values, never free text). */
type RuntimeLlmFinishBucket = 'stop' | 'tool_calls' | 'length' | 'content_filter' | 'other'

/** Structured per-call outcome signals handed to `onCall` beside the usage. */
interface RuntimeLlmCallSignals {
  readonly finish: RuntimeLlmFinishBucket
  /** Explicit refusal (`message.refusal` / a `refusal` content part) or a `content_filter` finish. */
  readonly refused: boolean
  /** Neither text nor tool calls, and no refusal. */
  readonly empty: boolean
}

interface ParsedLlmCall {
  readonly response: RuntimeLlmResponse
  readonly signals: RuntimeLlmCallSignals
}

/** Runtime counter names for the per-call finish / refusal / empty-response signals. */
export const RUNTIME_LLM_SIGNAL_COUNTERS = {
  refusals: 'llm.refusals',
  emptyResponses: 'llm.empty_responses',
  finishContentFilter: 'llm.finish.content_filter',
  finishLength: 'llm.finish.length',
} as const

function chatFinishBucket(raw: unknown): RuntimeLlmFinishBucket {
  switch (raw) {
    case 'stop':
    case 'tool_calls':
    case 'length':
    case 'content_filter':
      return raw
    default:
      return 'other'
  }
}

function responsesFinishBucket(
  body: Record<string, unknown>,
  hasToolCalls: boolean,
): RuntimeLlmFinishBucket {
  if (body.status === 'completed') return hasToolCalls ? 'tool_calls' : 'stop'
  if (body.status !== 'incomplete') return 'other'
  const details = (body.incomplete_details ?? {}) as Record<string, unknown>
  if (details.reason === 'max_output_tokens') return 'length'
  if (details.reason === 'content_filter') return 'content_filter'
  return 'other'
}

function callSignals(
  response: RuntimeLlmResponse,
  finish: RuntimeLlmFinishBucket,
  explicitRefusal: boolean,
): RuntimeLlmCallSignals {
  const refused = explicitRefusal || finish === 'content_filter'
  const empty = !refused && response.text === '' && response.toolCalls.length === 0
  return { finish, refused, empty }
}

function parseResponsesBody(
  config: RuntimeLlmProfileConfig,
  body: Record<string, unknown>,
): ParsedLlmCall {
  const output = Array.isArray(body.output) ? body.output : []
  const textParts: string[] = []
  const toolCalls: RuntimeLlmToolCall[] = []
  let explicitRefusal = false
  for (const item of output) {
    if (!item || typeof item !== 'object') continue
    const rec = item as Record<string, unknown>
    if (rec.type === 'function_call') {
      toolCalls.push({
        id: String(rec.call_id ?? rec.id ?? `call_${toolCalls.length + 1}`),
        type: 'function',
        function: {
          name: String(rec.name ?? ''),
          arguments: normalizeToolCallArguments(rec.arguments),
        },
      })
    } else if (rec.type === 'message' && Array.isArray(rec.content)) {
      for (const part of rec.content) {
        if (!part || typeof part !== 'object') continue
        const p = part as Record<string, unknown>
        if (p.type === 'refusal') explicitRefusal = true
        else if (typeof p.text === 'string') textParts.push(p.text)
      }
    }
  }
  if (textParts.length === 0 && typeof body.output_text === 'string')
    textParts.push(body.output_text)
  const response: RuntimeLlmResponse = {
    text: textParts.join('\n').trim(),
    toolCalls,
    finishReason: typeof body.status === 'string' ? body.status : null,
    usage: computeUsageUsd(config, body.usage as Record<string, unknown> | undefined),
    model: typeof body.model === 'string' ? body.model : config.model,
  }
  const finish = responsesFinishBucket(body, toolCalls.length > 0)
  return { response, signals: callSignals(response, finish, explicitRefusal) }
}

function parseChatCompletionsBody(
  config: RuntimeLlmProfileConfig,
  body: Record<string, unknown>,
): ParsedLlmCall {
  const choices = Array.isArray(body.choices) ? body.choices : []
  const first = (choices[0] ?? {}) as Record<string, unknown>
  const message = (first.message ?? {}) as Record<string, unknown>
  const rawCalls = Array.isArray(message.tool_calls) ? message.tool_calls : []
  const toolCalls: RuntimeLlmToolCall[] = rawCalls.map((c, idx) => {
    const rec = (c ?? {}) as Record<string, unknown>
    const fn = (rec.function ?? {}) as Record<string, unknown>
    return {
      id: String(rec.id ?? `call_${idx + 1}`),
      type: 'function',
      function: {
        name: String(fn.name ?? ''),
        arguments: normalizeToolCallArguments(fn.arguments),
      },
    }
  })
  const response: RuntimeLlmResponse = {
    text: typeof message.content === 'string' ? message.content.trim() : '',
    toolCalls,
    finishReason: typeof first.finish_reason === 'string' ? first.finish_reason : null,
    usage: computeUsageUsd(config, body.usage as Record<string, unknown> | undefined),
    model: typeof body.model === 'string' ? body.model : config.model,
  }
  const explicitRefusal = typeof message.refusal === 'string' && message.refusal.trim() !== ''
  return {
    response,
    signals: callSignals(response, chatFinishBucket(first.finish_reason), explicitRefusal),
  }
}

function parseRetryAfterMs(headerVal: string | null, attempt: number): number {
  if (headerVal) {
    const secs = Number(headerVal)
    if (Number.isFinite(secs) && secs >= 0) {
      return Math.min(LLM_RETRY_MAX_MS, Math.max(LLM_RETRY_BASE_MS, Math.round(secs * 1000)))
    }
  }
  return Math.min(LLM_RETRY_MAX_MS, LLM_RETRY_BASE_MS * 2 ** attempt)
}

export function createOpenRouterLlmPort(
  config: RuntimeLlmProfileConfig,
  opts: {
    readonly budgetUsd?: number
    readonly fetchImpl?: typeof fetch
    readonly sleepMs?: (ms: number) => Promise<void>
    readonly onCall?: (usage: RuntimeLlmUsage, signals: RuntimeLlmCallSignals) => void
    /** One retried attempt: the failing status (0 = transport) and the backoff ms slept before the retry. */
    readonly onRetry?: (status: number, attempt: number, waitMs: number) => void
    readonly onBudgetExhausted?: () => void
  } = {},
): RuntimeLlmPort {
  const endpointBase = config.endpoint.replace(/\/+$/, '')
  const endpointUrl =
    config.protocol === 'responses'
      ? `${endpointBase}/responses`
      : `${endpointBase}/chat/completions`
  const endpointOrigin = new URL(endpointUrl).origin
  const llmFetch: typeof fetch =
    opts.fetchImpl ??
    ((input, init) =>
      egressFetch(input instanceof Request ? input.url : input, init, {
        allowedOrigins: [endpointOrigin],
        // Same operator loopback-model opt-in as runtime/llm/provider.ts (KOVO_ALLOW_LOCAL_MODEL / KOVO_OFFLINE).
        allowedLoopbackOnlyHosts: isLocalModelEnvEnabled() ? ['127.0.0.1', 'localhost'] : undefined,
        followRedirects: false,
        timeoutMs: LLM_TIMEOUT_MS,
      }))
  const sleep = opts.sleepMs ?? ((ms: number) => new Promise<void>(done => setTimeout(done, ms)))
  let callCount = 0
  let totalSpendUsd = 0

  return {
    model: config.model,
    calls: () => callCount,
    spendUsd: () => totalSpendUsd,
    async complete(req: RuntimeLlmRequest): Promise<RuntimeLlmResponse> {
      if (opts.budgetUsd !== undefined && totalSpendUsd >= opts.budgetUsd) {
        opts.onBudgetExhausted?.()
        throw new LlmBudgetExceededError(totalSpendUsd, opts.budgetUsd)
      }
      const payload =
        config.protocol === 'responses'
          ? buildResponsesPayload(config, req)
          : buildChatCompletionsPayload(config, req)
      const headers: Record<string, string> = {
        authorization: `Bearer ${config.apiKey}`,
        'content-type': 'application/json',
        'http-referer': 'https://kovo.sh',
        'x-title': 'Kovo Defensive Scanner',
      }
      // Shared (endpoint, model) reasoning-capability cache: known non-reasoning pairs are stripped pre-egress.
      let body = withReasoningCapability(config, JSON.stringify(payload))
      let lastErr: Error | null = null
      for (let attempt = 0; attempt <= LLM_RETRY_DEPTH; attempt += 1) {
        let res: Response
        try {
          res = await llmFetch(endpointUrl, {
            method: 'POST',
            headers,
            body,
            redirect: 'manual',
          })
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err)
          lastErr = new LlmUpstreamHttpError(0, `LLM transport failure: ${msg}`)
          if (attempt < LLM_RETRY_DEPTH) {
            const waitMs = parseRetryAfterMs(null, attempt)
            opts.onRetry?.(0, attempt + 1, waitMs)
            await sleep(waitMs)
            continue
          }
          throw lastErr
        }
        if (res.status === 429 || (res.status >= 500 && res.status <= 599)) {
          if (attempt < LLM_RETRY_DEPTH) {
            await res.body?.cancel()
            const waitMs = parseRetryAfterMs(res.headers.get('retry-after'), attempt)
            opts.onRetry?.(res.status, attempt + 1, waitMs)
            await sleep(waitMs)
            continue
          }
          throw await upstreamProfileHttpError(config, res, 'returned')
        }
        if (!res.ok) {
          const errText = await readUpstreamErrorBody(res)
          // Self-bounding: a stripped body carries no reasoning knobs, so it can never re-enter this branch.
          const stripped = reasoningUnsupportedRetryBody(config, body, res.status, errText)
          if (stripped !== null) {
            body = stripped
            opts.onRetry?.(res.status, attempt + 1, 0)
            attempt -= 1
            continue
          }
          throw await upstreamProfileHttpError(config, res, 'rejected request with', errText)
        }
        const parsed = (await res.json()) as Record<string, unknown>
        const { response: out, signals } =
          config.protocol === 'responses'
            ? parseResponsesBody(config, parsed)
            : parseChatCompletionsBody(config, parsed)
        callCount += 1
        totalSpendUsd += out.usage.costUsd
        opts.onCall?.(out.usage, signals)
        return out
      }
      throw lastErr ?? new Error('LLM request failed after retries')
    },
  }
}

export function resolveRuntimeLlm(
  opts: KovoScanRuntimeOptions,
  bump: (name: string, delta?: number) => void,
): RuntimeLlmPort | null {
  if (opts.llm !== undefined) return opts.llm
  const pool = opts.llmConfig
    ? [opts.llmConfig]
    : opts.dataDir
      ? resolveEnabledProfilesFromDataDir(opts.dataDir, opts.profileFilter)
      : []
  if (pool.length === 0) return null
  const budgetUsd = opts.budgetUsd
  const retryCounters = runtimeLlmRetryCounters(bump)
  return createFailoverLlmPort(
    pool,
    config =>
      createOpenRouterLlmPort(config, {
        ...(opts.llmFetchImpl ? { fetchImpl: opts.llmFetchImpl } : {}),
        ...(opts.llmSleepMs ? { sleepMs: opts.llmSleepMs } : {}),
        onCall: (usage, signals) => {
          bump('llm.calls')
          bump('llm.input_tokens', usage.inputTokens)
          bump('llm.cached_input_tokens', usage.cachedInputTokens)
          bump('llm.output_tokens', usage.outputTokens)
          bump(`llm.finish.${signals.finish}`)
          if (signals.refused) bump(RUNTIME_LLM_SIGNAL_COUNTERS.refusals)
          if (signals.empty) bump(RUNTIME_LLM_SIGNAL_COUNTERS.emptyResponses)
        },
        onRetry: retryCounters.onRetry,
      }),
    {
      ...(opts.nowMs ? { nowMs: opts.nowMs } : {}),
      onFailover: retryCounters.onFailover,
      beforeCall: spendUsd => {
        if (budgetUsd === undefined || spendUsd < budgetUsd) return
        bump('llm.budget_exhausted')
        throw new LlmBudgetExceededError(spendUsd, budgetUsd)
      },
    },
  )
}
