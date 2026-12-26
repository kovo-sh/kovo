/** The one provider call of `scripts/flash-dx-eval.mts`: an OpenAI-compatible `/chat/completions` request and its decoder. */
import type { ReplyChannels } from './flash-dx-eval-graders.mts'
import { isRecord } from './flash-dx-eval-spec.mts'

export interface CompletionRequest {
  readonly model: string
  readonly system: string
  readonly user: string
  readonly maxOutputTokens: number
  /** Sent as `reasoning.max_tokens` (`null`: no reasoning cap is sent). */
  readonly maxReasoningTokens: number | null
}

export interface CompletionTelemetry {
  /** The upstream provider's own finish reason, before the gateway normalized it. */
  readonly nativeFinishReason: string | null
  readonly promptTokens: number | null
  /** Reasoning tokens included. */
  readonly completionTokens: number | null
  readonly reasoningTokens: number | null
  /** Exact USD from the provider's `usage.cost`; `null` when the response carried none (never estimated). */
  readonly costUsd: number | null
}

export type CompletionResult =
  | ({ readonly ok: true } & ReplyChannels & CompletionTelemetry)
  | { readonly ok: false; readonly error: string }

export type Transport = (req: CompletionRequest) => Promise<CompletionResult>

const numOrNull = (v: unknown): number | null =>
  typeof v === 'number' && Number.isFinite(v) ? v : null
const stringOrNull = (v: unknown): string | null => (typeof v === 'string' ? v : null)

function toolCallsOf(raw: unknown): ReplyChannels['toolCalls'] {
  if (!Array.isArray(raw)) return []
  return raw.map((call: unknown) => {
    const fn = isRecord(call) && isRecord(call.function) ? call.function : {}
    return {
      name: stringOrNull(fn.name) ?? '(unnamed)',
      arguments: stringOrNull(fn.arguments) ?? '',
    }
  })
}

/** Decode one OpenAI-compatible `/chat/completions` body (OpenRouter `usage.cost` included). */
export function decodeChatCompletion(body: unknown): CompletionResult {
  const choice = isRecord(body) && Array.isArray(body.choices) ? body.choices[0] : undefined
  if (!isRecord(choice) || !isRecord(choice.message))
    return {
      ok: false,
      error: `response has no choices[0].message: ${JSON.stringify(body).slice(0, 300)}`,
    }
  const { content, reasoning, reasoning_content: reasoningContent, tool_calls } = choice.message
  const usage = isRecord(body) && isRecord(body.usage) ? body.usage : {}
  const details = isRecord(usage.completion_tokens_details) ? usage.completion_tokens_details : {}
  return {
    ok: true,
    text: stringOrNull(content) ?? '',
    finishReason: stringOrNull(choice.finish_reason),
    nativeFinishReason: stringOrNull(choice.native_finish_reason),
    // OpenRouter names the channel `reasoning`; DeepSeek's own endpoint names it `reasoning_content`.
    reasoning: stringOrNull(reasoning) ?? stringOrNull(reasoningContent) ?? '',
    toolCalls: toolCallsOf(tool_calls),
    promptTokens: numOrNull(usage.prompt_tokens),
    completionTokens: numOrNull(usage.completion_tokens),
    reasoningTokens: numOrNull(details.reasoning_tokens),
    costUsd: numOrNull(usage.cost),
  }
}

export function chatCompletionsTransport(
  baseUrl: string,
  apiKey: string,
  timeoutMs: number,
): Transport {
  const redact = (s: string): string => s.split(apiKey).join('[redacted]')
  return async req => {
    try {
      const res = await fetch(`${baseUrl.replace(/\/+$/, '')}/chat/completions`, {
        method: 'POST',
        headers: { authorization: `Bearer ${apiKey}`, 'content-type': 'application/json' },
        body: JSON.stringify({
          model: req.model,
          max_tokens: req.maxOutputTokens,
          temperature: 0,
          ...(req.maxReasoningTokens === null
            ? {}
            : { reasoning: { max_tokens: req.maxReasoningTokens } }),
          usage: { include: true },
          messages: [
            ...(req.system ? [{ role: 'system', content: req.system }] : []),
            { role: 'user', content: req.user },
          ],
        }),
        signal: AbortSignal.timeout(timeoutMs),
      })
      const raw = await res.text()
      if (!res.ok) return { ok: false, error: `HTTP ${res.status}: ${redact(raw.slice(0, 300))}` }
      return decodeChatCompletion(JSON.parse(raw))
    } catch (err) {
      return {
        ok: false,
        error: redact(err instanceof Error ? `${err.name}: ${err.message}` : String(err)),
      }
    }
  }
}
