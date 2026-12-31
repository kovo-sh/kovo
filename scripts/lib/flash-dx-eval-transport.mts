/**
 * The one provider call of `scripts/flash-dx-eval.mts`: an OpenAI-compatible `/chat/completions` request, its decoder, and
 * the check that a provider the spec allows served the reply.
 */
import type { ProviderRouting } from '../../src/domain/provider.ts'
import { routeOf } from '../../src/server/runtime/llm/provider-routing.ts'
import type { CheckFailure, ReplyChannels } from './flash-dx-eval-graders.mts'
import { isRecord, type ReasoningEffort } from './flash-dx-eval-spec.mts'

export interface CompletionRequest {
  readonly model: string
  readonly system: string
  readonly user: string
  readonly maxOutputTokens: number
  /** Sent as `reasoning` (`null`: the field is not sent). */
  readonly reasoning: { readonly max_tokens: number } | { readonly effort: ReasoningEffort } | null
  /** Sent as `provider`; to OpenRouter with the refusal of hosts that store prompts (`null`: only that). */
  readonly provider: ProviderRouting | null
}

export interface CompletionTelemetry {
  /** The upstream provider's own finish reason, before the gateway normalized it. */
  readonly nativeFinishReason: string | null
  /** The upstream provider the gateway says served the reply (`provider`); `null` when it named none. */
  readonly servingProvider: string | null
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
  const servingProvider = isRecord(body) ? stringOrNull(body.provider)?.trim() : undefined
  const details = isRecord(usage.completion_tokens_details) ? usage.completion_tokens_details : {}
  return {
    ok: true,
    text: stringOrNull(content) ?? '',
    finishReason: stringOrNull(choice.finish_reason),
    nativeFinishReason: stringOrNull(choice.native_finish_reason),
    // OpenRouter names the channel `reasoning`; DeepSeek's own endpoint names it `reasoning_content`.
    reasoning: stringOrNull(reasoning) ?? stringOrNull(reasoningContent) ?? '',
    toolCalls: toolCallsOf(tool_calls),
    servingProvider: servingProvider || null,
    promptTokens: numOrNull(usage.prompt_tokens),
    completionTokens: numOrNull(usage.completion_tokens),
    reasoningTokens: numOrNull(details.reasoning_tokens),
    costUsd: numOrNull(usage.cost),
  }
}

/** Failure class of a reply served by a provider the spec does not allow, or by one the gateway did not name. */
export const PROVIDER_NOT_ATTESTED = 'provider_not_attested'

/** `StepFun` and `stepfun/fp8` name one provider: `/` starts an endpoint variant, case and punctuation do not count. */
function providerNameOf(raw: string): { readonly name: string; readonly variant: string } {
  const [name = '', ...variant] = raw
    .toLowerCase()
    .split('/')
    .map(part => part.replace(/[^a-z0-9]/g, ''))
  return { name, variant: variant.join('/') }
}

/**
 * Whether the reply came from a provider `routing.only` / `routing.ignore` allow; `null` when it did, or neither is set.
 * Gateways usually name the provider without its endpoint variant, so `only: ["stepfun/fp8"]` proves StepFun, not `fp8`.
 * In doubt the reply is refused: an ignored variant refuses a bare provider name, and `ignore` matches prefixes both
 * ways (`google-vertex` refuses `Google`), while `only` needs the served name to start with the allowed one.
 */
export function providerFailureOf(
  routing: ProviderRouting | null,
  servingProvider: string | null,
): CheckFailure | null {
  const { only, ignore } = routing ?? {}
  if (only === undefined && ignore === undefined) return null
  const refuse = (detail: string): CheckFailure => ({ failureClass: PROVIDER_NOT_ATTESTED, detail })
  const served = providerNameOf(servingProvider ?? '')
  if (served.name === '') return refuse('the response names no serving provider')
  const sameVariant = (variant: string): boolean =>
    variant === '' || served.variant === '' || variant === served.variant
  const label = JSON.stringify(servingProvider)
  const ignored = ignore?.find(slug => {
    const { name, variant } = providerNameOf(slug)
    return (served.name.startsWith(name) || name.startsWith(served.name)) && sameVariant(variant)
  })
  if (ignored !== undefined) return refuse(`served by ${label}: provider.ignore has ${ignored}`)
  const allowed = only?.some(slug => {
    const { name, variant } = providerNameOf(slug)
    return served.name.startsWith(name) && sameVariant(variant)
  })
  return allowed === false
    ? refuse(`served by ${label}: provider.only is ${only?.join(', ')}`)
    : null
}

export interface ServingProviderCount {
  /** `null`: replies whose provider the gateway did not name. */
  readonly provider: string | null
  readonly calls: number
}

/** Replies per serving provider, most first. */
export function servingProviderCounts(
  replies: readonly Pick<CompletionTelemetry, 'servingProvider'>[],
): ServingProviderCount[] {
  const counts = new Map<string | null, number>()
  for (const { servingProvider } of replies)
    counts.set(servingProvider, (counts.get(servingProvider) ?? 0) + 1)
  return [...counts]
    .map(([provider, calls]) => ({ provider, calls }))
    .sort((a, b) => b.calls - a.calls)
}

export function chatCompletionsTransport(
  baseUrl: string,
  apiKey: string,
  timeoutMs: number,
): Transport {
  const redact = (s: string): string => s.split(apiKey).join('[redacted]')
  return async req => {
    try {
      const profile = {
        endpoint: baseUrl,
        model: req.model,
        key: apiKey,
        providerRouting: req.provider,
      }
      const route = routeOf(profile, { kind: 'not_asked' }, null)
      const provider = route.kind === 'openrouter' ? route.provider : req.provider
      const res = await fetch(`${baseUrl.replace(/\/+$/, '')}/chat/completions`, {
        method: 'POST',
        headers: { authorization: `Bearer ${apiKey}`, 'content-type': 'application/json' },
        body: JSON.stringify({
          model: req.model,
          max_tokens: req.maxOutputTokens,
          temperature: 0,
          ...(req.reasoning === null ? {} : { reasoning: req.reasoning }),
          ...(provider === null ? {} : { provider }),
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
