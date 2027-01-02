/**
 * One reply of `scripts/flash-dx-eval.mts` as its graders and scorecard read it, and the check that a provider the spec allows
 * served it. The call itself is the live eval gateway's (`open-live-eval-provider.mts`).
 */
import type { AssistantMessage } from '@earendil-works/pi-ai'
import type { ProviderRouting } from '../../src/domain/provider.ts'
import type { CheckFailure, ReplyChannels } from './flash-dx-eval-graders.mts'

export interface CompletionTelemetry {
  /** The provider's own word for how the reply ended, before the production provider normalized it. */
  readonly nativeFinishReason: string | null
  /** The OpenRouter host that served the reply; `null` when it named none. */
  readonly servingProvider: string | null
  readonly promptTokens: number | null
  /** Reasoning tokens included. */
  readonly completionTokens: number | null
  readonly reasoningTokens: number | null
  /** Exact USD of every attempt of the call; `null` when the provider left one unpriced (never estimated). */
  readonly costUsd: number | null
}

const FINISH_REASONS: Partial<Record<AssistantMessage['stopReason'], string>> = {
  toolUse: 'tool_calls',
}

/** Every channel a message of the production provider answered on. */
export function channelsOf({ content, stopReason }: AssistantMessage): ReplyChannels {
  return {
    text: content.flatMap(c => (c.type === 'text' ? [c.text] : [])).join(''),
    reasoning: content.flatMap(c => (c.type === 'thinking' ? [c.thinking] : [])).join('\n'),
    finishReason: FINISH_REASONS[stopReason] ?? stopReason,
    toolCalls: content.flatMap(c =>
      c.type === 'toolCall'
        ? [{ name: c.name, arguments: c.argumentsError ?? JSON.stringify(c.arguments) }]
        : [],
    ),
  }
}

export const usageOf = ({
  usage,
  rawStopReason,
}: AssistantMessage): Omit<CompletionTelemetry, 'servingProvider' | 'costUsd'> => ({
  nativeFinishReason: rawStopReason ?? null,
  promptTokens: usage.input + usage.cacheRead + usage.cacheWrite,
  completionTokens: usage.output,
  reasoningTokens: usage.reasoning ?? null,
})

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
