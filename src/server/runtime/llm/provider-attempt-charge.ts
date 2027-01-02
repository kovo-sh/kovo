/** What one provider attempt is known to have cost: nothing when it never connected, else what its stream reported. */
import { EgressDeniedError } from '../../boundary/egress/gateway.ts'
import type { LlmCharge, LlmChargeOrigin } from '../../core/ports/llm-spend.ts'
import type { AttemptUsageSettlement } from './provider-core-options.ts'

/** A charge the host estimated itself, because the attempt ended before the provider answered. */
export const estimatedOrigin = (cachedInputTokens: number): LlmChargeOrigin => ({
  upstreamProvider: null,
  costSource: 'abort_delta_estimate',
  cachedInputTokens,
})

/** The connection never opened, or the gateway refused it: the provider got no byte of the request. */
export function neverConnected(error: unknown): boolean {
  if (!(error instanceof Error)) return false
  if (error instanceof EgressDeniedError) return true
  switch ((error as NodeJS.ErrnoException).code) {
    case 'ECONNREFUSED':
    case 'ENOTFOUND':
    case 'EAI_AGAIN':
    case 'EHOSTUNREACH':
    case 'ENETUNREACH':
    case 'UND_ERR_CONNECT_TIMEOUT':
      return true
    default:
      return neverConnected(error.cause)
  }
}

/**
 * What a call whose stream ended is known to cost: the provider's own cost, or its token counts once the reply finished. A
 * provider that answered with an error frame before any output served nothing beyond the estimate.
 */
export function chargeOfStream(
  { usage, reported }: AttemptUsageSettlement,
  end: { readonly failed: boolean; readonly refusedUnserved: boolean },
): LlmCharge {
  const spent = {
    usd: reported ? usage.costUsd : 0,
    tokens: reported ? usage.inputTokens + usage.outputTokens : 0,
    origin: {
      upstreamProvider: usage.upstreamProvider ?? null,
      costSource: usage.costSource,
      cachedInputTokens: reported ? (usage.cachedInputTokens ?? 0) : 0,
    },
  }
  const final =
    usage.costSource === 'provider_reported' ||
    (reported && usage.costSource === 'token_rates' && !end.failed)
  if (!final && !end.refusedUnserved) return { kind: 'unknown', ...spent }
  return { kind: 'known', ...spent, outputTokens: reported ? usage.outputTokens : 0 }
}
