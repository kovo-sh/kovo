/**
 * Provider usage and failure contract types, below both the provider stack (`runtime/llm/provider.ts` re-exports them)
 * and its readers, so neither needs an upward import.
 */
import type { ProviderSettings } from '../../../domain.ts'

export type UsageCostSource = 'provider_reported' | 'token_rates' | 'abort_delta_estimate'

export type UsageEvent = {
  inputTokens: number
  cachedInputTokens?: number
  outputTokens: number
  reasoningTokens?: number
  costUsd: number
  /** True when cost/tokens were estimated from streamed deltas on a mid-stream abort/stall/drop. */
  costEstimated?: boolean
  /** Provenance of `costUsd` (`provider_reported`, `token_rates`, or `abort_delta_estimate`). */
  costSource?: UsageCostSource
  /** Upstream provider the router reports as having served the call (OpenRouter `provider`, e.g. `DeepInfra`). */
  upstreamProvider?: string
  profileId?: string
}

export type UsageCallback = (usage: UsageEvent) => void

export type ProviderFailureKind =
  | 'rate_limited'
  | 'quota'
  | 'auth'
  | 'server'
  | 'stall'
  | 'stream_drop'
  | 'context_overflow'
  /** The provider refused the request's shape in-stream (a schema wire code): the same request fails again. */
  | 'request_rejected'
  /** The profile's own settings (prompt storage, region, provider routing) leave no OpenRouter host to serve it. */
  | 'no_allowed_host'
  /** Kovo refused to send the request: it is over Kovo's own size limit, on every profile. */
  | 'request_size_limit'

/** Runtime-resolved model profile (the runtime's `ResolvedModelProfile`); boundary code only forwards it. */
export type LlmJudgeProfile = ProviderSettings & { readonly id: string }
