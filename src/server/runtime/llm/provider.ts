/**
 * Provider facade: the public surface over the `provider-core-*.ts` modules and `provider-fetch-transport.ts`, plus the
 * LLM-judge port adapter. `provider()` is a one-profile `providerPool` that reports failures as error results.
 */
import { DEFAULT_PROVIDER, isLocalModelEnvEnabled } from '../../../domain.ts'
import { EgressGateway } from '../../boundary/egress/gateway.ts'
import {
  providerOptionsFor,
  resolveProfileContextWindow,
  resolveProfilePricing,
} from '../../provider-runtime-policy.ts'
import type { Result } from '../../core/fx/result.ts'
import type { ResolvedModelProfile } from './model-settings.ts'
import {
  noProviderTestSeams,
  type CallRecorder,
  type ProviderConfig,
  type ProviderOptions,
  type ProviderTestSeams,
} from './provider-core-options.ts'
import {
  type ConnectionFailure,
  openProviderPool,
  testProviderConnection,
  withTypedPoolFailures,
} from './provider-core-pool.ts'
import { classifyProviderFailure } from './provider-failure-classifier.ts'

export type { SecretSource } from './provider-stream.ts'
export { orderProfiles, type PoolAffinityState } from './model-pool.ts'

export type { ProviderFailureKind, UsageCallback, UsageEvent } from '../../core/ports/llm-judge.ts'
export { SseToolCallArgTracker, TOOL_CALL_ARGS_ERROR_PREFIX } from './provider-core-tool-args.ts'
export { classifyProviderFailure } from './provider-failure-classifier.ts'
export {
  BudgetExceededError,
  LlmCallOverBudgetError,
  ProviderFailureError,
} from './provider-core-errors.ts'
export {
  defaultFirstEventTimeoutMs,
  defaultIdleTimeoutMs,
  defaultTotalTimeoutMs,
  defaultExplicitProviderTimeouts,
  estimateCostUsd,
  type CallRecorder,
  type ProviderCall,
  type ProviderConfig,
  type ProviderOptions,
  type ProviderTestSeams,
  type ProviderTimeouts,
  type TelemetryCallback,
} from './provider-core-options.ts'

/** Turn counter key: a `responses` body whose grouped tool replay was interleaved (pre-egress or after a rejection). */
export const GROUPED_TOOL_REPLAY_INTERLEAVED_COUNTER = 'llm.grouped_tool_replay.interleaved'

/** Bounded GET under the provider egress policy (local-lab off; loopback only if `isLocalModelEnvEnabled`): `/models` probes. */
export function providerEgressGet(
  url: string,
  headers: Record<string, string>,
  limits: { timeoutMs: number; maxResponseBytes: number },
) {
  const policy = {
    ...limits,
    ...(isLocalModelEnvEnabled() ? { allowedLoopbackOnlyHosts: ['127.0.0.1', 'localhost'] } : {}),
  }
  return EgressGateway.egressFetch(url, { method: 'GET', headers, redirect: 'error' }, policy)
}

/** A lone endpoint config as a pool candidate: omitted fields take the value the runtime policy resolves for them. */
function soloProfile(settings: ProviderConfig): ResolvedModelProfile {
  const { inputCostPerMtok, cachedInputCostPerMtok, outputCostPerMtok } =
    resolveProfilePricing(settings)
  return {
    ...settings,
    id: settings.id ?? '',
    name: settings.name ?? '',
    enabled: true,
    priority: settings.priority ?? 0,
    contextWindow: resolveProfileContextWindow(settings),
    maxTokens: settings.maxTokens ?? DEFAULT_PROVIDER.maxTokens,
    thinkingLevel: settings.thinkingLevel ?? DEFAULT_PROVIDER.thinkingLevel,
    roleAffinity: settings.roleAffinity ?? DEFAULT_PROVIDER.roleAffinity,
    retention: settings.retention ?? 'none',
    region: settings.region ?? 'any',
    inputCostPerMtok,
    cachedInputCostPerMtok,
    outputCostPerMtok,
    healthState: 'closed',
    cooldownUntil: null,
    lastError: null,
  }
}

export function provider(
  settings: ProviderConfig,
  scenario: string,
  options: ProviderOptions,
  testSeams: ProviderTestSeams = noProviderTestSeams,
) {
  return openProviderPool([soloProfile(settings)], scenario, options, testSeams)
}

/** Ordered failover over `profiles`; a call that fails before any output throws its typed failure. */
export function providerPool(
  profiles: readonly ResolvedModelProfile[],
  scenario: string,
  options: ProviderOptions,
  testSeams: ProviderTestSeams = noProviderTestSeams,
) {
  return withTypedPoolFailures(openProviderPool(profiles, scenario, options, testSeams))
}

export async function testProvider(
  settings: ProviderConfig,
  record?: CallRecorder,
  testSeams: ProviderTestSeams = noProviderTestSeams,
): Promise<Result<void, ConnectionFailure>> {
  return testProviderConnection(soloProfile(settings), record, testSeams)
}
