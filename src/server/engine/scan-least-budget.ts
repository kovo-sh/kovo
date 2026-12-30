/**
 * What a scan needs at the least to do its work, from the numbers that decide whether a call starts: what is kept for judging
 * before the first case, and the first call of each conversation of the smallest opening wave, set aside at its bound.
 *
 * It is an estimate. The requests are counted without what the target adds to them, and OpenRouter may list a dearer upstream
 * than the profile's own price. No budget is refused for it.
 */
import type { LlmCallRates } from '../core/ports/llm-spend.ts'
import {
  hasKnownPrice,
  resolveBillingPricing,
  resolveProviderRuntimePolicy,
} from '../provider-runtime-policy.ts'
import {
  resolveMaxSubWorkers,
  RUN_WORKER_CONCURRENCY_DEFAULTS,
  RUN_WORKER_CONCURRENCY_HARD_CEILINGS,
} from '../core/budgets/run-safety-budgets-workload.ts'
import type { ResolvedModelProfile } from '../runtime/llm/model-settings.ts'
import { maxCallCostUsd } from '../runtime/llm/provider-core-options.ts'
import { estimatedRequestBytes } from '../runtime/llm/provider-core-stream.ts'
import type { LeastBudget } from '../../shared/scan-budget.ts'
import { renderRootBrief } from './coding-swarm/coordinator-prompts.ts'
import { CODING_SWARM_TOOLS } from './coding-swarm/tool-surface.ts'
import { ROOT_SESSION_TOOLS } from './coding-swarm/root-session.ts'
import {
  buildWorkerSystemPrompt,
  type SwarmSessionKind,
} from './coding-swarm/swarm-prompt-doctrine.ts'

/** The Root and one worker. A wider wave needs no more: its calls wait until money of the ones under way comes back. */
const SMALLEST_WAVE_AGENTS = 2

/** The instructions every scan sends, for a target nothing is known of. */
const instructionsOf = (kind: SwarmSessionKind): string =>
  buildWorkerSystemPrompt(
    {
      ...{ allowedOrigins: [], personas: [], repo: null },
      kernel: { listOracles: () => [] },
      telemetry: { recordCounter: () => undefined },
    },
    '',
    kind,
  )

const rootRequestBytes = (): number => {
  const brief = renderRootBrief({
    ...{
      target: '',
      targetMode: { kind: 'blackbox', liveBaseUrl: '' },
      maxChildren: 0,
      wireIndex: { path: '' },
    },
  })
  return estimatedRequestBytes([instructionsOf('root'), brief, ROOT_SESSION_TOOLS])
}

const workerRequestBytes = (): number =>
  estimatedRequestBytes([instructionsOf('child_verify'), CODING_SWARM_TOOLS])

export interface LeastBudgetFacts {
  /** The first profile of the pool the scan runs on. */
  readonly profile: ResolvedModelProfile
  /** What is kept for judging before the first case is found. */
  readonly keptUsd: number
  /** The dearest upstream listed for the model; `null`: not looked up. */
  readonly listed: LlmCallRates | null
  /** What the first call of the run was set aside at; `0`: it made none yet. */
  readonly firstCallUsd: number
}

/** `null`: the model has no price, so there is no number. */
export function leastBudgetOf({
  profile,
  keptUsd,
  listed,
  firstCallUsd,
}: LeastBudgetFacts): LeastBudget | null {
  const { inputCostPerMtok, outputCostPerMtok } = resolveBillingPricing(profile)
  if (!hasKnownPrice(profile) || inputCostPerMtok + outputCostPerMtok === 0) return null
  const { maxTokens } = resolveProviderRuntimePolicy(profile, {
    role: 'tactical',
    purpose: 'worker',
  })
  const callUsd = (bytes: number): number => maxCallCostUsd(profile, bytes, maxTokens, listed)
  const rootUsd = Math.max(callUsd(rootRequestBytes()), firstCallUsd)
  // With just this much left beside what is kept, does the topology let the Root start a worker?
  const { maxChildren } = resolveMaxSubWorkers(undefined, rootUsd, SMALLEST_WAVE_AGENTS, {
    RUN_WORKER_CONCURRENCY_DEFAULTS,
    RUN_WORKER_CONCURRENCY_HARD_CEILINGS,
  })
  const usd = keptUsd + rootUsd + maxChildren * callUsd(workerRequestBytes())
  return { model: profile.model, usd }
}
