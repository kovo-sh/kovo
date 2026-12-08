import {
  resolveCompactionTokens,
  resolvePromptPrefixChars,
  resolveToolOutputMaxBytes,
} from '../core/budgets/run-safety-budgets-llm.ts'
import { type ContextBudget } from '../provider-runtime-policy.ts'
import type { TurnLeaseYieldReason } from './swarm-turn-leases.ts'

export type SwarmWorkerRole = 'scout' | 'hunter' | 'sibling_sweep'

/** Why the driver served no turn: a run stop (budget / deadline / abort), or a request-scoped (stage) abort. */
export type TurnTerminationReason = 'budget_exhausted' | 'timed_out' | 'aborted' | 'request_aborted'

export type SwarmWorkerStopReason =
  | 'complete'
  | 'max_turns'
  | 'aborted'
  | 'stalled'
  | 'driver_error'
  | 'quarantined'
  | 'turn_budget'
  /** The turn driver terminated the turn (run deadline / abort / budget): the whole swarm stops. */
  | 'terminated'
  /** Preempted by the run wind-down after its wrap-up turn (finite lease `wind_down` yield). */
  | 'wind_down'

export interface SwarmWorkerSummary {
  readonly workerId: string
  readonly role: SwarmWorkerRole
  readonly turnsUsed: number
  readonly actionsExecuted: number
  readonly confirmedFindings: number
  readonly spawned: number
  readonly stopReason: SwarmWorkerStopReason
  /** Set iff `stopReason === 'terminated'`: the driver's concrete reason (the coordinator stops on run stops only). */
  readonly terminationReason?: TurnTerminationReason
  /** Set when the finite work-class lease ended the worker (exhausted, verify breaker, or wind-down). */
  readonly leaseYield?: TurnLeaseYieldReason
}

/**
 * Per-run LLM context budget shared by every worker conversation and tool executor, resolved ONCE from the pool's
 * `ProviderRuntimePolicy.contextBudget` (pool-minimum window, so failover never overflows the smallest candidate).
 */
export interface SwarmContextBudget {
  readonly effectiveContextWindow: number
  readonly maxOutputTokens: number
  /** `ContextCompactor` high-water mark (whole prompt tokens). */
  readonly compactTriggerTokens: number
  /** `ContextCompactor` low-water mark a fold drives the prompt down to. */
  readonly compactTargetTokens: number
  /** Per-tool-result serialized byte budget (`read_source` / `grep_source` / `repo_bash` / `code_graph` / `repo_search`). */
  readonly toolResultBytes: number
  /** Frozen prefix (architecture map + Turn-1 briefing) char budget. */
  readonly promptPrefixChars: number
}

/** Resolve the swarm context budget from one policy context budget (env overrides clamp inside the LLM budgets). */
export function resolveSwarmContextBudget(
  budget: Pick<ContextBudget, 'effectiveContextWindow' | 'maxOutputTokens'>,
): SwarmContextBudget {
  const window = budget.effectiveContextWindow
  const compaction = resolveCompactionTokens(window, budget.maxOutputTokens)
  return Object.freeze({
    effectiveContextWindow: window,
    maxOutputTokens: budget.maxOutputTokens,
    compactTriggerTokens: compaction.compactTrigger,
    compactTargetTokens: compaction.compactTarget,
    toolResultBytes: resolveToolOutputMaxBytes(window),
    promptPrefixChars: resolvePromptPrefixChars(window),
  })
}

export interface ContextTurnUsage {
  /** Provider-reported input tokens of the request just served (whole prompt, including the fixed prefix). */
  readonly actualInputTokens: number
  readonly actualOutputTokens?: number
  readonly cachedInputTokens?: number
  /** Provider-reported USD of the turn's served request(s). */
  readonly costUsd?: number
}

const TURN_USAGE = new WeakMap<readonly object[], ContextTurnUsage>()

/** Driver -> worker channel: the provider-reported usage of the request that produced `actions`. */
export function attachTurnUsage<T extends readonly object[]>(
  actions: T,
  usage: ContextTurnUsage,
): T {
  if (usage.actualInputTokens > 0) TURN_USAGE.set(actions, usage)
  return actions
}

/** Worker side of `attachTurnUsage`: the provider-reported usage of the request that produced `actions`, if any. */
export function readTurnUsage(actions: readonly object[]): ContextTurnUsage | undefined {
  return TURN_USAGE.get(actions)
}
const ok = (data: Record<string, unknown>): string => JSON.stringify({ ok: true, ...data })
