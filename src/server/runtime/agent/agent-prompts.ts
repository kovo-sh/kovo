/**
 * Coordinator-chat prompt (`agentTurn`) and its scenario type.
 *
 * The v5–v8 worker-loop prompts, KOVO_VERIFY_* tool guidance, settlement / early-exit directives
 * and worker tool schemas were deleted with the v5–v8 host worker loop (KILL-DEAD-ENGINE Tier A);
 * the unreachable non-coordinator `agentTurn` scenarios and the offline `derive_evidence` fallback
 * were deleted in BL-R5 stream 4.
 */
import { DEFAULT_PROVIDER } from "../../../domain.ts"
import type { CapabilityTier, RoleAffinity, ThinkingLevel } from "../../../domain.ts"

/** The coordinator chat is the only live `agentTurn` scenario (orchestration/planner). */
export type AgentScenario = 'coordinator'

/** System instructions for the coordinator chat. */
export const coordinatorInstructions =
  'You are the Kovo coordinator for a scoped defensive security assessment. Summarize approved work, facts, findings, open proof gaps, budget, pending approvals, and next steps concisely (2-4 sentences) using exact supplied counts. Only the operator can approve scope, raise tier, approve Tier 3 probes, or change run state.'

/**
 * Thinking levels a stored profile carries without an operator choice: the current provider default plus the
 * previous default `medium`, which is still the `thinking_level` column default (storage schema + migrations) and
 * what every pre-shift profile was saved with. Either value defers to the role's tuned level.
 */
const UNCHOSEN_THINKING_LEVELS: ReadonlySet<ThinkingLevel> = new Set<ThinkingLevel>([DEFAULT_PROVIDER.thinkingLevel, 'medium'])

export function defaultThinkingForRole(role: RoleAffinity, profileThinking?: ThinkingLevel): ThinkingLevel {
  if (profileThinking && !UNCHOSEN_THINKING_LEVELS.has(profileThinking)) {
    return profileThinking
  }
  switch (role) {
    case 'reasoning': return 'high'
    case 'tactical': return 'medium'
    case 'fast': return 'low'
    case 'any': return profileThinking ?? DEFAULT_PROVIDER.thinkingLevel
  }
}

// ---------------------------------------------------------------------------
// Prompt Builders
// ---------------------------------------------------------------------------

export function coordinatorPrompt(input: {
  phase: string
  status: string
  approved: number
  queued: number
  complete: number
  question: string
  capabilityTier?: CapabilityTier
  facts?: number
  confirmedFindings?: number
  pendingFindings?: number
  pendingApprovals?: number
  spentUsd?: number
  budgetUsd?: number
  spentRequests?: number
  budgetRequests?: number | 'unlimited'
  turnsUsed?: number
}): string {
  return JSON.stringify({ task: 'coordinator status', ...input })
}
