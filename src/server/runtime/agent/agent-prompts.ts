/**
 * Coordinator-chat prompt (`agentTurn`) plus the shared prompt-contract types (already-confirmed
 * refs, code-audit suspects, persona resource queues).
 *
 * The v5–v8 worker-loop prompts, KOVO_VERIFY_* tool guidance, settlement / early-exit directives
 * and worker tool schemas were deleted with the v5–v8 host worker loop (KILL-DEAD-ENGINE Tier A);
 * the unreachable non-coordinator `agentTurn` scenarios and the offline `derive_evidence` fallback
 * were deleted in BL-R5 stream 4.
 */
import { DEFAULT_PROVIDER } from "../../../domain.ts"
import type { CapabilityTier, RoleAffinity, ThinkingLevel } from "../../../domain.ts"

export interface CodeAuditSuspectData {
  subkind: 'code_audit_suspect'; repo: string; file: string; line: number; routeOrAction: string
  authCheck: string; ownershipCheck: string
  sinkKind: 'api_route' | 'server_action' | 'webhook' | 'db_query' | 'outbound_fetch' | 'redirect' | 'postmessage_iframe' | 'upload_storage' | 'auth_config' | 'other'
  hypothesis: string; recommendedTier: 1 | 2 | 3
}
export interface PersonaResourceQueueItem {
  factId?: string; origin: string; ownerPersona: string; resourceId: string; endpoint: string
  method?: string; testAsPersonas?: readonly string[]; summary?: string
}

/** The coordinator chat is the only live `agentTurn` scenario (orchestration/planner). */
export type AgentScenario = 'coordinator'

/** System instructions for the coordinator chat. */
export const coordinatorInstructions =
  'You are the Kovo coordinator for a scoped defensive security assessment. Summarize approved work, facts, findings, open proof gaps, budget, pending approvals, and next steps concisely (2-4 sentences) using exact supplied counts. Only the operator can approve scope, raise tier, approve Tier 3 probes, or change run state.'

export function defaultThinkingForRole(role: RoleAffinity, profileThinking?: ThinkingLevel): ThinkingLevel {
  if (profileThinking && profileThinking !== DEFAULT_PROVIDER.thinkingLevel) {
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
// Agentic prompt contract (read-only context + batched micro-task guidance)
// ---------------------------------------------------------------------------

export interface AlreadyConfirmedRef {
  origin?: string | null
  method?: string | null
  path: string
  param?: string | null
  cwe?: string | null
  probeClass?: string | null
  findingId?: string | null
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
