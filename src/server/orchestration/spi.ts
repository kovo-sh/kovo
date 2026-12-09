/**
 * W3-A1 — Orchestration service-provider interfaces consumed by W3-B (frontier/planning).
 *
 *  - `StepSource` proposes candidate steps from a read-only `PlannerView`.
 *  - `FrontierPort` previews proposals purely (dedupe, in-flight, closed root-violation edges, caps)
 *    and commits a preview optimistically against an expected frontier revision.
 *
 * Primitive 2 (root-violation edge closure): proposals carry an optional `rootViolationKey`, and
 * `FrontierPort.closeRootViolationEdge` closes an edge once its primary finding is confirmed, so
 * later proposals on the same edge are rejected as `closed_root_edge` instead of re-investigated.
 */
import type {
  AssignmentKind,
  BudgetSnapshot,
  FrontierSnapshot,
  RunPhaseId,
  RunRevision,
} from './state/types.ts'

export {
  createRunScope,
  RunScopeRegistry,
  RunTombstonedError,
} from './scope/run-scope.ts'
export type {
  LateWriteAfterDisposeEvent,
  RunDrainReport,
  RunScope,
  RunScopeOptions,
  TombstoneMode,
} from './scope/run-scope.ts'

// ============================================================================
// Step sources (planning)
// ============================================================================

export interface StepProposal {
  readonly id: string
  /** `StepSource.id` that produced this proposal. */
  readonly sourceId: string
  readonly kind: AssignmentKind
  readonly target: string
  readonly priority: number
  /** Primitive 2 hook: the root-violation edge this step would investigate. */
  readonly rootViolationKey?: string
  readonly metadata?: Readonly<Record<string, unknown>>
}

export interface StepBudget {
  readonly maxProposals: number
  readonly remainingRequests?: number
  readonly remainingUsd?: number
  readonly deadlineMs?: number
}

/** Read-only projection of `RunState` handed to step sources. */
export interface PlannerView {
  readonly runId: string
  readonly phase: RunPhaseId
  readonly revision: RunRevision
  readonly frontier: FrontierSnapshot
  readonly budgets: BudgetSnapshot
  readonly inFlightIds: readonly string[]
  readonly closedRootViolationEdges: readonly string[]
}

export interface StepSource {
  readonly id: string
  propose(view: PlannerView, budget: StepBudget, signal: AbortSignal): Promise<readonly StepProposal[]>
}

// ============================================================================
// Frontier
// ============================================================================

export type FrontierRejectionReason =
  | 'duplicate'
  | 'in_flight'
  | 'closed_root_edge'
  | 'budget_cap'
  | 'stale'
  | (string & {})

export interface FrontierRejection {
  readonly proposalId: string
  readonly reason: FrontierRejectionReason
  readonly rootViolationKey?: string
}

export interface FrontierRootEdgeClosure {
  readonly proposalId: string
  readonly rootViolationKey: string
  readonly reason: string
}

export interface FrontierPreviewCounts {
  readonly proposed: number
  readonly accepted: number
  readonly rejected: number
  readonly closedByRootEdge: number
}

export interface FrontierPreview {
  /** Frontier revision the preview was computed against. */
  readonly revision: number
  readonly accepted: readonly StepProposal[]
  readonly rejected: readonly FrontierRejection[]
  readonly closedByRootEdge: readonly FrontierRootEdgeClosure[]
  readonly counts: FrontierPreviewCounts
}

export interface FrontierCommitResult {
  readonly committed: readonly string[]
  /** `true` when `expectedRevision` no longer matches; nothing is committed in that case. */
  readonly stale: boolean
}

export interface FrontierPort {
  /** Pure preview against confirmed / in-flight / closed root edges + caps. Performs no writes. */
  preview(proposals: readonly StepProposal[]): FrontierPreview
  /** Optimistic commit of a preview; must refuse (stale) if the frontier revision moved. */
  commit(preview: FrontierPreview, expectedRevision: number): FrontierCommitResult
  /** Primitive 2: close a root-violation edge once its primary finding is confirmed. */
  closeRootViolationEdge(edgeKey: string, primaryFindingId: string): void
}
