/**
 * Authoritative Assignment Claim Owner and `ClaimHandle` (`R3-07`).
 *
 * Consolidates assignment claims, lease duration budgeting (`run-safety-budgets.ts`),
 * idempotent settlement with paired chain-step co-transitions, and `Symbol.dispose` cleanup into
 * one acyclic storage-layer module shared by `RunsRepository` (`repos/runs.ts`) and `Execution`
 * (via the `assignment-claim.ts` facade, which also owns the phase-agnostic orphan reaper).
 */
import { randomUUID } from 'node:crypto'
import { settleOrReport, type SettlementErrorReporter } from '../../run-disposers.ts'
import { resolveAssignmentLeaseBudget, type AssignmentLeaseKind } from '../../run-safety-budgets.ts'
import { err, type Result } from '../../core/fx/result.ts'
import { NoWorker, OnWorker } from '../assignment-machine.ts'
import type { Assignment, ChainStep, Run } from '../store-session.ts'
import type { WorkerNotes } from './runs-state.ts'

/** How a holder lets go of its work. */
const LET_GO = {
  complete: OnWorker.Finish(),
  failed: OnWorker.Fail(),
  canceled: OnWorker.Cancel(),
  queued: OnWorker.PutBack(),
} as const

export interface AssignmentClaimStore {
  worker(assignmentId: string): Assignment
  workerList(runId: string): Assignment[]
  sendWorker(
    assignmentId: string,
    event: OnWorker,
    notes?: WorkerNotes,
  ): Result<Assignment, NoWorker>
  event(runId: string, kind: string, message: string, detail?: Record<string, unknown>): unknown
  transaction<T>(fn: () => T, options?: { behavior?: 'deferred' | 'immediate' | 'exclusive' }): T
  run(runId: string): Run
  listChainSteps(runId: string, goalRevision: number): ChainStep[]
  updateChainStep(stepId: string, state: Partial<ChainStep>): unknown
  refreshReadyChainSteps(runId: string, goalRevision: number): unknown
}

export interface ClaimSettleInput {
  status: keyof typeof LET_GO
  outcome?: string | null
  stepId?: string | null
  stepStatus?: ChainStep['status']
  clearStepWorker?: boolean
  eventKind?: string
  eventMessage?: string
  eventDetail?: Record<string, unknown>
}

export interface ClaimSettleResult {
  readonly settled: boolean
  readonly assignment?: Assignment
  readonly reason?: string
}

export interface ClaimAssignmentInput {
  runId: string
  assignmentId: string
  leaseKind?: AssignmentLeaseKind
  leaseMs?: number
  outcome?: string | null
  approvalParkedAt?: number | null
  afterClaimInTx?: (claimed: Assignment) => void
  registry?: AssignmentClaimRegistry
  reportError?: SettlementErrorReporter
  releaseStatus?: 'failed' | 'queued'
}

export interface ClaimHandle {
  readonly assignment: Assignment
  readonly assignmentId: string
  readonly runId: string
  readonly lease: string
  settle(input: ClaimSettleInput): ClaimSettleResult
  release(): void
  [Symbol.dispose](): void
}

/**
 * In-memory owner registry for live `ClaimHandle` instances.
 * Drives the phase-agnostic reaper so legitimately running workers are never
 * reaped while orphaned `running` DB rows without a live handle are reclaimed.
 */
export class AssignmentClaimRegistry {
  private readonly handles = new Map<string, ClaimHandle>()

  register(handle: ClaimHandle): void {
    this.handles.set(handle.assignmentId, handle)
  }

  unregister(assignmentId: string, lease?: string): boolean {
    const existing = this.handles.get(assignmentId)
    if (!existing) return false
    if (lease !== undefined && existing.lease !== lease) return false
    return this.handles.delete(assignmentId)
  }

  has(assignmentId: string): boolean {
    return this.handles.has(assignmentId)
  }

  activeLeases(): Set<string> {
    const out = new Set<string>()
    for (const handle of this.handles.values()) {
      out.add(handle.lease)
    }
    return out
  }

  disposeRun(runId: string): number {
    let removed = 0
    for (const [id, handle] of [...this.handles.entries()]) {
      if (handle.runId !== runId) continue
      this.handles.delete(id)
      removed += 1
    }
    return removed
  }
}

/** Sends what happened for the one who holds the work. Once another holds it, or nobody, nothing changes. */
export function sendAsHolder(
  store: Pick<AssignmentClaimStore, 'transaction' | 'worker' | 'sendWorker'>,
  held: Pick<Assignment, 'id' | 'lease'>,
  event: OnWorker,
  notes: WorkerNotes,
): Result<Assignment, NoWorker> {
  return store.transaction(
    () =>
      store.worker(held.id).lease === held.lease
        ? store.sendWorker(held.id, event, notes)
        : err(NoWorker.NotHeld),
    { behavior: 'immediate' },
  )
}

/** Paired chain-step co-transition shared by claim settlement and the orphan reaper. */
export function applyPairedStepCoTransition(
  store: AssignmentClaimStore,
  runId: string,
  assignmentId: string,
  stepId: string,
  stepStatus: ChainStep['status'],
  clearStepWorker: boolean,
): void {
  const latestRun = store.run(runId)
  const step = store.listChainSteps(latestRun.id, latestRun.goalRevision).find(s => s.id === stepId)
  if (!step) return
  const ownsStep =
    step.status === 'running'
      ? step.assignedWorkerId === assignmentId
      : !step.assignedWorkerId || step.assignedWorkerId === assignmentId
  if (!ownsStep) return
  store.updateChainStep(step.id, {
    status: stepStatus,
    ...(clearStepWorker ? { assignedWorkerId: null } : {}),
  })
  store.refreshReadyChainSteps(latestRun.id, latestRun.goalRevision)
}

function commitClaimSettlementInTx(
  store: AssignmentClaimStore,
  claimed: Assignment,
  settleInput: ClaimSettleInput,
): ClaimSettleResult {
  const { status, outcome } = settleInput
  const answer = sendAsHolder(
    store,
    claimed,
    LET_GO[status],
    outcome !== undefined ? { outcome } : {},
  )
  if (!answer.ok) return { settled: false, reason: answer.error }
  const assignment = answer.value
  const stepId = settleInput.stepId !== undefined ? settleInput.stepId : assignment.stepId
  if (stepId && settleInput.stepStatus) {
    applyPairedStepCoTransition(
      store,
      claimed.runId,
      claimed.id,
      stepId,
      settleInput.stepStatus,
      settleInput.clearStepWorker ?? settleInput.stepStatus === 'ready',
    )
  }
  if (settleInput.eventKind && settleInput.eventMessage) {
    store.event(claimed.runId, settleInput.eventKind, settleInput.eventMessage, {
      assignmentId: claimed.id,
      ...(settleInput.eventDetail ?? {}),
    })
  }
  return { settled: true, assignment }
}

/**
 * Authoritative assignment claim owner (`R3-07`).
 *
 * Atomically transitions `assignmentId` to `status: 'running'` with a fresh lease token
 * and budgeted `leaseExpiresAt` from `run-safety-budgets.ts`, emits truncation telemetry
 * if the requested lease was clamped, registers the live `ClaimHandle` in `registry`,
 * and provides idempotent `settle()`, `release()`, and `[Symbol.dispose]()`.
 */
export function claimAssignment(
  store: AssignmentClaimStore,
  input: ClaimAssignmentInput,
): ClaimHandle | null {
  const leaseKind = input.leaseKind ?? 'default'
  const leaseBudget = resolveAssignmentLeaseBudget(leaseKind, {
    ...(input.leaseMs !== undefined ? { requestedMs: input.leaseMs } : {}),
  })
  const lease = randomUUID()
  const until = Date.now() + leaseBudget.leaseMs
  const claimed = store.transaction(
    () => {
      const { assignmentId, outcome, approvalParkedAt } = input
      const answer = store.sendWorker(assignmentId, OnWorker.Start({ lease, until }), {
        ...(outcome !== undefined ? { outcome } : {}),
        ...(approvalParkedAt !== undefined ? { approvalParkedAt } : {}),
      })
      if (!answer.ok) return null
      const updated = answer.value
      if (leaseBudget.clamped) {
        store.event(
          input.runId,
          'assignment.lease_clamped',
          `Assignment lease clamped to ${leaseBudget.leaseMs}ms (requested ${leaseBudget.requestedMs}ms, max ${leaseBudget.hardMaxMs}ms).`,
          {
            assignmentId: updated.id,
            leaseKind,
            leaseMs: leaseBudget.leaseMs,
            requestedMs: leaseBudget.requestedMs,
            hardMaxMs: leaseBudget.hardMaxMs,
          },
        )
      }
      input.afterClaimInTx?.(updated)
      return updated
    },
    { behavior: 'immediate' },
  )
  if (!claimed) return null

  let currentAssignment = claimed
  let settled = false
  let released = false
  const reportError =
    input.reportError ??
    ((runId, kind, msg, detail) => {
      store.event(runId, kind, msg, detail)
    })

  const handle: ClaimHandle = {
    get assignment() {
      return currentAssignment
    },
    assignmentId: claimed.id,
    runId: claimed.runId,
    lease,

    settle(settleInput: ClaimSettleInput): ClaimSettleResult {
      if (settled) {
        return { settled: false, reason: 'already_settled' }
      }
      const res = settleOrReport(
        claimed.runId,
        `assignment.settle:${settleInput.status}`,
        () =>
          store.transaction(
            () => {
              const out = commitClaimSettlementInTx(store, claimed, settleInput)
              if (out.settled && out.assignment) currentAssignment = out.assignment
              return out
            },
            { behavior: 'immediate' },
          ),
        reportError,
        { assignmentId: claimed.id, targetStatus: settleInput.status },
      )
      // Finalize the handle only once the outcome is durable: a committed settlement, a clean
      // in-tx refusal (ended already, or held by somebody else), or a classified store race. Unclassified
      // (transient) errors leave the handle live + registered so the owner can retry `settle()`.
      if (res.ok || res.race) {
        settled = true
        released = true
        input.registry?.unregister(claimed.id, lease)
      }
      return res.ok && res.value
        ? res.value
        : { settled: false, reason: res.race ?? res.error ?? 'settlement_failed' }
    },

    release(): void {
      if (released) return
      if (!settled) {
        const status = input.releaseStatus ?? 'failed'
        handle.settle({
          status,
          // Work that is put back has no end to tell.
          ...(status === 'queued'
            ? {}
            : { outcome: 'Assignment claim released without explicit settlement.' }),
          ...(claimed.phase === 'investigation' && claimed.stepId
            ? { stepId: claimed.stepId, stepStatus: 'ready', clearStepWorker: true }
            : {}),
        })
      }
      // Release is final for the owner even if settlement failed: unregister so the orphan
      // reaper (which skips live handles) can reclaim a row the failed settle left `running`.
      released = true
      input.registry?.unregister(claimed.id, lease)
    },

    [Symbol.dispose](): void {
      handle.release()
    },
  }

  input.registry?.register(handle)
  return handle
}
