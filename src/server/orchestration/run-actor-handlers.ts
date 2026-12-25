/**
 * C15 split of `src/server/run-actor.ts` — the per-run Tier 3 approval & park/resume coordinator core:
 * judge + human approval-card waits, approval-blocked assignment termination and orphaned-waiter
 * reconciliation. The concrete `RunTier3ApprovalCoordinator` (`run-actor.ts`) extends this base with
 * settled-worker reconciliation and the single direct approval-row write (`settlePendingApprovalRequest`).
 */
import { toCanonicalOrigin } from '../core/ports/floor-and-load.ts'
import { and, eq } from 'drizzle-orm'
import {
  evaluateTier3Approval,
  type Tier3ApprovalEvaluation,
} from '../boundary/transport/approval-judge.ts'
import { BrokerDenied } from '../boundary/transport/broker.ts'
import type { ExecActiveJob, ExecTier3ApprovalInput } from './exec-exchange.ts'
import type { NamedSecret } from '../redact.ts'
import { findings } from '../storage/schema.ts'
import type { Assignment, Run } from '../store.ts'
import { computeApprovalHeadersDigest } from '../approval-pattern.ts'
import { registerStateChangeGrant } from '../tier3-approval.ts'
import type { Tier3ApprovalCoordinatorHost } from './run-actor-types.ts'
import {
  buildWorkerApprovalRequestFacts,
  resolveAutoApprovalDecidedBy,
} from './run-actor-helpers.ts'
import {
  awaitTier3ApprovalDecision,
  tier3ApprovalKey,
  tier3EvaluationCardFields,
  tier3JudgeFactFields,
  tier3JudgeRunBindings,
  type Tier3ApprovalDecision,
} from './run-actor-approvals.ts'

export abstract class RunTier3ApprovalCoordinatorBase {
  protected readonly host: Tier3ApprovalCoordinatorHost
  /** Assignments currently owned by a live in-memory `waitForHumanTier3Card` coroutine. */
  protected readonly activeWaiters = new Set<string>()

  constructor(host: Tier3ApprovalCoordinatorHost) {
    this.host = host
  }

  async waitForTier3Approval(
    job: ExecActiveJob,
    input: ExecTier3ApprovalInput,
    signal: AbortSignal,
  ): Promise<{ approved: boolean; deniedReason?: string }> {
    const run = this.host.check(job)
    const project = this.host.storage.project(run.projectId)
    if (run.capabilityTier < 3) {
      throw new BrokerDenied('This operation requires Capability Tier 3.')
    }
    if (input.additionalApprovalTargets && input.additionalApprovalTargets.length > 0) {
      return {
        approved: false,
        deniedReason:
          'Distinct batch targets must each be evaluated individually; piggybacking additionalApprovalTargets is forbidden.',
      }
    }

    const origin = toCanonicalOrigin(input.origin)
    if (origin === null)
      return { approved: false, deniedReason: 'The request origin is not an http(s) URL origin.' }
    const facts = buildWorkerApprovalRequestFacts(run, {
      origin,
      method: input.method,
      pathAndQuery: input.pathAndQuery,
      personaHandle: input.personaHandle ?? null,
      bodyPreview: input.bodyPreview ?? null,
      headers: input.headers,
      hasMultipart: input.hasMultipart,
      isRceProof: input.isRceProof,
      isRaceBurst: input.isRaceBurst,
    })
    const evaluation = await evaluateTier3Approval({
      policy: run.approvalPolicy ?? 'auto_review',
      origin,
      method: input.method,
      pathAndQuery: input.pathAndQuery,
      scopeRevision: run.scopeRevision,
      personaHandle: input.personaHandle ?? null,
      rationale: input.rationale,
      bodyPreview: input.bodyPreview ?? null,
      headers: input.headers,
      isRceProof: input.isRceProof,
      isRaceBurst: input.isRaceBurst,
      ...tier3JudgeFactFields(facts),
      ...tier3JudgeRunBindings(this.host.storage, run, project.environment),
      signal,
      secrets: input.secrets,
    })

    const registerGrant = (approvalId?: string) =>
      registerStateChangeGrant(
        this.host.stateChangeApprovals,
        this.host.burstApprovalInstances,
        run,
        {
          origin: input.origin,
          method: input.method,
          pathAndQuery: input.pathAndQuery,
          personaHandle: input.personaHandle ?? null,
          bodyHash: input.bodyHash,
          bodyPreview: input.bodyPreview ?? null,
          ...(input.headers !== undefined ? { headers: input.headers } : {}),
          headersDigest: computeApprovalHeadersDigest(input.headers),
          hasMultipart: facts.hasMultipart,
          multipartKind: facts.multipartKind,
          hasCompressedBody: facts.hasCompressedBody,
          hasMethodOverride: facts.hasMethodOverride,
          isRaceBurst: input.isRaceBurst,
          isRceProof: input.isRceProof,
          assignmentId: job.assignment.id,
          ...(approvalId ? { approvalId } : {}),
          instances: input.approvalInstances,
        },
      )

    if (evaluation.decision === 'approve' || evaluation.decision === 'deny') {
      const approved = evaluation.decision === 'approve'
      this.host.storage.recordAutoApprovalDecision(run, job.assignment, {
        origin: input.origin,
        method: input.method,
        pathAndQuery: input.pathAndQuery,
        personaHandle: input.personaHandle,
        rationale: input.rationale,
        requestPreview: input.requestPreview,
        ...tier3EvaluationCardFields(evaluation, facts.hostFloor),
        secrets: input.secrets,
        decision: approved ? 'approved' : 'denied',
        decidedBy: resolveAutoApprovalDecidedBy(evaluation),
      })
      if (!approved) return { approved: false, deniedReason: evaluation.reason }
      registerGrant()
      return { approved: true }
    }

    const human = await this.waitForHumanTier3Card(
      job,
      run,
      {
        origin: input.origin,
        method: input.method,
        pathAndQuery: input.pathAndQuery,
        personaHandle: input.personaHandle ?? null,
        rationale: input.rationale,
        requestPreview: input.requestPreview,
        bodyPreview: input.bodyPreview ?? null,
        isRceProof: input.isRceProof,
        isRaceBurst: input.isRaceBurst,
        ...tier3EvaluationCardFields(evaluation, facts.hostFloor),
        secrets: input.secrets,
      },
      signal,
    )
    if (!human.approved) {
      return {
        approved: false,
        ...(human.deniedReason ? { deniedReason: human.deniedReason } : {}),
      }
    }
    registerGrant(human.approvalId)
    return { approved: true }
  }

  private async waitForHumanTier3Card(
    job: ExecActiveJob,
    run: Run,
    input: {
      origin: string
      method: string
      pathAndQuery: string
      personaHandle?: string | null
      rationale: string
      requestPreview: string
      bodyPreview?: string | null
      isRceProof?: boolean
      isRaceBurst?: boolean
      riskLevel: Awaited<ReturnType<typeof evaluateTier3Approval>>['riskLevel']
      policyNote: string
      originalJudgeDecision?: Tier3ApprovalEvaluation['originalJudgeDecision'] | null
      originalRiskLevel?: Tier3ApprovalEvaluation['originalRiskLevel']
      hostFloor?: Tier3ApprovalEvaluation['hostFloor'] | null
      failSafeReason?: Tier3ApprovalEvaluation['failSafeReason'] | null
      secrets: readonly NamedSecret[]
    },
    signal: AbortSignal,
  ): Promise<{ approved: boolean; approvalId?: string; deniedReason?: string }> {
    const approvalKey = tier3ApprovalKey(run, input)
    if (this.host.pendingTier3ApprovalKeys.has(approvalKey)) {
      return {
        approved: false,
        deniedReason:
          'An identical Tier 3 probe is already awaiting operator approval; duplicate parallel trial suppressed.',
      }
    }
    this.host.pendingTier3ApprovalKeys.add(approvalKey)
    this.activeWaiters.add(job.assignment.id)

    let decision: Tier3ApprovalDecision
    let postedApprovalId: string | undefined
    try {
      try {
        const req = this.host.storage.createApprovalRequest(run, job.assignment, {
          origin: input.origin,
          method: input.method,
          pathAndQuery: input.pathAndQuery,
          personaHandle: input.personaHandle ?? undefined,
          rationale: input.rationale,
          requestPreview: input.requestPreview,
          riskLevel: input.riskLevel,
          policyNote: input.policyNote,
          originalJudgeDecision: input.originalJudgeDecision ?? null,
          originalRiskLevel: input.originalRiskLevel ?? null,
          hostFloor: input.hostFloor ?? null,
          failSafeReason: input.failSafeReason ?? null,
          secrets: input.secrets,
        })
        postedApprovalId = req.id
        this.host.postApprovalCard(
          run,
          {
            approvalId: req.id,
            origin: input.origin,
            method: input.method,
            pathAndQuery: input.pathAndQuery,
            rationale: input.rationale,
          },
          input.secrets,
        )

        try {
          const parked = this.host.storage.parkWorkerForApproval(run, job.assignment.id)
          if (parked) job.assignment = parked
          this.host.active.delete(job.assignment.id)
          this.host.scheduleWake()
        } catch {
          /* an already-parked or terminal worker keeps its state */
        }

        decision = await awaitTier3ApprovalDecision(this.host, run.id, req.id, signal, () =>
          this.settlePendingApprovalRequest(req.id, 'expired', Date.now()),
        )
      } catch (err) {
        // R2-H-18 / H-28b: On waiter abort (e.g., session wall-clock rotation, stop, kill switch),
        // cancel the still-pending approval card and unpark/terminate the worker so it can never wedge.
        if (postedApprovalId) {
          try {
            this.settlePendingApprovalRequest(postedApprovalId, 'canceled', Date.now())
          } catch {
            /* approval row or store may already be gone */
          }
          try {
            this.host.postApprovalResolution(
              run,
              {
                approvalId: postedApprovalId,
                decision: 'canceled',
                origin: input.origin,
                method: input.method,
                pathAndQuery: input.pathAndQuery,
              },
              input.secrets,
            )
          } catch {
            /* best-effort board resolution */
          }
        }
        this.terminateApprovalBlockedAssignment(run.id, job.assignment.id, 'canceled')
        throw err
      } finally {
        this.host.pendingTier3ApprovalKeys.delete(approvalKey)
      }

      if (postedApprovalId) {
        this.host.postApprovalResolution(
          run,
          {
            approvalId: postedApprovalId,
            decision,
            origin: input.origin,
            method: input.method,
            pathAndQuery: input.pathAndQuery,
          },
          input.secrets,
        )
      }
      if (decision === 'approved') {
        if (signal.aborted || job.controller.signal.aborted) {
          this.terminateApprovalBlockedAssignment(run.id, job.assignment.id, 'canceled')
          return {
            approved: false,
            deniedReason: 'Session aborted before approval could resume worker.',
          }
        }
        let currentWorker: Assignment | undefined
        try {
          currentWorker = this.host.storage.worker(job.assignment.id)
        } catch {
          currentWorker = undefined
        }
        if (!currentWorker || ['complete', 'failed', 'canceled'].includes(currentWorker.status)) {
          this.host.active.delete(job.assignment.id)
          return { approved: false, deniedReason: 'Assignment already terminated before approval.' }
        }
        try {
          const resumed = this.host.storage.resumeParkedWorker(
            this.host.storage.run(run.id),
            job.assignment.id,
          )
          job.assignment = resumed
          this.host.active.set(resumed.id, job)
          this.host.scheduleWake()
        } catch {
          if (this.host.authorize(job)) {
            try {
              this.host.storage.updateWorker(job.assignment.id, {
                status: 'running',
                approvalParkedAt: null,
              })
            } catch {
              /* ignore */
            }
          }
        }
        return { approved: true, approvalId: postedApprovalId }
      }
      this.terminateApprovalBlockedAssignment(run.id, job.assignment.id, decision)
      return { approved: false }
    } finally {
      this.activeWaiters.delete(job.assignment.id)
    }
  }

  terminateApprovalBlockedAssignment(
    runId: string,
    assignmentId: string,
    decision: 'denied' | 'expired' | 'canceled',
  ): void {
    try {
      this.host.storage.transaction(
        () => {
          const current = this.host.storage.worker(assignmentId)
          if (
            current.status !== 'complete' &&
            current.status !== 'canceled' &&
            current.status !== 'failed'
          ) {
            this.host.storage.updateWorker(assignmentId, {
              status: 'failed',
              approvalParkedAt: null,
              lease: null,
              leaseExpiresAt: null,
              outcome: `Tier 3 approval ${decision}.`,
            })
          }
          if (current.phase === 'investigation' && current.stepId) {
            const latestRun = this.host.storage.run(runId)
            const step = this.host.storage
              .listChainSteps(latestRun.id, latestRun.goalRevision)
              .find(s => s.id === current.stepId)
            // H-28e ownership guard: never overwrite a step reassigned to a replacement worker.
            const ownsStep = step
              ? step.status === 'running'
                ? step.assignedWorkerId === assignmentId
                : !step.assignedWorkerId || step.assignedWorkerId === assignmentId
              : false
            if (step && ownsStep && ['pending', 'ready', 'running'].includes(step.status)) {
              this.host.storage.updateChainStep(step.id, {
                status: 'canceled',
                assignedWorkerId: assignmentId,
              })
              this.host.storage.refreshReadyChainSteps(latestRun.id, latestRun.goalRevision)
            }
          } else if (current.phase === 'verification' && current.stepId) {
            // H-28d: durably mark pending verification findings inconclusive when approval is denied/expired/canceled.
            const latestRun = this.host.storage.run(runId)
            const rows = this.host.storage.db
              .select()
              .from(findings)
              .where(
                and(
                  eq(findings.runId, runId),
                  eq(findings.goalRevision, current.goalRevision),
                  eq(findings.replaySpecId, current.stepId),
                ),
              )
              .all()
            for (const row of rows) {
              if (row.finding.status !== 'pending') continue
              this.host.storage.updateProposedFinding(latestRun, row.id, {
                replaySpecId: current.stepId,
                verificationTier: null,
                finding: {
                  status: 'inconclusive',
                  verificationTier: undefined,
                  reason: `Tier 3 approval ${decision}.`,
                  confidence: 'low',
                },
              })
            }
          }
        },
        { behavior: 'immediate' },
      )
    } catch {
      /* worker or run may already be terminal or removed */
    }
    this.host.active.delete(assignmentId)
    this.host.scheduleWake()
  }

  protected reconcileApprovedOrOrphanedWaiter(
    runId: string,
    worker: Assignment,
    reason: string,
  ): void {
    try {
      this.host.storage.transaction(
        () => {
          const current = this.host.storage.worker(worker.id)
          if (current.status !== 'waiting_approval') return
          if (current.phase === 'verification' || current.phase === 'retest') {
            this.host.storage.updateWorker(current.id, {
              status: 'queued',
              approvalParkedAt: null,
              lease: null,
              leaseExpiresAt: null,
              outcome: null,
            })
            return
          }
          this.host.storage.updateWorker(current.id, {
            status: 'canceled',
            approvalParkedAt: null,
            lease: null,
            leaseExpiresAt: null,
            outcome: `Reconciled parked worker (${reason}).`,
          })
          if (current.phase === 'investigation' && current.stepId) {
            const latestRun = this.host.storage.run(runId)
            const step = this.host.storage
              .listChainSteps(latestRun.id, latestRun.goalRevision)
              .find(s => s.id === current.stepId)
            if (step && step.status === 'running' && step.assignedWorkerId === current.id) {
              this.host.storage.updateChainStep(step.id, {
                status: 'ready',
                assignedWorkerId: null,
              })
              this.host.storage.refreshReadyChainSteps(latestRun.id, latestRun.goalRevision)
            }
          }
        },
        { behavior: 'immediate' },
      )
    } catch {
      /* worker or run may already be terminal or removed */
    }
    this.host.active.delete(worker.id)
    this.host.scheduleWake()
  }

  /**
   * Settles a still-`pending` approval row as `expired` / `canceled` (a no-op once decided). The concrete
   * `RunTier3ApprovalCoordinator` (`run-actor.ts`) owns this single direct approval-row write.
   */
  protected abstract settlePendingApprovalRequest(
    approvalId: string,
    status: 'expired' | 'canceled',
    decidedAt: number,
  ): void
}
