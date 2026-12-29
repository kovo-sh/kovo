/**
 * Runs repository, layer 8 of the class chain behind `RunsRepository` (`./runs.ts`): run artifacts —
 * threat models — plus the LLM budget gate and worker provisioning.
 */
import { randomUUID } from 'node:crypto'
import { and, desc, eq } from 'drizzle-orm'
import {
  defaultWorkerMaxTurns,
  type Candidate,
  type ThreatModelSummary,
  type WorkerPhase,
} from '../../../domain.ts'
import { redact } from '../../redact.ts'
import * as tables from '../schema.ts'
import { type Assignment, type Run, type ThreatModel } from '../store-session.ts'
import { RunsApprovalPolicyRepository } from './runs-approval-policy.ts'
import type { RunsRepository } from './runs.ts'

export abstract class RunsArtifactsRepository extends RunsApprovalPolicyRepository {
  abstract writeReport(run: Run, partial: boolean): ReturnType<RunsRepository['writeReport']>

  // --- Threat Models, Chain Steps ---

  saveThreatModel(run: Run, entries: ThreatModelSummary[], summary: string): ThreatModel {
    this.assertTenantRun(run.id)
    const row = this.session.db
      .insert(tables.threatModels)
      .values({
        id: randomUUID(),
        runId: run.id,
        scopeRevision: run.scopeRevision,
        goalRevision: run.goalRevision,
        entries,
        summary: redact(summary),
        createdAt: Date.now(),
      })
      .returning()
      .get()
    this.session.event(
      run.id,
      'threat_model.saved',
      `Threat model ranked ${entries.length} approved hosts.`,
      {
        threatModelId: row.id,
        scopeRevision: run.scopeRevision,
        hosts: entries.length,
      },
    )
    return row
  }

  latestThreatModel(runId: string, goalRevision?: number): ThreatModel | null {
    this.assertTenantRun(runId)
    const where =
      goalRevision !== undefined
        ? and(
            eq(tables.threatModels.runId, runId),
            eq(tables.threatModels.goalRevision, goalRevision),
          )
        : eq(tables.threatModels.runId, runId)
    return (
      this.session.db
        .select()
        .from(tables.threatModels)
        .where(where)
        .orderBy(desc(tables.threatModels.createdAt))
        .limit(1)
        .get() ?? null
    )
  }

  checkBudgetExceeded(runId: string): boolean {
    const run = this.run(runId)
    const usdExceeded = run.spentUsd >= run.budgetUsd
    const reqExceeded = run.budgetRequests > 0 && run.spentRequests >= run.budgetRequests
    if (!usdExceeded && !reqExceeded) return false
    this.pauseAtBudget(runId, usdExceeded ? 'usd' : 'requests')
    return true
  }

  /** The run ended because what is left of its USD budget cannot pay for the next model call. */
  pauseAtUsdBudget(runId: string): void {
    this.pauseAtBudget(runId, 'usd')
  }

  private pauseAtBudget(runId: string, limit: 'usd' | 'requests'): void {
    if (this.run(runId).status !== 'running') return
    this.session.transaction(
      () => {
        const current = this.run(runId)
        if (current.status !== 'running') return
        this.setStatus(current, 'budget_paused')
        const { spentUsd, reservedUsd, budgetUsd } = current
        const spent = `$${spentUsd.toFixed(2)} / $${budgetUsd.toFixed(2)}`
        const rest =
          spentUsd >= budgetUsd
            ? '.'
            : `; ${reservedUsd > 0 ? `$${reservedUsd.toFixed(2)} is set aside for calls whose cost is not known, and ` : ''}` +
              'the rest cannot pay for the next model call.'
        const reason =
          limit === 'usd'
            ? `USD spend budget reached (${spent})${rest}`
            : `Broker request budget reached (${current.spentRequests} / ${current.budgetRequests}).`
        this.session.event(
          runId,
          'run.budget_paused',
          `${reason} Raise the budget and click Resume to continue.`,
          {
            limit,
            spentUsd,
            reservedUsd,
            budgetUsd,
            spentRequests: current.spentRequests,
            budgetRequests: current.budgetRequests,
          },
        )
        this.session.message(
          runId,
          current.coordinatorId,
          'kovo',
          `Run paused: ${reason} A partial report has been saved. Raise the budget to resume.`,
        )
        this.writeReport(this.run(runId), true)
      },
      { behavior: 'immediate' },
    )
  }

  makeWorker(
    run: Run,
    phase: WorkerPhase,
    candidate: Candidate | undefined,
    title: string,
    objective: string,
    opts: {
      input?: Assignment
      stepId?: string | null
      maxTurns?: number
      parentFactIds?: string[]
      sourceOrigins?: string[]
    } = {},
  ): Assignment {
    const sourceOrigins = [
      ...new Set([...(candidate ? [candidate.origin] : []), ...(opts.sourceOrigins ?? [])]),
    ]
    const assignment = this.session.db
      .insert(tables.assignments)
      .values({
        id: randomUUID(),
        runId: run.id,
        assetId: candidate?.id ?? null,
        stepId: opts.stepId ?? null,
        inputAssignmentId: opts.input?.id ?? null,
        phase,
        status: 'queued',
        scopeRevision: run.scopeRevision,
        goalRevision: run.goalRevision,
        sessionId: randomUUID(),
        lease: null,
        leaseExpiresAt: null,
        attempt: 0,
        maxTurns: opts.maxTurns ?? run.workerMaxTurns ?? defaultWorkerMaxTurns,
        turnsUsed: 0,
        requestsUsed: 0,
        parentFactIds: [...new Set(opts.parentFactIds ?? [])],
        sourceOrigins,
        title: redact(title),
        objective: redact(objective),
        outcome: null,
        checks: null,
        createdAt: Date.now(),
      })
      .returning()
      .get()
    const target = candidate?.origin ?? (sourceOrigins.join(', ') || 'Supplied project records')
    this.findings.addArtifact(
      run,
      assignment,
      'handoff',
      'assignment.md',
      [
        '# Assignment',
        '',
        objective,
        '',
        'Phase: ' + phase,
        'Target: ' + target,
        ...(opts.stepId ? ['Chain step: ' + opts.stepId] : []),
        ...(opts.input ? ['Input assignment: ' + opts.input.id] : []),
        'Goal: ' + run.goal,
        'Goal revision: ' + run.goalRevision,
        'Scope revision: ' + run.scopeRevision,
      ].join('\n'),
      'assignment',
    )
    return assignment
  }
}
