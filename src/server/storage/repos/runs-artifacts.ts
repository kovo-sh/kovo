/**
 * Runs repository, layer 8 of the class chain behind `RunsRepository` (`./runs.ts`): run artifacts —
 * threat models — plus the LLM budget gate and worker provisioning.
 */
import { randomUUID } from 'node:crypto'
import { and, desc, eq } from 'drizzle-orm'
import {
  defaultWorkerMaxTurns,
  isFixTrial,
  type Candidate,
  type ThreatModelSummary,
  type WorkerPhase,
} from '../../../domain.ts'
import {
  storedSubjectOf,
  type FindingSubject,
  type FixPhase,
} from '../../../shared/worker-subject.ts'
import { hiddenText, hideSecrets } from '../../core/redact/hidden-text.ts'
import { redact } from '../../redact.ts'
import * as tables from '../schema.ts'
import { type Assignment, type Run, type ThreatModel } from '../store-session.ts'
import { RunsApprovalPolicyRepository } from './runs-approval-policy.ts'
import type { RunsRepository } from './runs.ts'

type WorkerOptions = {
  input?: Assignment
  maxTurns?: number
  parentFactIds?: string[]
  sourceOrigins?: string[]
}
type FixCheck = [
  run: Run,
  phase: FixPhase,
  candidate: Candidate | undefined,
  title: string,
  objective: string,
  options: WorkerOptions & { subject: FindingSubject },
]
/** What a new worker is made of. A fix check must name its finding; no other worker can name a subject. */
type NewWorker =
  | FixCheck
  | [
      run: Run,
      phase: Exclude<WorkerPhase, FixPhase>,
      candidate: Candidate | undefined,
      title: string,
      objective: string,
      options?: WorkerOptions,
    ]
const isFixCheck = (args: NewWorker): args is FixCheck => isFixTrial(args[1])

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
      hiddenText`Threat model ranked ${entries.length} approved hosts.`,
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

  /**
   * Whether a limit of the run is reached. The run pauses at it, except that a live session at its USD budget only learns
   * of it (`usd: 'session_ends'`): its main part ends, and what it found is still judged.
   */
  checkBudgetExceeded(runId: string, usd: 'pause' | 'session_ends' = 'pause'): boolean {
    const run = this.run(runId)
    const usdExceeded = run.spentUsd >= run.budgetUsd
    const reqExceeded = run.budgetRequests > 0 && run.spentRequests >= run.budgetRequests
    if (!usdExceeded && !reqExceeded) return false
    if (!usdExceeded || usd === 'pause') this.pauseAtBudget(runId, usdExceeded ? 'usd' : 'requests')
    return true
  }

  private pauseAtBudget(runId: string, limit: 'usd' | 'requests'): void {
    if (this.run(runId).status !== 'running') return
    this.session.transaction(
      () => {
        const current = this.run(runId)
        if (current.status !== 'running') return
        this.setStatus(current, 'budget_paused')
        const { spentUsd, reservedUsd, budgetUsd } = current
        const usd = (amount: number) => hideSecrets(amount.toFixed(2), []) // an amount holds no secret
        const reason =
          limit === 'usd'
            ? hiddenText`USD spend budget reached ($${usd(spentUsd)} / $${usd(budgetUsd)}).`
            : hiddenText`Broker request budget reached (${current.spentRequests} / ${current.budgetRequests}).`
        this.session.event(
          runId,
          'run.budget_paused',
          hiddenText`${reason} Raise the budget and click Resume to continue.`,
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
          hiddenText`Run paused: ${reason} A partial report has been saved. Raise the budget to resume.`,
        )
        this.writeReport(this.run(runId), true)
      },
      { behavior: 'immediate' },
    )
  }

  makeWorker(...args: NewWorker): Assignment {
    const [run, phase, candidate, title, objective, opts = {}] = args
    const subject = isFixCheck(args) ? args[5].subject : null
    const sourceOrigins = [
      ...new Set([...(candidate ? [candidate.origin] : []), ...(opts.sourceOrigins ?? [])]),
    ]
    const assignment = this.session.db
      .insert(tables.assignments)
      .values({
        id: randomUUID(),
        runId: run.id,
        assetId: candidate?.id ?? null,
        stepId: subject && storedSubjectOf(subject),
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
        ...(subject ? ['Finding: ' + subject.findingId] : []),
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
