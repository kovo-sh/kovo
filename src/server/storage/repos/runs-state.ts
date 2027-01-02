/**
 * Runs repository, layer 2 of the class chain behind `RunsRepository` (`./runs.ts`): scope-policy
 * derivation, events, run activity, cascade-aware `deleteRun`, assignment/worker state, LLM spend,
 * inventory recording, and run tenant binding.
 */
import { and, asc, desc, eq, gt, inArray, sql } from 'drizzle-orm'
import { isLabProject, type Candidate } from '../../../domain.ts'
import { NO_LOSSES, type AttemptEnd } from '../../../shared/unfinished-checks.ts'
import { assertNever, deriveRunActivity, type RunActivity } from '../../run-status.ts'
import { err, isErr, ok, unwrapOrThrow, type Result } from '../../core/fx/result.ts'
import type { LlmCostShare, LlmReservation } from '../../core/ports/llm-spend.ts'
import { RunNotFoundError } from '../../core/ports/oob-drain.ts'
import { own } from '../../interlock/owner.ts'
import {
  Job,
  loadWorker,
  type NoWorker,
  type OnWorker,
  saveWorker,
  worker,
  Worker,
  workerStatusOf,
} from '../assignment-machine.ts'
import { hiddenText, hideSecrets } from '../../core/redact/hidden-text.ts'
import * as tables from '../schema.ts'
import { provenanceOriginsFor, type ScopePolicy } from '../../core/scope/policy.ts'
import {
  TenantIsolationError,
  filesOfRun,
  normalizeTenantId,
  removeBlobFiles,
  type Assignment,
  type Run,
  type RunMissing,
} from '../store-session.ts'
import type { WorkerChanges } from './lifecycle-persistence.ts'
import { RunsLifecycleRepository } from './runs-lifecycle.ts'

/** The run belongs to `owner`, and the session serves `tenantId` alone. */
interface RunOfOtherTenant {
  readonly kind: 'run_of_other_tenant'
  readonly tenantId: string
  readonly owner: string
}

/** In-transaction delete precondition: throws to abort (roll back) the delete. */
export type RunDeletePrecondition = (live: {
  readonly status: Run['status']
  readonly runningAssignments: number
}) => void

/** Everything of a worker but its state. */
export type WorkerNotes = Omit<Partial<Assignment>, 'phase' | 'status' | 'lease' | 'leaseExpiresAt'>

export abstract class RunsStateRepository extends RunsLifecycleRepository {
  protected approvedOriginsFor(run: Run): Set<string> {
    const approved = new Set(run.approved)
    return new Set(
      run.candidates
        .filter(candidate => approved.has(candidate.id))
        .map(candidate => candidate.origin),
    )
  }

  /**
   * v6 three-tier scope for a run. `targetOrigins` remains the legacy approved-candidate allowlist
   * (so every pre-v6 database upgrades without data loss); `authOrigins`/`assetOrigins` are
   * additive benign-infrastructure tiers.
   */
  scopePolicy(runOrId: Run | string): ScopePolicy {
    const run = typeof runOrId === 'string' ? this.run(runOrId) : runOrId
    return {
      mode: 'ephemeral_lab',
      // A project that is no lab is an older draft: it may be read, and nothing of it is ever in scope of a request.
      targetOrigins: isLabProject(this.projects.project(run.projectId))
        ? [...this.approvedOriginsFor(run)]
        : [],
      authOrigins: [...(run.authOrigins ?? [])],
      assetOrigins: [...(run.assetOrigins ?? [])],
      runId: run.id,
    }
  }

  /** Target + benign auth/asset origins, used for provenance and revocation decisions. */
  protected provenanceOriginsFor(run: Run): Set<string> {
    return provenanceOriginsFor(this.scopePolicy(run))
  }

  eventsAfter(runId: string, after: number, limit = 1000) {
    this.assertTenantRun(runId)
    return this.session.db
      .select({
        id: tables.events.id,
        kind: tables.events.kind,
        message: tables.events.message,
        detail: tables.events.detail,
        createdAt: tables.events.createdAt,
      })
      .from(tables.events)
      .where(
        and(
          eq(tables.events.workspaceId, this.session.workspace.id),
          eq(tables.events.runId, runId),
          gt(tables.events.id, after),
        ),
      )
      .orderBy(asc(tables.events.id))
      .limit(limit)
      .all()
  }

  /** Every event of the given kinds, oldest first. */
  eventsOfKinds(runId: string, kinds: readonly string[]) {
    this.assertTenantRun(runId)
    return this.session.db
      .select({ kind: tables.events.kind, detail: tables.events.detail })
      .from(tables.events)
      .where(
        and(
          eq(tables.events.workspaceId, this.session.workspace.id),
          eq(tables.events.runId, runId),
          inArray(tables.events.kind, [...kinds]),
        ),
      )
      .orderBy(asc(tables.events.id))
      .all()
  }

  /** Canonical derived RunActivity for a run (separates live work from parked approvals). */
  runActivity(runId: string): RunActivity {
    const run = this.session.db
      .select({ id: tables.runs.id, status: tables.runs.status })
      .from(tables.runs)
      .where(and(eq(tables.runs.id, runId), eq(tables.runs.workspaceId, this.session.workspace.id)))
      .get()
    if (!run) return deriveRunActivity({ status: 'stopped' })
    if (this.session.tenantId) {
      const owner = this.session.effectiveRunTenant(runId) ?? 'default'
      if (owner !== this.session.tenantId)
        throw new TenantIsolationError(this.session.tenantId, owner, runId)
    }
    const row = this.session.client
      .prepare(`
      SELECT
        (SELECT count(*) FROM assignments WHERE run_id = ? AND status = 'running') AS runningAssignments,
        (SELECT count(*) FROM assignments WHERE run_id = ? AND status = 'waiting_approval') AS parkedApprovals,
        (SELECT count(*) FROM lab_containers WHERE run_id = ? AND status = 'running') AS runningLabContainers
    `)
      .get(runId, runId, runId) as
      | {
          runningAssignments?: number
          parkedApprovals?: number
          runningLabContainers?: number
        }
      | undefined
    return deriveRunActivity({
      status: run.status,
      runningAssignments: Number(row?.runningAssignments ?? 0),
      parkedApprovalAssignments: Number(row?.parkedApprovals ?? 0),
      runningLabContainers: Number(row?.runningLabContainers ?? 0),
    })
  }

  /** True when the run has actively executing work (excludes parked approvals on paused runs). */
  isRunActive(runId: string): boolean {
    return this.runActivity(runId).hasLiveWork
  }

  /**
   * Delete a single run and all of its child rows atomically in one SQLite transaction,
   * then remove on-disk run artifacts and worker session files. `leftOnDisk`: the paths that could not be removed; the storage
   * upkeep tries them again.
   */
  deleteRun(
    runId: string,
    inTxPrecondition: RunDeletePrecondition | null = null,
  ): { deleted: boolean; projectId: string; runId: string; leftOnDisk: string[] } {
    this.session.flushNow()
    const committed = this.session.transaction(
      () => {
        const existing = this.session.db
          .select({
            id: tables.runs.id,
            projectId: tables.runs.projectId,
            status: tables.runs.status,
          })
          .from(tables.runs)
          .where(
            and(eq(tables.runs.id, runId), eq(tables.runs.workspaceId, this.session.workspace.id)),
          )
          .get()
        if (!existing) return null
        if (this.session.tenantId) {
          const owner = this.session.effectiveRunTenant(runId) ?? 'default'
          if (owner !== this.session.tenantId) {
            throw new TenantIsolationError(this.session.tenantId, owner, runId)
          }
        }
        if (inTxPrecondition) {
          // Re-read live state under the IMMEDIATE write lock so a concurrent resume/claim that
          // reactivated the run during the caller's dispose wait aborts the delete (rollback).
          const live = this.session.client
            .prepare(
              `SELECT count(*) AS n FROM assignments WHERE run_id = ? AND status = 'running'`,
            )
            .get(runId) as { n?: number } | undefined
          inTxPrecondition({ status: existing.status, runningAssignments: Number(live?.n ?? 0) })
        }
        const { sessionIds, flatArtifactIds, tenantBlobFiles } =
          this.session.deleteRunRowsInTx(runId)
        const files = filesOfRun(this.session.directory, runId, sessionIds, flatArtifactIds)
        this.session.filesToRemove.add(files)
        this.session.event(
          null,
          'run.deleted',
          hiddenText`Deleted run ${hideSecrets(runId, [])}.`,
          {
            projectId: existing.projectId,
            runId,
          },
        )
        return { projectId: existing.projectId, files, tenantBlobFiles }
      },
      { behavior: 'immediate' },
    )
    if (!committed) return { deleted: false, projectId: '', runId, leftOnDisk: [] }
    this.session.forgetFilesToForce(runId)
    const leftOnDisk = [
      ...this.session.filesToRemove.remove(committed.files),
      ...removeBlobFiles(committed.tenantBlobFiles),
    ]
    return { deleted: true, projectId: committed.projectId, runId, leftOnDisk }
  }

  workerList(runId: string) {
    this.assertTenantRun(runId)
    return this.runLists.assignments().all({ runId })
  }

  runnable() {
    const rows = this.runLists
      .runningRuns()
      .all({ workspaceId: this.session.workspace.id })
      .map(row => ({ ...row, allowWebSearch: row.allowWebSearch ?? true }))
    if (!this.session.tenantId) return rows
    return rows.filter(
      row => (this.session.effectiveRunTenant(row.id) ?? 'default') === this.session.tenantId,
    )
  }

  runsWithPendingRetests() {
    const queuedRetests = this.session.db
      .select({ runId: tables.assignments.runId })
      .from(tables.assignments)
      .where(and(eq(tables.assignments.phase, 'retest'), eq(tables.assignments.status, 'queued')))
      .all()
    const ids = [...new Set(queuedRetests.map(r => r.runId))]
    if (!ids.length) return []
    const rows = this.session.db
      .select()
      .from(tables.runs)
      .where(
        and(eq(tables.runs.workspaceId, this.session.workspace.id), inArray(tables.runs.id, ids)),
      )
      .all()
      .map(row => ({ ...row, allowWebSearch: row.allowWebSearch ?? true }))
    if (!this.session.tenantId) return rows
    return rows.filter(
      row => (this.session.effectiveRunTenant(row.id) ?? 'default') === this.session.tenantId,
    )
  }

  /** The assignment, for a caller that has an answer for a missing one. */
  findWorker(
    workerId: string,
  ): Result<Assignment, { readonly kind: 'assignment_not_found' } | RunMissing> {
    const assignment = this.session.db
      .select()
      .from(tables.assignments)
      .where(eq(tables.assignments.id, workerId))
      .get()
    if (!assignment) return err({ kind: 'assignment_not_found' })
    const run = this.session.findRun(assignment.runId)
    return isErr(run) ? run : ok(assignment)
  }

  /** The assignment, for a caller that needs it: a missing one is thrown. */
  worker(workerId: string): Assignment {
    return unwrapOrThrow(this.findWorker(workerId), missing =>
      missing.kind === 'run_not_found'
        ? new RunNotFoundError()
        : new Error('Assignment not found.'),
    )
  }

  // --- Budget & Spend Tracking ---

  /**
   * Whether the budget still stops the run: a limit is reached, or the run was paused because what was left could not pay
   * for its next model call and the USD budget was not raised since.
   */
  budgetStillExceeded(run: Run): boolean {
    if (run.spentUsd >= run.budgetUsd) return true
    if (run.budgetRequests > 0 && run.spentRequests >= run.budgetRequests) return true
    if (run.status !== 'budget_paused') return false
    const paused = this.session.db
      .select({ detail: tables.events.detail })
      .from(tables.events)
      .where(and(eq(tables.events.runId, run.id), eq(tables.events.kind, 'run.budget_paused')))
      .orderBy(desc(tables.events.id))
      .limit(1)
      .get()
    const detail = paused?.detail as { limit?: unknown; budgetUsd?: unknown } | null | undefined
    return detail?.limit === 'usd' && run.budgetUsd <= Number(detail.budgetUsd)
  }

  /**
   * Set `usd` aside for one model call, in one statement: `spent + reserved` never passes the budget less `keepUsd`, the
   * money this caller must leave for others.
   */
  reserveLlmSpend(runId: string, usd: number, keepUsd = 0): LlmReservation {
    const { spentUsd, reservedUsd, budgetUsd } = tables.runs
    const reserved = this.session.db
      .update(tables.runs)
      .set({ reservedUsd: sql`${reservedUsd} + ${usd}` })
      .where(
        and(
          eq(tables.runs.id, runId),
          sql`${spentUsd} + ${reservedUsd} + ${usd} + ${keepUsd} <= ${budgetUsd}`,
        ),
      )
      .returning({ id: tables.runs.id })
      .get()
    if (reserved) return { kind: 'reserved' }
    const run = this.run(runId)
    return {
      kind: 'over_budget',
      spentUsd: run.spentUsd,
      reservedUsd: run.reservedUsd,
      budgetUsd: run.budgetUsd,
    }
  }

  /** Charge the run; `releaseUsd` of what was set aside goes back in the same write. `judgingUsd` is part of `usd`. */
  recordLlmSpend(
    runId: string,
    delta: {
      usd?: number
      judgingUsd?: number
      tokens?: number
      turns?: number
      releaseUsd?: number
      /** `usd` by who served it; stored with the charge, or not at all. */
      shares?: readonly LlmCostShare[]
    },
  ) {
    const usd = Math.max(0, delta.usd ?? 0)
    const judgingUsd = Math.max(0, delta.judgingUsd ?? 0)
    const releaseUsd = Math.max(0, delta.releaseUsd ?? 0)
    const tokens = Math.max(0, Math.round(delta.tokens ?? 0))
    const turns = Math.max(0, Math.round(delta.turns ?? 0))
    const charge = this.session.db
      .update(tables.runs)
      .set({
        spentUsd: sql`${tables.runs.spentUsd} + ${usd}`,
        judgingUsd: sql`${tables.runs.judgingUsd} + ${judgingUsd}`,
        reservedUsd: sql`max(0, ${tables.runs.reservedUsd} - ${releaseUsd})`,
        spentTokens: sql`${tables.runs.spentTokens} + ${tokens}`,
        turnsUsed: sql`${tables.runs.turnsUsed} + ${turns}`,
      })
      .where(eq(tables.runs.id, runId))
      .returning()
    const shares = delta.shares ?? []
    if (shares.length === 0) return charge.get()
    return this.session.transaction(
      () => {
        const run = charge.get()
        if (run) for (const share of shares) this.addCostShare(runId, share)
        return run
      },
      { behavior: 'immediate' },
    )
  }

  private addCostShare(runId: string, share: LlmCostShare): void {
    const costs = tables.runLlmCosts
    const { calls, cachedInputTokens, costSource, usd } = share
    const upstreamProvider = share.upstreamProvider ?? ''
    this.session.db
      .insert(costs)
      .values({ runId, upstreamProvider, costSource, calls, cachedInputTokens, costUsd: usd })
      .onConflictDoUpdate({
        target: [costs.runId, costs.upstreamProvider, costs.costSource],
        set: {
          calls: sql`${costs.calls} + ${calls}`,
          cachedInputTokens: sql`${costs.cachedInputTokens} + ${cachedInputTokens}`,
          costUsd: sql`${costs.costUsd} + ${usd}`,
        },
      })
      .run()
    // A share that took calls out may have left none.
    if (calls <= 0)
      this.session.db
        .delete(costs)
        .where(and(eq(costs.runId, runId), sql`${costs.calls} <= 0`))
        .run()
  }

  /** Adds one proof attempt that ended to the run's count; a fair try ends the row of losses. A run of an older version is not counted: its start is unknown. */
  recordProofAttempt(runId: string, end: AttemptEnd): void {
    const column = tables.runs.proofAttempts
    const plus = (name: string) => sql`${`$.${name}`}, json_extract(${column}, ${`$.${name}`}) + 1`
    const ended =
      end === 'fairTry'
        ? [sql`'$.atEnd', json(${JSON.stringify(NO_LOSSES)})`]
        : [plus(end), plus(`atEnd.${end}`)]
    const counts = sql.join([plus('checks'), ...ended], sql`, `)
    this.session.db
      .update(tables.runs)
      .set({ proofAttempts: sql`json_set(${column}, ${counts})` })
      .where(and(eq(tables.runs.id, runId), sql`json_extract(${column}, '$.kind') = 'counted'`))
      .run()
  }

  /** Everything of a run but its state: `status`, `phase` and what it lost change through `send` only. */
  updateRun(runId: string, state: Omit<Partial<Run>, 'status' | 'phase' | 'unfinishedChecks'>) {
    this.assertTenantRun(runId)
    const updated = this.session.db
      .update(tables.runs)
      .set(state)
      .where(and(eq(tables.runs.id, runId), eq(tables.runs.workspaceId, this.session.workspace.id)))
      .returning()
      .get()
    if (!updated) throw new RunNotFoundError()
    return updated
  }

  /** The one writer of a worker's job, status and lease. */
  private readonly workers = own(worker, {
    store: this.session,
    table: 'assignments',
    columns: ['phase', 'status', 'lease', 'lease_expires_at'],
    save: saveWorker,
    load: loadWorker,
    born: [
      Worker.Queued({ job: Job.discovery }),
      Worker.Queued({ job: Job.threat_model }),
      Worker.Queued({ job: Job.investigation }),
      Worker.Queued({ job: Job.verification }),
      Worker.Queued({ job: Job.retest }),
      Worker.Queued({ job: Job.patch_trial }),
    ],
    deletable: ['Queued', 'Running', 'Paused', 'Waiting', 'Complete', 'Failed', 'Canceled'],
    together: () => {},
  })

  /** Tells a worker what happened. `notes` are stored with it, and only if that was possible. */
  sendWorker(
    assignmentId: string,
    event: OnWorker,
    notes: WorkerNotes = {},
  ): Result<Assignment, NoWorker> {
    return this.session.transaction(
      () => {
        this.worker(assignmentId)
        const answer = this.workers.send(assignmentId, event)
        if (!answer.ok) return answer
        if (Object.keys(notes).length > 0) this.updateWorker(assignmentId, notes)
        return ok(this.worker(assignmentId))
      },
      { behavior: 'immediate' },
    )
  }

  /** Tells every worker of the run that is not over; one that ends by it gets `outcome`, unless it has its own. */
  protected sendWorkers(runId: string, event: OnWorker, outcome: string): WorkerChanges {
    const live = this.session.client
      .prepare(
        `SELECT id, status FROM assignments
         WHERE run_id = ? AND status IN ('queued', 'running', 'paused', 'waiting_approval')`,
      )
      .all(runId)
    const end = this.session.client.prepare(
      `UPDATE assignments SET outcome = coalesce(nullif(outcome, ''), ?), approval_parked_at = NULL
       WHERE id = ?`,
    )
    const changes = { queued: 0, canceled: 0 }
    for (const row of live) {
      const id = String(row['id'])
      const answer = this.workers.send(id, event)
      if (!answer.ok) throw new Error(answer.error)
      const status = workerStatusOf(answer.value)
      if (status === row['status']) continue
      if (status === 'queued') changes.queued += 1
      if (status !== 'canceled') continue
      changes.canceled += 1
      end.run(outcome, id)
    }
    return changes
  }

  /** Everything of a worker but its state, which changes through `sendWorker` only. */
  updateWorker(assignmentId: string, notes: WorkerNotes): Assignment {
    this.worker(assignmentId)
    return this.session.db
      .update(tables.assignments)
      .set(notes)
      .where(eq(tables.assignments.id, assignmentId))
      .returning()
      .all()[0]!
  }

  protected recordInventory(
    run: Run,
    worker: Assignment,
    title: string,
    assets: readonly Candidate[],
  ) {
    const records = assets.map(({ origin, thirdParty, source }) => ({ origin, thirdParty, source }))
    return this.findings.addArtifact(
      run,
      worker,
      'inventory',
      title,
      JSON.stringify(records, null, 2),
    )
  }

  updateRunPhase0Completed(runId: string, ts = Date.now()): Run {
    const updated = this.updateRun(runId, { phase0CompletedAt: ts })
    this.session.event(
      runId,
      'phase0.completed',
      'Phase-0 deterministic surface mapping completed.',
      {
        phase0CompletedAt: ts,
      },
    )
    return updated
  }

  // --- v7 M4: Per-tenant isolation and append-only audit log ---

  /** Assign a specific run to a tenant namespace atomically. */
  setRunTenant(runId: string, tenantId: string): void {
    const normalized = normalizeTenantId(tenantId)
    if (this.session.tenantId && normalized !== this.session.tenantId) {
      throw new TenantIsolationError(this.session.tenantId, normalized, runId)
    }
    this.session.transaction(
      () => {
        this.run(runId)
        this.session.client
          .prepare('UPDATE runs SET tenant_id = ? WHERE id = ? AND workspace_id = ?')
          .run(normalized, runId, this.session.workspace.id)
      },
      { behavior: 'immediate' },
    )
  }

  /** A run's effective tenant (its parent project's if unset), or why this session may not have it. */
  findRunTenant(runId: string): Result<string, RunMissing | RunOfOtherTenant> {
    const row = this.session.client
      .prepare(
        `SELECT r.tenant_id AS run_tenant, p.tenant_id AS project_tenant
       FROM runs r
       LEFT JOIN projects p ON p.id = r.project_id
       WHERE r.id = ? AND r.workspace_id = ?`,
      )
      .get(runId, this.session.workspace.id) as
      | { run_tenant: string | null; project_tenant: string | null }
      | undefined
    if (!row) return err({ kind: 'run_not_found' })
    const owner =
      row.run_tenant && row.run_tenant !== 'default'
        ? row.run_tenant
        : row.project_tenant && row.project_tenant !== 'default'
          ? row.project_tenant
          : row.run_tenant || 'default'
    const { tenantId } = this.session
    return tenantId && owner !== tenantId
      ? err({ kind: 'run_of_other_tenant', tenantId, owner })
      : ok(owner)
  }

  getRunTenant(runId: string): string {
    return unwrapOrThrow(this.findRunTenant(runId), missing => {
      switch (missing.kind) {
        case 'run_not_found':
          return new Error(`Unknown run ${runId}`)
        case 'run_of_other_tenant':
          return new TenantIsolationError(missing.tenantId, missing.owner, runId)
        default:
          return assertNever(missing)
      }
    })
  }

  /** List runs strictly belonging to `tenantId` (zero cross-tenant visibility). */
  listRunsForTenant(tenantId: string): Run[] {
    const normalized = normalizeTenantId(tenantId)
    if (this.session.tenantId && normalized !== this.session.tenantId) {
      throw new TenantIsolationError(this.session.tenantId, normalized, 'runs')
    }
    const rows = this.session.client
      .prepare(
        `SELECT r.id FROM runs r
       LEFT JOIN projects p ON p.id = r.project_id
       WHERE r.workspace_id = ?
         AND COALESCE(NULLIF(r.tenant_id, 'default'), p.tenant_id, 'default') = ?
       ORDER BY r.created_at DESC, r.rowid DESC`,
      )
      .all(this.session.workspace.id, normalized) as Array<{ id: string }>
    return rows.map(r => this.run(r.id))
  }
}
