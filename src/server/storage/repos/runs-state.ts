/**
 * Runs repository, layer 2 of the class chain behind `RunsRepository` (`./runs.ts`): scope-policy
 * derivation, events, run activity, cascade-aware `deleteRun`, assignment/worker state, LLM spend,
 * inventory recording, and run tenant binding.
 */
import { and, asc, desc, eq, gt, inArray, sql } from 'drizzle-orm'
import type { Candidate } from '../../../domain.ts'
import { deriveRunActivity, type RunActivity } from '../../run-status.ts'
import { validateLifecycleTransition } from '../../core/ports/lifecycle.ts'
import type { LlmReservation } from '../../core/ports/llm-spend.ts'
import { AssignmentNotFoundError, RunNotFoundError } from '../../core/ports/oob-drain.ts'
import * as tables from '../schema.ts'
import { provenanceOriginsFor, tenantTagForRun, type ScopePolicy } from '../../core/scope/policy.ts'
import {
  TenantIsolationError,
  normalizeTenantId,
  type Assignment,
  type Run,
} from '../store-session.ts'
import { settleTerminalRunEntitiesSql } from './lifecycle-persistence.ts'
import {
  RunsLifecycleRepository,
  deriveDefaultEnvironmentMode,
  terminalAssignmentOutcome,
} from './runs-lifecycle.ts'

/** In-transaction delete precondition: throws to abort (roll back) the delete. */
export type RunDeletePrecondition = (live: {
  readonly status: Run['status']
  readonly runningAssignments: number
}) => void

export abstract class RunsStateRepository extends RunsLifecycleRepository {
  protected approvedOriginsFor(run: Run): Set<string> {
    const approved = new Set(run.approved)
    return new Set(
      run.candidates
        .filter(candidate => approved.has(candidate.id))
        .map(candidate => candidate.origin),
    )
  }

  /** True when the operator explicitly locked `environmentMode` via `setEnvironmentMode()`. */
  hasExplicitEnvironmentMode(runId: string): boolean {
    const row = this.session.db
      .select({ id: tables.events.id })
      .from(tables.events)
      .where(
        and(
          eq(tables.events.workspaceId, this.session.workspace.id),
          eq(tables.events.runId, runId),
          eq(tables.events.kind, 'scope.environment_mode'),
        ),
      )
      .limit(1)
      .get()
    return Boolean(row)
  }

  /**
   * v6 three-tier scope for a run. `targetOrigins` remains the legacy approved-candidate allowlist
   * (so every pre-v6 database upgrades without data loss); `authOrigins`/`assetOrigins` are
   * additive benign-infrastructure tiers.
   */
  scopePolicy(runOrId: Run | string): ScopePolicy {
    const run = typeof runOrId === 'string' ? this.run(runOrId) : runOrId
    return {
      mode:
        run.environmentMode ??
        deriveDefaultEnvironmentMode(
          this.projects.project(run.projectId).environment,
          run.capabilityTier,
          run.approvalPolicy,
        ),
      targetOrigins: [...this.approvedOriginsFor(run)],
      authOrigins: [...(run.authOrigins ?? [])],
      assetOrigins: [...(run.assetOrigins ?? [])],
      routeDenylist: [...(run.routeDenylist ?? [])],
      tenantTag: tenantTagForRun(run.id),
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
        (SELECT count(*) FROM approval_requests WHERE run_id = ? AND status = 'pending') AS pendingApprovals,
        (SELECT count(*) FROM lab_containers WHERE run_id = ? AND status = 'running') AS runningLabContainers
    `)
      .get(runId, runId, runId, runId) as
      | {
          runningAssignments?: number
          parkedApprovals?: number
          pendingApprovals?: number
          runningLabContainers?: number
        }
      | undefined
    return deriveRunActivity({
      status: run.status,
      runningAssignments: Number(row?.runningAssignments ?? 0),
      parkedApprovalAssignments: Number(row?.parkedApprovals ?? 0),
      pendingApprovals: Number(row?.pendingApprovals ?? 0),
      runningLabContainers: Number(row?.runningLabContainers ?? 0),
    })
  }

  /** True when the run has actively executing work (excludes parked approvals on paused runs). */
  isRunActive(runId: string): boolean {
    return this.runActivity(runId).hasLiveWork
  }

  /**
   * Delete a single run and all of its child rows atomically in one SQLite transaction,
   * then remove on-disk run artifacts and worker session files. `leftOnDisk`: the paths that could not be removed.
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
        const files = this.session.deleteRunRowsInTx(runId)
        this.session.event(null, 'run.deleted', `Deleted run ${runId}.`, {
          projectId: existing.projectId,
          runId,
        })
        return { projectId: existing.projectId, ...files }
      },
      { behavior: 'immediate' },
    )
    if (!committed) return { deleted: false, projectId: '', runId, leftOnDisk: [] }
    const leftOnDisk = this.session.cleanupRunFilesOnDisk(
      runId,
      committed.sessionIds,
      committed.flatArtifactIds,
      committed.tenantBlobFiles,
    )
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

  worker(workerId: string) {
    const assignment = this.session.db
      .select()
      .from(tables.assignments)
      .where(eq(tables.assignments.id, workerId))
      .get()
    if (!assignment) throw new AssignmentNotFoundError()
    this.run(assignment.runId)
    return assignment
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
    },
  ) {
    const usd = Math.max(0, delta.usd ?? 0)
    const judgingUsd = Math.max(0, delta.judgingUsd ?? 0)
    const releaseUsd = Math.max(0, delta.releaseUsd ?? 0)
    const tokens = Math.max(0, Math.round(delta.tokens ?? 0))
    const turns = Math.max(0, Math.round(delta.turns ?? 0))
    return this.session.db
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
      .get()
  }

  updateRun(runId: string, state: Partial<Run>) {
    this.assertTenantRun(runId)
    const terminalStatus: 'complete' | 'stopped' | 'failed' | null =
      state.status === 'complete' || state.status === 'stopped' || state.status === 'failed'
        ? state.status
        : state.phase === 'complete'
          ? 'complete'
          : null
    const apply = () => {
      const updated = this.session.db
        .update(tables.runs)
        .set(state)
        .where(
          and(eq(tables.runs.id, runId), eq(tables.runs.workspaceId, this.session.workspace.id)),
        )
        .returning()
        .get()
      if (!updated) throw new RunNotFoundError()
      if (terminalStatus) {
        const outcome = terminalAssignmentOutcome(terminalStatus)
        settleTerminalRunEntitiesSql(
          this.session.client,
          runId,
          terminalStatus,
          Date.now(),
          outcome,
        )
        // Once anybody can read that the run is over, a power cut must not take back the end, its report or what was found before.
        this.session.dbContext.forceAtCommit()
      }
      return updated
    }
    return terminalStatus ? this.session.transaction(apply, { behavior: 'immediate' }) : apply()
  }

  updateWorker(assignmentId: string, state: Partial<Assignment>) {
    const existing = this.session.db
      .select({
        id: tables.assignments.id,
        runId: tables.assignments.runId,
        status: tables.assignments.status,
      })
      .from(tables.assignments)
      .where(eq(tables.assignments.id, assignmentId))
      .get()
    if (!existing) return undefined
    this.session.requireRun(existing.runId)
    if (state.status && state.status !== existing.status) {
      validateLifecycleTransition('worker', existing.status, state.status, {
        context: 'updateWorker',
        runId: existing.runId,
        entityId: assignmentId,
        onWarning: w =>
          this.session.event(
            existing.runId,
            'lifecycle.transition_warning',
            `Illegal worker transition ${w.from} -> ${w.to}.`,
            { entity: w.entity, from: w.from, to: w.to, entityId: assignmentId },
          ),
      })
    }
    return this.session.db
      .update(tables.assignments)
      .set(state)
      .where(eq(tables.assignments.id, assignmentId))
      .returning()
      .get()
  }

  protected recordInventory(
    run: Run,
    worker: Assignment,
    title: string,
    assets: readonly Candidate[],
  ) {
    const records = assets.map(({ origin, thirdParty, source, dnsSource }) => ({
      origin,
      thirdParty,
      source,
      ...(dnsSource ? { dnsSource } : {}),
    }))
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

  /** Resolve a run's effective tenant (inheriting its parent project tenant if unset). */
  getRunTenant(runId: string): string {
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
    if (!row) throw new Error(`Unknown run ${runId}`)
    const owner =
      row.run_tenant && row.run_tenant !== 'default'
        ? row.run_tenant
        : row.project_tenant && row.project_tenant !== 'default'
          ? row.project_tenant
          : row.run_tenant || 'default'
    if (this.session.tenantId && owner !== this.session.tenantId) {
      throw new TenantIsolationError(this.session.tenantId, owner, runId)
    }
    return owner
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
