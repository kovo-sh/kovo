/**
 * Runs repository, layer 1 of the class chain behind `RunsRepository` (`./runs.ts`): collaborator
 * fields, schema-tolerant optional columns (run labels, declined origins), labels,
 * crash recovery, and lab containers.
 */
import type { OnWorker } from '../assignment-machine.ts'
import { On } from '../run-machine.ts'
import { randomUUID } from 'node:crypto'
import type { StatementSync } from 'node:sqlite'
import { and, asc, eq, inArray } from 'drizzle-orm'
import { isLabProject, type ApprovalPolicy, type CapabilityTier } from '../../../domain.ts'
import { OnStep } from '../step-machine.ts'
import { reconcilePersistedCrashRecovery, type WorkerChanges } from './lifecycle-persistence.ts'
import { runListStatements } from './run-list-statements.ts'
import { redact } from '../../redact.ts'
import * as tables from '../schema.ts'
import { normalizeScopeOrigin, type ScopePolicy } from '../../core/scope/policy.ts'
import type { FindingsRepository } from './findings.ts'
import type { ProjectsRepository } from '../store-projects.ts'
import {
  type DbSession,
  type LabContainerRow,
  type RecoveryReport,
  type Run,
} from '../store-session.ts'

/** What a run may change: everything in a lab, and next to nothing in a project that is no lab (it is never scanned). */
export function runScopeMode(
  project: { readonly seeds: readonly string[] },
  run: { readonly capabilityTier: CapabilityTier; readonly approvalPolicy: ApprovalPolicy },
): ScopePolicy['mode'] {
  if (isLabProject(project)) return 'ephemeral_lab'
  return run.capabilityTier >= 3 || run.approvalPolicy === 'yolo'
    ? 'staging_isolated'
    : 'prod_readonly'
}

export abstract class RunsLifecycleRepository {
  abstract run(runId: string): Run & { label: string | null }
  abstract send(runId: string, event: On): Run
  protected abstract sendOpenSteps(runId: string, event: OnStep): number
  protected abstract sendWorkers(runId: string, event: OnWorker, outcome: string): WorkerChanges
  protected readonly session: DbSession

  protected readonly projects: ProjectsRepository

  protected readonly findings: FindingsRepository

  protected readonly runLists: ReturnType<typeof runListStatements>

  private runLabelColumnKnown = false

  /** `PRAGMA schema_version` at which `runs.label` was last seen absent: SQLite bumps it on every schema change. */
  private runLabelAbsentAtSchema: number | null = null

  private schemaVersionStatement: StatementSync | undefined

  private runLabelStatement: StatementSync | undefined

  private runDeclinedOriginsColumnKnown = false

  constructor(session: DbSession, projects: ProjectsRepository, findings: FindingsRepository) {
    this.session = session
    this.projects = projects
    this.findings = findings
    this.runLists = runListStatements(session)
  }

  protected assertTenantRun(runId: string): void {
    if (this.session.tenantId) {
      this.session.requireRun(runId)
    }
  }

  private hasDeclinedOriginsColumn(): boolean {
    if (this.runDeclinedOriginsColumnKnown) return true
    const cols = this.session.client.prepare('PRAGMA table_info(runs)').all() as Array<{
      name: string
    }>
    const present = cols.some(c => c.name === 'declined_origins')
    if (present) this.runDeclinedOriginsColumnKnown = true
    return present
  }

  private ensureDeclinedOriginsColumn(): void {
    if (this.hasDeclinedOriginsColumn()) return
    this.session.client.exec(
      "ALTER TABLE runs ADD COLUMN declined_origins TEXT NOT NULL DEFAULT '[]';",
    )
    this.runDeclinedOriginsColumnKnown = true
  }

  protected normalizeDeclinedOrigin(origin: string): string | null {
    const normalized = normalizeScopeOrigin(origin)
    if (normalized) return normalized
    const trimmed = origin.trim().toLowerCase().replace(/\/+$/, '')
    return trimmed || null
  }

  /** Origins explicitly declined/excluded by the operator in scope review (`R2-H-5`). Fail-closed on corrupt state. */
  getDeclinedOrigins(runId: string): string[] {
    this.run(runId)
    if (!this.hasDeclinedOriginsColumn()) return []
    const row = this.session.client
      .prepare('SELECT declined_origins AS declinedOrigins FROM runs WHERE id = ?')
      .get(runId) as { declinedOrigins?: string | null } | undefined
    if (row?.declinedOrigins == null) {
      throw new Error(
        `Corrupt runs.declined_origins for run ${runId}: expected JSON array, got null/undefined.`,
      )
    }
    let parsed: unknown
    try {
      parsed = JSON.parse(row.declinedOrigins) as unknown
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error)
      throw new Error(`Corrupt runs.declined_origins JSON for run ${runId}: ${detail}`)
    }
    if (!Array.isArray(parsed)) {
      throw new Error(`Corrupt runs.declined_origins for run ${runId}: expected JSON array.`)
    }
    const out = new Set<string>()
    for (const item of parsed) {
      if (typeof item !== 'string') {
        throw new Error(`Corrupt runs.declined_origins entry for run ${runId}: expected string.`)
      }
      const norm = this.normalizeDeclinedOrigin(item)
      if (norm) out.add(norm)
    }
    return [...out]
  }

  isOriginDeclined(runId: string, origin: string): boolean {
    const declined = this.getDeclinedOrigins(runId)
    const norm = this.normalizeDeclinedOrigin(origin)
    if (!norm) return false
    return declined.includes(norm)
  }

  protected writeDeclinedOrigins(runId: string, origins: Iterable<string>): string[] {
    this.ensureDeclinedOriginsColumn()
    const out = new Set<string>()
    for (const origin of origins) {
      const norm = this.normalizeDeclinedOrigin(origin)
      if (norm) out.add(norm)
    }
    const sorted = [...out].sort()
    this.session.client
      .prepare('UPDATE runs SET declined_origins = ? WHERE id = ? AND workspace_id = ?')
      .run(JSON.stringify(sorted), runId, this.session.workspace.id)
    return sorted
  }

  private schemaVersion(): number {
    this.schemaVersionStatement ??= this.session.client.prepare('PRAGMA schema_version')
    this.session.flushBeforeStatement()
    const row = this.schemaVersionStatement.get() as { schema_version: number }
    return row.schema_version
  }

  private hasRunLabelColumn(): boolean {
    if (this.runLabelColumnKnown) return true
    const version = this.schemaVersion()
    if (this.runLabelAbsentAtSchema === version) return false
    const cols = this.session.client.prepare('PRAGMA table_info(runs)').all() as Array<{
      name: string
    }>
    const present = cols.some(c => c.name === 'label')
    if (present) this.runLabelColumnKnown = true
    else this.runLabelAbsentAtSchema = version
    return present
  }

  private ensureRunLabelColumn(): void {
    if (this.hasRunLabelColumn()) return
    this.session.client.exec('ALTER TABLE runs ADD COLUMN label TEXT;')
    this.runLabelColumnKnown = true
  }

  protected readRunLabel(runId: string): string | null {
    if (!this.hasRunLabelColumn()) return null
    this.runLabelStatement ??= this.session.client.prepare('SELECT label FROM runs WHERE id = ?')
    this.session.flushBeforeStatement()
    const row = this.runLabelStatement.get(runId) as { label?: string | null } | undefined
    return row?.label ?? null
  }

  /**
   * Non-destructive display rename: updates `runs.label` without mutating `goal`,
   * incrementing `goalRevision`, or canceling active workers.
   */
  renameRun(run: Run, label: string | null): Run & { label: string | null } {
    this.ensureRunLabelColumn()
    const trimmed = typeof label === 'string' ? label.trim() : ''
    const nextLabel = trimmed ? redact(trimmed).slice(0, 160) : null
    this.session.client
      .prepare('UPDATE runs SET label = ? WHERE id = ? AND workspace_id = ?')
      .run(nextLabel, run.id, this.session.workspace.id)
    this.session.event(
      run.id,
      'run.renamed',
      nextLabel ? `Run renamed to "${nextLabel}".` : 'Run label cleared.',
      { label: nextLabel },
    )
    return this.run(run.id)
  }

  listProjectRunLabels(projectId: string): Record<string, string | null> {
    this.projects.project(projectId)
    if (!this.hasRunLabelColumn()) return {}
    const rows = this.session.client
      .prepare(
        'SELECT id, label FROM runs WHERE project_id = ? AND workspace_id = ? AND label IS NOT NULL',
      )
      .all(projectId, this.session.workspace.id) as Array<{ id: string; label: string | null }>
    return Object.fromEntries(rows.map(row => [row.id, row.label]))
  }

  /**
   * Crash recovery (idempotent). Covers ALL 7 `RunStatus` values via `reconcilePersistedCrashRecovery`,
   * resets interrupted runs, stuck board members and stale assignments, closes stranded terminal rows,
   * and reclaims persisted LabRunner container rows.
   * Permanently `failed` assignments are never re-queued.
   */
  recover(now = Date.now()): RecoveryReport {
    if (this.session.txDepth > 0)
      throw new Error('recover() cannot run inside an open transaction.')
    this.session.flushNow()
    return this.session.transaction(
      () => {
        const full = reconcilePersistedCrashRecovery(
          {
            client: this.session.client,
            sendWorkers: (runId, event, outcome) => this.sendWorkers(runId, event, outcome),
            endSteps: runId => this.sendOpenSteps(runId, OnStep.RunEnded()),
            pause: runId => this.send(runId, On.Pause()),
            workspaceId: this.session.workspace.id,
            event: (runId, kind, message, detail) =>
              this.session.event(runId, kind, message, detail),
          },
          now,
        )
        return {
          pausedRuns: full.pausedRuns,
          requeuedAssignments: full.requeuedAssignments,
          canceledAssignments: full.canceledAssignments,
          resetBoardMembers: full.resetBoardMembers,
          reclaimedContainers: full.reclaimedContainers,
          changed: full.changed,
        }
      },
      { behavior: 'immediate' },
    )
  }

  // --- LabRunner container registry (v6 crash recovery) ---

  recordLabContainer(input: {
    runId: string
    assignmentId?: string | null
    containerName: string
    imageName?: string | null
    status?: LabContainerRow['status']
  }): LabContainerRow {
    this.assertTenantRun(input.runId)
    return this.session.transaction(
      () => {
        const now = Date.now()
        return this.session.db
          .insert(tables.labContainers)
          .values({
            id: randomUUID(),
            runId: input.runId,
            assignmentId: input.assignmentId ?? null,
            containerName: input.containerName,
            imageName: input.imageName ?? null,
            status: input.status ?? 'running',
            createdAt: now,
            updatedAt: now,
          })
          .onConflictDoUpdate({
            target: [tables.labContainers.runId, tables.labContainers.containerName],
            set: {
              ...(input.assignmentId !== undefined ? { assignmentId: input.assignmentId } : {}),
              ...(input.imageName !== undefined ? { imageName: input.imageName } : {}),
              ...(input.status !== undefined ? { status: input.status } : {}),
              updatedAt: now,
            },
          })
          .returning()
          .get()!
      },
      { behavior: 'immediate' },
    )
  }

  markLabContainerOrphaned(runId: string, containerName: string) {
    this.assertTenantRun(runId)
    this.session.db
      .update(tables.labContainers)
      .set({ status: 'orphaned', updatedAt: Date.now() })
      .where(
        and(
          eq(tables.labContainers.runId, runId),
          eq(tables.labContainers.containerName, containerName),
        ),
      )
      .run()
  }

  listLabContainers(runId: string): LabContainerRow[] {
    this.assertTenantRun(runId)
    return this.session.db
      .select()
      .from(tables.labContainers)
      .where(eq(tables.labContainers.runId, runId))
      .orderBy(asc(tables.labContainers.createdAt), asc(tables.labContainers.containerName))
      .all()
  }

  /** Delete one registry row once Docker confirms the container is removed or absent. */
  deleteLabContainer(runId: string, containerName: string): void {
    this.assertTenantRun(runId)
    this.session.db
      .delete(tables.labContainers)
      .where(
        and(
          eq(tables.labContainers.runId, runId),
          eq(tables.labContainers.containerName, containerName),
        ),
      )
      .run()
  }

  /** Crash survivors (`running` / `orphaned` rows) across runs; a tenant-bound session sees only its own runs. */
  listOrphanedLabContainers(): Array<{
    runId: string
    containerName: string
    status: LabContainerRow['status']
  }> {
    const live = inArray(tables.labContainers.status, ['running', 'orphaned'])
    const tenantId = this.session.tenantId
    return this.session.db
      .select({
        runId: tables.labContainers.runId,
        containerName: tables.labContainers.containerName,
        status: tables.labContainers.status,
      })
      .from(tables.labContainers)
      .innerJoin(tables.runs, eq(tables.runs.id, tables.labContainers.runId))
      .where(tenantId ? and(live, eq(tables.runs.tenantId, tenantId)) : live)
      .orderBy(asc(tables.labContainers.runId), asc(tables.labContainers.containerName))
      .all()
  }

  // --- Scope policy & v5 Swarm Message Board ---
}
