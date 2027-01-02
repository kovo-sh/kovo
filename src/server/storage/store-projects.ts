/**
 * Domain repository for projects, project assets, API specs, personas summary rollups,
 * `workspaceSummary`, project tenant scoping, and cascade-aware `deleteProject` + disk cleanup.
 *
 * Strictly depends only on `store-session.ts` (never imports `store.ts`, `store-runs.ts`, or
 * `store-findings.ts`). Backward-compatible facade over the `store-projects-*.ts` class chain
 * (core -> settings -> assets -> inventory -> `ProjectsRepository`).
 */
import { join } from 'node:path'
import { and, eq } from 'drizzle-orm'
import { operatorConfirmedFindingPredicateSql } from '../core/dedup/finding-codec.ts'
import { kovoCredentialsDir } from '../core/config/kovo-paths.ts'
import type { FileToRemove } from '../core/ports/files-to-remove.ts'
import { hiddenText, hideSecrets } from '../core/redact/hidden-text.ts'
import * as tables from './schema.ts'
import {
  TenantIsolationError,
  filesOfRun,
  isSafePathSegment,
  removeBlobFiles,
  resolvePageLimit,
  type OpenRun,
  type Run,
  type WorkspaceProjectLatestRun,
  type WorkspaceRecentRunSummary,
  type WorkspaceSummary,
} from './store-session.ts'
import { isActivelyExecutingRunStatus, isTerminalRunStatus } from '../../shared/run-status.ts'
import { ProjectsRepositoryInventory } from './store-projects-inventory.ts'

/** Live run state re-read inside the project-delete transaction. */
export interface ProjectDeleteLiveRun {
  readonly id: string
  readonly status: Run['status']
  readonly runningAssignments: number
}

type RunWorkRow = Omit<OpenRun, 'sendsRequests'> & { tenant: string; hasWorker: number }

/** In-transaction project-delete precondition: throws to abort (roll back) the delete. */
export type ProjectDeletePrecondition = (liveRuns: readonly ProjectDeleteLiveRun[]) => void

export class ProjectsRepository extends ProjectsRepositoryInventory {
  /** Typed workspace dashboard summary (projects with run/host/latest-run rollups + recent runs). */
  workspaceSummary(recentLimit = 15): WorkspaceSummary {
    const workspaceList = this.listWorkspace()
    const workspaceId = workspaceList.workspace.id
    const safeRecentLimit = resolvePageLimit(recentLimit, 15)
    const tenantId = this.session.tenantId
    // Scoped tenants see only runs whose effective tenant (run override, else project) matches.
    const runTenantSql = (alias: string) =>
      tenantId ? `and COALESCE(NULLIF(${alias}.tenant_id, 'default'), p.tenant_id, 'default') = ?` : ''
    const tenantArgs = tenantId ? [tenantId] : []
    const query = <T>(sql: string, ...args: (string | number)[]) =>
      this.session.client.prepare(sql).all(...args) as unknown as T[]

    const runCountRows = query<{ projectId: string; runCount: number }>(`
      select r.project_id as projectId, count(*) as runCount
      from runs r
      join projects p on p.id = r.project_id
      where r.workspace_id = ? ${runTenantSql('r')}
      group by r.project_id
    `, workspaceId, ...tenantArgs)
    const runCounts = new Map(runCountRows.map(r => [r.projectId, Number(r.runCount)]))

    const hostCountRows = query<{ projectId: string; hostCount: number }>(`
      select a.project_id as projectId, count(*) as hostCount
      from project_assets a
      join projects p on p.id = a.project_id
      where p.workspace_id = ? ${tenantId ? 'and p.tenant_id = ?' : ''}
      group by a.project_id
    `, workspaceId, ...tenantArgs)
    const hostCounts = new Map(hostCountRows.map(r => [r.projectId, Number(r.hostCount)]))

    const opConfirmedSql = operatorConfirmedFindingPredicateSql('f')
    const latestRunRows = query<WorkspaceProjectLatestRun & { projectId: string }>(`
      select r.id as id, r.project_id as projectId, r.goal as goal, r.status as status, r.phase as phase,
        r.created_at as startedAt,
        (select count(*) from findings f where f.run_id = r.id and ${opConfirmedSql}) as confirmedCount,
        (select count(*) from findings f where f.run_id = r.id and f.superseded_by_finding_id is null) as findingCount
      from runs r
      join projects p on p.id = r.project_id
      where r.workspace_id = ? ${runTenantSql('r')}
        and r.id = (
          select r2.id from runs r2
          where r2.project_id = r.project_id and r2.workspace_id = r.workspace_id ${runTenantSql('r2')}
          order by r2.created_at desc, r2.rowid desc
          limit 1
        )
    `, workspaceId, ...tenantArgs, ...tenantArgs)
    const latestRuns = new Map<string, WorkspaceProjectLatestRun>(latestRunRows.map(r => [r.projectId, {
      id: r.id,
      goal: r.goal,
      status: r.status,
      phase: r.phase,
      startedAt: Number(r.startedAt),
      confirmedCount: Number(r.confirmedCount),
      findingCount: Number(r.findingCount),
    }]))

    const recentRunRows = query<WorkspaceRecentRunSummary>(`
      select r.id as id, r.project_id as projectId, p.name as projectName, r.goal as goal,
        r.status as status, r.phase as phase, r.created_at as startedAt,
        (select count(*) from findings f where f.run_id = r.id and ${opConfirmedSql}) as confirmedCount,
        (select count(*) from findings f where f.run_id = r.id and f.superseded_by_finding_id is null) as findings
      from runs r
      join projects p on p.id = r.project_id
      where r.workspace_id = ? ${runTenantSql('r')}
      order by r.created_at desc, r.rowid desc
      limit ?
    `, workspaceId, ...tenantArgs, safeRecentLimit)

    return {
      workspace: workspaceList.workspace,
      projects: workspaceList.projects.map(project => ({
        ...project,
        runCount: runCounts.get(project.id) ?? 0,
        hostCount: hostCounts.get(project.id) ?? project.seeds.length,
        latestRun: latestRuns.get(project.id) ?? null,
      })),
      recentRuns: recentRunRows.map(r => ({
        ...r,
        startedAt: Number(r.startedAt),
        confirmedCount: Number(r.confirmedCount),
        findings: Number(r.findings),
      })),
    }
  }

  /**
   * Every open run, from all runs: whoever decides something by what runs now asks this, never the lists of
   * {@link workspaceSummary}, which leave out an older run. A queued retest counts as work, because it starts whatever
   * the status of its run is; other queued work waits for a run that is `running`.
   * @param hasTasks whether the execution has work of the run under way
   */
  openRuns(hasTasks: (runId: string) => boolean): OpenRun[] {
    const { client, workspace, tenantId } = this.session
    const rows = client.prepare(`
      select r.id as id, r.project_id as projectId, p.name as projectName, r.status as status,
        COALESCE(NULLIF(r.tenant_id, 'default'), p.tenant_id, 'default') as tenant,
        exists (
          select 1 from assignments a
          where a.run_id = r.id and (a.status = 'running' or (a.phase = 'retest' and a.status = 'queued'))
        ) as hasWorker
      from runs r
      join projects p on p.id = r.project_id
      where r.workspace_id = ?
      order by r.created_at desc, r.rowid desc
    `).all(workspace.id)
    return rows.flatMap(row => {
      const { tenant, hasWorker, ...run } = row as RunWorkRow
      if (tenantId && tenant !== tenantId) return []
      const sendsRequests = isActivelyExecutingRunStatus(run.status) || hasWorker === 1 || hasTasks(run.id)
      return sendsRequests || !isTerminalRunStatus(run.status) ? [{ ...run, sendsRequests }] : []
    })
  }

  /**
   * Tenant-checked project row (the delete guard's pre-read and the in-tx delete share it): `null`
   * when the project is absent; throws `TenantIsolationError` for a foreign project or for a run
   * reassigned to a foreign tenant (fail closed before any dispose, row, or file deletion).
   */
  private deletableProjectRow(projectId: string): { name: string; tenant: string } | null {
    const existing = this.session.db.select({ name: tables.projects.name, tenantId: tables.projects.tenantId })
      .from(tables.projects)
      .where(and(eq(tables.projects.id, projectId), eq(tables.projects.workspaceId, this.session.workspace.id)))
      .get()
    if (!existing) return null
    const tenant = existing.tenantId || 'default'
    if (!this.session.tenantId) return { name: existing.name, tenant }
    if (tenant !== this.session.tenantId) throw new TenantIsolationError(this.session.tenantId, tenant, projectId)
    const foreignRun = this.session.client.prepare(`
      SELECT r.id AS id, COALESCE(NULLIF(r.tenant_id, 'default'), p.tenant_id, 'default') AS tenant
      FROM runs r
      LEFT JOIN projects p ON p.id = r.project_id
      WHERE r.project_id = ? AND r.workspace_id = ?
        AND COALESCE(NULLIF(r.tenant_id, 'default'), p.tenant_id, 'default') != ?
      LIMIT 1
    `).get(projectId, this.session.workspace.id, this.session.tenantId) as { id: string; tenant: string } | undefined
    if (foreignRun) throw new TenantIsolationError(this.session.tenantId, foreignRun.tenant, foreignRun.id)
    return { name: existing.name, tenant }
  }

  private liveProjectRuns(projectId: string): ProjectDeleteLiveRun[] {
    return this.session.client.prepare(`
      SELECT r.id AS id, r.status AS status,
        (SELECT count(*) FROM assignments a WHERE a.run_id = r.id AND a.status = 'running') AS runningAssignments
      FROM runs r
      WHERE r.project_id = ? AND r.workspace_id = ?
    `).all(projectId, this.session.workspace.id).map(row => {
      const live = row as { id: string; status: Run['status']; runningAssignments: number }
      return { id: live.id, status: live.status, runningAssignments: Number(live.runningAssignments) }
    })
  }

  /** Run ids the active-run delete guard must quiesce, or `null` when the project is already gone. */
  projectRunIdsForDelete(projectId: string): string[] | null {
    if (!this.deletableProjectRow(projectId)) return null
    return this.liveProjectRuns(projectId).map(run => run.id)
  }

  /**
   * Delete a project, cascading all runs (and their child rows), specs, personas, assets,
   * on-disk run artifacts/sessions, local 0600 persona credentials, and synced repo cache dir.
   * `leftOnDisk` names the paths that could not be removed; the storage upkeep tries them again.
   * `inTxPrecondition` re-reads live run state under the IMMEDIATE write lock and throws to roll back.
   */
  deleteProject(
    projectId: string,
    inTxPrecondition: ProjectDeletePrecondition | null = null,
  ): { deleted: boolean; projectId: string; deletedRuns: number; leftOnDisk: string[] } {
    this.session.flushNow()
    const committed = this.session.transaction(() => {
      const existing = this.deletableProjectRow(projectId)
      if (!existing) return null
      const projectTenant = existing.tenant
      const runRows = this.liveProjectRuns(projectId)
      inTxPrecondition?.(runRows)
      const personaRows = this.session.db.select({ credentialId: tables.personas.credentialId })
        .from(tables.personas)
        .where(and(eq(tables.personas.projectId, projectId), eq(tables.personas.workspaceId, this.session.workspace.id)))
        .all()

      let runCleanups: Array<{ runId: string; sessionIds: string[]; flatArtifactIds: string[]; tenantBlobFiles: string[] }>
      if (this.session.hasCascadeSchema()) {
        const pending = runRows.map(row => ({
          runId: row.id,
          runTenant: this.session.effectiveRunTenant(row.id) ?? projectTenant,
          ...this.session.collectRunCleanupFiles(row.id),
        }))
        this.session.client.prepare(`DELETE FROM projects WHERE id = ? AND workspace_id = ?`).run(projectId, this.session.workspace.id)
        runCleanups = pending.map(item => ({
          runId: item.runId,
          sessionIds: item.sessionIds,
          flatArtifactIds: this.session.filterUnreferencedFlatArtifacts(item.artifactIds),
          tenantBlobFiles: this.session.filterUnreferencedTenantBlobs(item.runTenant, item.artifactIds),
        }))
      } else {
        runCleanups = []
        for (const row of runRows) {
          const files = this.session.deleteRunRowsInTx(row.id, false)
          runCleanups.push({ runId: row.id, ...files })
        }
        if (this.session.tableExists('retest_runs')) {
          this.session.client.prepare(`DELETE FROM retest_runs WHERE project_id = ?`).run(projectId)
        }
        this.session.client.prepare(`DELETE FROM personas WHERE project_id = ? AND workspace_id = ?`).run(projectId, this.session.workspace.id)
        for (const table of ['project_specs', 'project_assets'] as const) {
          if (!this.session.tableExists(table)) continue
          this.session.client.prepare(`DELETE FROM ${table} WHERE project_id = ?`).run(projectId)
        }
        this.session.client.prepare(`DELETE FROM projects WHERE id = ? AND workspace_id = ?`).run(projectId, this.session.workspace.id)
      }
      this.session.event(null, 'project.deleted', hiddenText`Deleted project ${hideSecrets(existing.name, [])}.`, {
        projectId,
        projectName: existing.name,
        deletedRuns: runRows.length,
      })
      const { directory } = this.session
      const files: FileToRemove[] = [
        ...runCleanups.flatMap(run => filesOfRun(directory, run.runId, run.sessionIds, run.flatArtifactIds)),
        ...personaRows.filter(p => isSafePathSegment(p.credentialId))
          .map(p => ({ kind: 'credential' as const, path: join(kovoCredentialsDir(directory), p.credentialId) })),
        ...(isSafePathSegment(projectId) ? [{ kind: 'path' as const, path: join(directory, 'repos', projectId) }] : []),
      ]
      this.session.filesToRemove.add(files)
      return { files, runCleanups, deletedRuns: runRows.length }
    }, { behavior: 'immediate' })
    if (!committed) return { deleted: false, projectId, deletedRuns: 0, leftOnDisk: [] }

    for (const { runId } of committed.runCleanups) this.session.forgetFilesToForce(runId)
    const leftOnDisk = [
      ...this.session.filesToRemove.remove(committed.files),
      ...removeBlobFiles(committed.runCleanups.flatMap(run => run.tenantBlobFiles)),
    ]
    return { deleted: true, projectId, deletedRuns: committed.deletedRuns, leftOnDisk }
  }
}
