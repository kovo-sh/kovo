/**
 * Root of the `ProjectsRepository` class chain: shared `DbSession` handle, project lookup,
 * workspace listing/rename, project API specs (with redaction), `projectDetail`, and tenant scoping.
 *
 * Strictly depends only on `store-session.ts` within storage.
 */
import { randomUUID } from 'node:crypto'
import { and, desc, eq, inArray, sql } from 'drizzle-orm'
import type { z } from 'zod'
import { legacyLabSeedCommandMigration, shortText } from '../../domain.ts'
import type { importProjectSpec, LabConfig } from '../../domain.ts'
import { operatorConfirmedFindingPredicateSql } from '../core/dedup/finding-codec.ts'
import { isContainer, jsonText, walkJson } from '../core/json/json-walk.ts'
import { hiddenText, hideSecrets } from '../core/redact/hidden-text.ts'
import { redact } from '../redact.ts'
import { deriveRunActivity } from '../run-status.ts'
import * as tables from './schema.ts'
import {
  TenantIsolationError,
  normalizeTenantId,
  toSpecSummary,
  type DbSession,
  type Project,
  type ProjectSpec,
  type ProjectSpecSummary,
} from './store-session.ts'

const YAML_SPEC_PATH_KEY_LINE_RE = /^(\s*["']?\/[A-Za-z0-9_/{}:.#-]+["']?\s*:)([\s\S]*)$/

/** Redacts every string value of a freshly parsed spec in place, at any depth; keys stay as they are. */
function redactJsonSpecValues(document: object): void {
  walkJson(document, document, (key, value, around) => {
    if (isContainer(value)) return value
    // `JSON.parse` made `key` an own property, so this also writes a field named `__proto__` as plain data.
    if (typeof value === 'string') (around as Record<string, unknown>)[key] = redact(value)
    return null
  })
}

/**
 * A spec that came with line breaks is indented. Indentation grows with the square of the depth and `JSON.stringify` calls
 * itself once per level, so a spec nested too deep for it is written on one line: the same document, without the layout.
 */
function jsonSpecText(document: object, isMultiline: boolean): string {
  if (!isMultiline) return jsonText(document)
  try {
    return JSON.stringify(document, null, 2)
  } catch (error) {
    if (!(error instanceof RangeError)) throw error
    return jsonText(document)
  }
}

function redactNonJsonSpecContent(content: string): string {
  const lines = content.split('\n')
  const out: string[] = []
  let plainChunk: string[] = []
  const flushPlain = () => {
    if (!plainChunk.length) return
    out.push(redact(plainChunk.join('\n')))
    plainChunk = []
  }
  for (const line of lines) {
    const match = YAML_SPEC_PATH_KEY_LINE_RE.exec(line)
    if (!match) {
      plainChunk.push(line)
      continue
    }
    flushPlain()
    const rest = match[2] ?? ''
    out.push(rest.trim() ? `${match[1]!}${redact(rest)}` : line)
  }
  flushPlain()
  return out.join('\n')
}

/**
 * Lab env values are write-only: every project row that leaves the server goes through `toClientProject`, and
 * `updateProjectLabConfig` treats a masked value as "keep the stored value" for that key.
 */
export const LAB_ENV_VALUE_MASK = '********'

function maskEnv(env: Readonly<Record<string, string>>): Record<string, string> {
  return Object.fromEntries(Object.keys(env).map(key => [key, LAB_ENV_VALUE_MASK]))
}

/**
 * The one client-facing project projection (RPC results, idempotency records): masks every write-only lab env
 * value, top-level and per-service, and masks a legacy row's retired `seedCommand` to the typed
 * `LAB_SEED_COMMAND_RETIRED` code (presence survives so `legacyLabSeedCommandMigration` can surface guidance on the
 * client; the shell string never leaves the server). Internal consumers (LabRunner launch) read the stored row instead.
 */
export function toClientProject<T extends { readonly labConfig: LabConfig | null }>(project: T): T {
  const lab = project.labConfig
  if (!lab) return project
  // A legacy row may still hold a retired shell `seedCommand`: mask it (like env values) instead of dropping it, so
  // client migration guidance stays reachable without echoing the command.
  const { seedCommand: _retiredSeedCommand, ...clientLab } = lab
  const retired = legacyLabSeedCommandMigration(lab)
  return {
    ...project,
    labConfig: {
      ...clientLab,
      ...(retired ? { seedCommand: retired.code } : {}),
      ...(lab.env ? { env: maskEnv(lab.env) } : {}),
      ...(lab.services
        ? { services: lab.services.map(svc => (svc.env ? { ...svc, env: maskEnv(svc.env) } : svc)) }
        : {}),
    },
  }
}

/** Structure-preserving spec redaction: JSON values / YAML path-key values, never keys or layout. */
export function redactProjectSpecContent(content: string): string {
  const trimmed = content.trimStart()
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    let parsed: unknown
    try {
      parsed = JSON.parse(content)
    } catch {
      return redactNonJsonSpecContent(content)
    }
    if (isContainer(parsed)) {
      redactJsonSpecValues(parsed)
      return jsonSpecText(parsed, content.includes('\n'))
    }
  }
  return redactNonJsonSpecContent(content)
}

export abstract class ProjectsRepositoryCore {
  protected readonly session: DbSession

  constructor(session: DbSession) {
    this.session = session
  }

  project(projectId: string): Project {
    return this.session.requireProject(projectId)
  }

  listWorkspace() {
    const where = this.session.tenantId
      ? and(
          eq(tables.projects.workspaceId, this.session.workspace.id),
          eq(tables.projects.tenantId, this.session.tenantId),
        )
      : eq(tables.projects.workspaceId, this.session.workspace.id)
    return {
      workspace: { id: this.session.workspace.id, name: this.session.workspace.name },
      projects: this.session.db
        .select()
        .from(tables.projects)
        .where(where)
        .orderBy(desc(tables.projects.createdAt))
        .all(),
    }
  }

  updateWorkspaceName(input: { requestId: string; workspaceId?: string; name: string }) {
    return this.session.operate(input, () => {
      if (input.workspaceId && input.workspaceId !== this.session.workspace.id) {
        throw new Error('Workspace not found.')
      }
      const cleanName = redact(shortText.parse(input.name))
      this.session.db
        .update(tables.workspaces)
        .set({ name: cleanName })
        .where(eq(tables.workspaces.id, this.session.workspace.id))
        .run()
      this.session.workspace.name = cleanName
      this.session.event(
        null,
        'workspace.renamed',
        hiddenText`Renamed workspace to ${hideSecrets(cleanName, [])}.`,
        {
          workspaceId: this.session.workspace.id,
          name: cleanName,
        },
      )
      return { id: this.session.workspace.id, name: cleanName }
    })
  }

  listProjectSpecs(projectId: string): ProjectSpecSummary[] {
    this.project(projectId)
    return this.session.db
      .select()
      .from(tables.projectSpecs)
      .where(eq(tables.projectSpecs.projectId, projectId))
      .orderBy(desc(tables.projectSpecs.createdAt))
      .all()
      .map(toSpecSummary)
  }

  listProjectSpecsFull(projectId: string): ProjectSpec[] {
    this.project(projectId)
    return this.session.db
      .select()
      .from(tables.projectSpecs)
      .where(eq(tables.projectSpecs.projectId, projectId))
      .orderBy(desc(tables.projectSpecs.createdAt))
      .all()
  }

  getProjectSpec(projectId: string, specId: string): ProjectSpec {
    this.project(projectId)
    const spec = this.session.db
      .select()
      .from(tables.projectSpecs)
      .where(and(eq(tables.projectSpecs.projectId, projectId), eq(tables.projectSpecs.id, specId)))
      .get()
    if (!spec) throw new Error('Project spec not found.')
    return spec
  }

  importProjectSpec(input: z.output<typeof importProjectSpec>) {
    return this.session.operate(input, () => {
      const project = this.project(input.projectId)
      const spec = this.upsertProjectSpecRaw(project.id, {
        name: input.name,
        kind: input.kind,
        origin: input.origin ?? null,
        content: input.content,
      })
      return { id: spec.id, name: spec.name, kind: spec.kind }
    })
  }

  /**
   * Insert or replace one project spec keyed by `(projectId, name)`. The name is an identity key
   * (repo-derived specs are `<owner>/<repo>:<path>`, matched verbatim by `purgeProjectSpecsByPrefix`),
   * so it is stored verbatim and never passed through `redact()`; only the stored content is redacted.
   * Lookup + insert/update run in one IMMEDIATE transaction so a concurrent writer on another
   * connection can neither interleave a duplicate row nor have its write silently lost.
   * Omitting `origin` keeps the stored one (a repo re-sync knows nothing about the operator's Target origin);
   * an explicit `null` clears it.
   */
  upsertProjectSpecRaw(
    projectId: string,
    input: {
      name: string
      kind: ProjectSpec['kind']
      origin?: string | null
      content: string
    },
  ): ProjectSpec {
    const name = input.name
    const cleanContent = redactProjectSpecContent(input.content)
    return this.session.transaction(
      () => {
        this.project(projectId)
        const existing = this.session.db
          .select({ id: tables.projectSpecs.id, origin: tables.projectSpecs.origin })
          .from(tables.projectSpecs)
          .where(
            and(eq(tables.projectSpecs.projectId, projectId), eq(tables.projectSpecs.name, name)),
          )
          .get()
        if (existing) {
          const updated = this.session.db
            .update(tables.projectSpecs)
            .set({
              kind: input.kind,
              origin: input.origin === undefined ? existing.origin : input.origin,
              content: cleanContent,
              createdAt: Date.now(),
            })
            .where(eq(tables.projectSpecs.id, existing.id))
            .returning()
            .get()
          if (!updated) throw new Error(`Project spec ${existing.id} vanished during upsert.`)
          this.session.event(
            null,
            'spec.updated',
            hiddenText`Updated project spec ${hideSecrets(name, [])}.`,
            {
              projectId,
              specId: updated.id,
              kind: updated.kind,
            },
          )
          return updated
        }
        const created = this.session.db
          .insert(tables.projectSpecs)
          .values({
            id: randomUUID(),
            projectId,
            name,
            kind: input.kind,
            origin: input.origin ?? null,
            content: cleanContent,
            createdAt: Date.now(),
          })
          .returning()
          .get()
        this.session.event(
          null,
          'spec.imported',
          hiddenText`Imported project spec ${hideSecrets(name, [])}.`,
          {
            projectId,
            specId: created.id,
            kind: created.kind,
          },
        )
        return created
      },
      { behavior: 'immediate' },
    )
  }

  /** Delete repo-derived specs (`<namePrefix>*`) for a project, keeping `keepNames`. Returns the removed count. */
  purgeProjectSpecsByPrefix(
    projectId: string,
    namePrefix: string,
    keepNames?: ReadonlySet<string>,
  ): number {
    const ids = this.listProjectSpecs(projectId)
      .filter(spec => spec.name.startsWith(namePrefix) && !keepNames?.has(spec.name))
      .map(spec => spec.id)
    if (!ids.length) return 0
    this.session.db
      .delete(tables.projectSpecs)
      .where(
        and(eq(tables.projectSpecs.projectId, projectId), inArray(tables.projectSpecs.id, ids)),
      )
      .run()
    return ids.length
  }

  deleteProjectSpec(input: { requestId: string; projectId: string; specId: string }) {
    return this.session.operate(input, () => {
      this.project(input.projectId)
      const existing = this.getProjectSpec(input.projectId, input.specId)
      this.session.db
        .delete(tables.projectSpecs)
        .where(eq(tables.projectSpecs.id, existing.id))
        .run()
      this.session.event(
        null,
        'spec.deleted',
        hiddenText`Removed project spec ${hideSecrets(existing.name, [])}.`,
        {
          projectId: input.projectId,
          specId: existing.id,
        },
      )
      return { id: existing.id }
    })
  }

  projectDetail(projectId: string) {
    const project = this.project(projectId)
    // Scoped tenants see only runs whose effective tenant (run override, else project) matches.
    const tenantId = this.session.tenantId ?? null
    const runTenantFilter = tenantId
      ? sql`COALESCE(NULLIF(${tables.runs.tenantId}, 'default'),
          (SELECT p.tenant_id FROM projects p WHERE p.id = ${tables.runs.projectId}), 'default') = ${tenantId}`
      : undefined
    const runRows = this.session.db
      .select({
        id: tables.runs.id,
        goal: tables.runs.goal,
        status: tables.runs.status,
        phase: tables.runs.phase,
        capabilityTier: tables.runs.capabilityTier,
        approvalPolicy: tables.runs.approvalPolicy,
        allowWebSearch: tables.runs.allowWebSearch,
        spentUsd: tables.runs.spentUsd,
        spentRequests: tables.runs.spentRequests,
        turnsUsed: tables.runs.turnsUsed,
        createdAt: tables.runs.createdAt,
      })
      .from(tables.runs)
      .where(and(eq(tables.runs.projectId, projectId), runTenantFilter))
      .orderBy(desc(tables.runs.createdAt))
      .all()
    const opConfirmedSql = operatorConfirmedFindingPredicateSql('f')
    const findingCountRows = this.session.client
      .prepare(`
      SELECT r.id AS runId,
        (SELECT count(*) FROM findings f WHERE f.run_id = r.id AND f.superseded_by_finding_id IS NULL) AS findingCount,
        (SELECT count(*) FROM findings f WHERE f.run_id = r.id AND ${opConfirmedSql}) AS confirmedCount,
        (SELECT count(*) FROM assignments a WHERE a.run_id = r.id AND a.status = 'running') AS runningAssignments,
        (SELECT count(*) FROM assignments a WHERE a.run_id = r.id AND a.status = 'waiting_approval') AS parkedApprovals,
        (SELECT count(*) FROM lab_containers lc WHERE lc.run_id = r.id AND lc.status = 'running') AS activeLabContainers
      FROM runs r
      LEFT JOIN projects p ON p.id = r.project_id
      WHERE r.project_id = ? AND r.workspace_id = ?
        AND (? IS NULL OR COALESCE(NULLIF(r.tenant_id, 'default'), p.tenant_id, 'default') = ?)
    `)
      .all(projectId, this.session.workspace.id, tenantId, tenantId) as {
      runId: string
      findingCount: number
      confirmedCount: number
      runningAssignments: number
      parkedApprovals: number
      activeLabContainers: number
    }[]
    const findingCounts = new Map(
      findingCountRows.map(r => [
        r.runId,
        {
          findingCount: Number(r.findingCount),
          confirmedCount: Number(r.confirmedCount),
          runningAssignments: Number(r.runningAssignments),
          parkedApprovals: Number(r.parkedApprovals),
          activeLabContainers: Number(r.activeLabContainers),
        },
      ]),
    )
    return {
      project,
      assets: this.session.db
        .select()
        .from(tables.projectAssets)
        .where(eq(tables.projectAssets.projectId, projectId))
        .all(),
      personas: this.session.listProjectPersonas(projectId),
      specs: this.listProjectSpecs(projectId),
      runs: runRows.map(r => {
        const counts = findingCounts.get(r.id)
        const activity = deriveRunActivity({
          status: r.status,
          runningAssignments: counts?.runningAssignments ?? 0,
          parkedApprovalAssignments: counts?.parkedApprovals ?? 0,
          runningLabContainers: counts?.activeLabContainers ?? 0,
        })
        return {
          ...r,
          allowWebSearch: r.allowWebSearch ?? true,
          findingCount: counts?.findingCount ?? 0,
          confirmedCount: counts?.confirmedCount ?? 0,
          activity,
          isActive: activity.hasLiveWork,
        }
      }),
    }
  }

  /** Assign a project (and its existing runs) to a tenant namespace atomically. */
  setProjectTenant(projectId: string, tenantId: string): void {
    const normalized = normalizeTenantId(tenantId)
    if (this.session.tenantId && normalized !== this.session.tenantId) {
      throw new TenantIsolationError(this.session.tenantId, normalized, projectId)
    }
    this.session.transaction(
      () => {
        this.project(projectId)
        this.session.client
          .prepare('UPDATE projects SET tenant_id = ? WHERE id = ? AND workspace_id = ?')
          .run(normalized, projectId, this.session.workspace.id)
        this.session.client
          .prepare('UPDATE runs SET tenant_id = ? WHERE project_id = ? AND workspace_id = ?')
          .run(normalized, projectId, this.session.workspace.id)
      },
      { behavior: 'immediate' },
    )
  }

  getProjectTenant(projectId: string): string {
    const row = this.session.client
      .prepare('SELECT tenant_id FROM projects WHERE id = ? AND workspace_id = ?')
      .get(projectId, this.session.workspace.id) as { tenant_id: string } | undefined
    if (!row) throw new Error(`Unknown project ${projectId}`)
    const owner = row.tenant_id || 'default'
    if (this.session.tenantId && owner !== this.session.tenantId) {
      throw new TenantIsolationError(this.session.tenantId, owner, projectId)
    }
    return owner
  }

  /** List projects strictly belonging to `tenantId` (zero cross-tenant visibility). */
  listProjectsForTenant(tenantId: string): Project[] {
    const normalized = normalizeTenantId(tenantId)
    if (this.session.tenantId && normalized !== this.session.tenantId) {
      throw new TenantIsolationError(this.session.tenantId, normalized, 'projects')
    }
    const rows = this.session.client
      .prepare(
        'SELECT id FROM projects WHERE workspace_id = ? AND tenant_id = ? ORDER BY created_at DESC, rowid DESC',
      )
      .all(this.session.workspace.id, normalized) as Array<{ id: string }>
    return rows.map(r => this.project(r.id))
  }
}
