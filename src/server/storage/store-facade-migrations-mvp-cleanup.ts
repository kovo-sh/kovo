/**
 * Migration v22: Kovo scans only local labs, so projects for public sites go, and with them the columns and tables of the
 * retired features (public environments, prepared runs, subdomain and DNS imports, approval leases, scheduled scans).
 *
 * The step only changes SQLite. It lists the files of the deleted projects in `store_settings` inside the same transaction, and
 * {@link listPublicProjectFiles} has them removed after the commit: a change that is rolled back loses no file.
 */
import { join } from 'node:path'
import { z } from 'zod'
import { isLabProject } from '../../domain/project-inputs.ts'
import { kovoCredentialsDir } from '../core/config/kovo-paths.ts'
import { CITING_COLUMNS } from '../evidence-citations.ts'
import { keepOpenApprovalRequests } from './store-facade-migrations-parked-approvals.ts'
import { filesOfRun, isSafePathSegment, removeBlobFiles } from './store-session-files.ts'
import type { DbSession, MigrationContext, MigrationStep } from './store-session.ts'

/** `store_settings` key with the files of the deleted projects, until the next start has them on its list. */
const PUBLIC_PROJECT_FILES_SETTING = 'public_project_files_retired'

const strings = z.array(z.string())
const retiredFilesSchema = z.object({
  projectIds: strings,
  credentialIds: strings,
  runs: z.array(
    z.object({
      runId: z.string(),
      tenantId: z.string(),
      sessionIds: strings,
      artifactIds: strings,
    }),
  ),
})
type RetiredFiles = z.output<typeof retiredFilesSchema>

const LEGACY_COLUMNS: readonly (readonly [table: string, columns: readonly string[]])[] = [
  ['projects', ['environment']],
  ['project_assets', ['include_subdomains', 'prepared', 'dns_source']],
  ['runs', ['source_mode', 'environment_mode', 'route_denylist']],
]

interface PublicProject {
  readonly id: string
  readonly workspaceId: string
  readonly name: string
}

/**
 * `environment` alone does not tell: its default is `public`, and a Kovo that no longer wrote the column (form 21) left that default on
 * lab projects too. A project is public only when it also starts from a site outside every lab. One whose sites cannot be read stays.
 */
function publicProjects({ client }: MigrationContext): PublicProject[] {
  return client
    .prepare(
      `SELECT id, workspace_id, name, seeds FROM projects
       WHERE environment = 'public' AND json_valid(seeds) AND json_type(seeds) = 'array'`,
    )
    .all()
    .filter(row => {
      const seeds = strings.safeParse(JSON.parse(String(row.seeds)))
      return seeds.success && !isLabProject({ seeds: seeds.data })
    })
    .map(row => ({
      id: String(row.id),
      workspaceId: String(row.workspace_id),
      name: String(row.name),
    }))
}

/** What the rows say about files on disk. An older form may lack some of the columns: later startup repairs add those. */
function filesOf(ctx: MigrationContext, projectIds: readonly string[]): RetiredFiles {
  const ids = JSON.stringify(projectIds)
  const valuesOf = (table: string, column: string, where: string, value: string): string[] =>
    ctx.existingColumns(table).has(column)
      ? ctx.client
          .prepare(
            `SELECT DISTINCT ${column} AS v FROM ${table} WHERE ${where} AND ${column} IS NOT NULL`,
          )
          .all(value)
          .map(row => String(row.v))
      : []
  const inProjects = 'project_id IN (SELECT value FROM json_each(?))'
  const runs = ctx.client
    .prepare(
      `SELECT r.id, COALESCE(NULLIF(r.tenant_id, 'default'), p.tenant_id, 'default') AS tenant
       FROM runs r JOIN projects p ON p.id = r.project_id WHERE r.${inProjects}`,
    )
    .all(ids)
  return {
    projectIds: [...projectIds],
    credentialIds: valuesOf('personas', 'credential_id', inProjects, ids),
    runs: runs.map(row => {
      const runId = String(row.id)
      const ofRun = (table: string, column: string) => valuesOf(table, column, 'run_id = ?', runId)
      return {
        runId,
        tenantId: String(row.tenant),
        sessionIds: [
          ...new Set(['assignments', 'board_members'].flatMap(table => ofRun(table, 'session_id'))),
        ],
        artifactIds: [
          ...new Set(
            CITING_COLUMNS.filter(entry => entry.directArtifactColumn).flatMap(entry =>
              ofRun(entry.table, entry.column),
            ),
          ),
        ],
      }
    }),
  }
}

/**
 * Deletes the projects with every row below them. An old database may have foreign keys without `ON DELETE CASCADE`, so each table
 * that names a project or a run is cleared by itself, and SQLite checks the keys at the commit. The audit log stays, as for every
 * deleted project.
 */
function deleteProjectRows(ctx: MigrationContext, { projectIds, runs }: RetiredFiles): void {
  const { client } = ctx
  client.exec('PRAGMA defer_foreign_keys = ON')
  const tables = client
    .prepare("SELECT name FROM pragma_table_list WHERE schema = 'main' AND type = 'table'")
    .all()
    .map(row => String(row.name))
    .filter(table => table !== 'tenant_audit_log')
  if (ctx.tableExists('broker_exchanges_fts')) tables.push('broker_exchanges_fts')
  const clear = (column: string, ids: readonly string[]) => {
    for (const table of tables)
      if (ctx.existingColumns(table).has(column))
        client
          .prepare(`DELETE FROM ${table} WHERE ${column} IN (SELECT value FROM json_each(?))`)
          .run(JSON.stringify(ids))
  }
  // The runs go first: the guard of `run_persona_keyring` refuses a delete while its run is there.
  clear('project_id', projectIds)
  clear(
    'run_id',
    runs.map(run => run.runId),
  )
  client
    .prepare('DELETE FROM projects WHERE id IN (SELECT value FROM json_each(?))')
    .run(JSON.stringify(projectIds))
}

function deletePublicProjects(ctx: MigrationContext): void {
  if (!ctx.existingColumns('projects').has('environment')) return
  const projects = publicProjects(ctx)
  if (projects.length === 0) return
  const files = filesOf(
    ctx,
    projects.map(project => project.id),
  )
  deleteProjectRows(ctx, files)
  const now = Date.now()
  const note = ctx.client.prepare(
    `INSERT INTO events (workspace_id, run_id, kind, message, detail, created_at)
     VALUES (?, NULL, 'project.deleted', ?, ?, ?)`,
  )
  for (const { id, workspaceId, name } of projects)
    note.run(
      workspaceId,
      `Deleted project ${name}: Kovo scans only local labs, and this project was for a public site.`,
      JSON.stringify({ projectId: id, projectName: name }),
      now,
    )
  ctx.client
    .prepare(
      `INSERT INTO store_settings (key, value, updated_at) VALUES (?, ?, ?)
       ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
    )
    .run(PUBLIC_PROJECT_FILES_SETTING, JSON.stringify(files), now)
}

export const MVP_CLEANUP_MIGRATION: MigrationStep = {
  version: 22,
  name: 'v22_mvp_cleanup',
  up(ctx) {
    // First: `environment` says which projects are public, and the last part drops it.
    deletePublicProjects(ctx)
    keepOpenApprovalRequests(ctx)
    for (const [table, columns] of LEGACY_COLUMNS) {
      const present = ctx.existingColumns(table)
      for (const column of columns)
        if (present.has(column)) ctx.client.exec(`ALTER TABLE ${table} DROP COLUMN ${column}`)
    }
    ctx.client.exec(`
      DROP TABLE IF EXISTS approval_leases;
      DROP TABLE IF EXISTS approval_requests;
      DROP TABLE IF EXISTS project_schedules;
    `)
  },
}

/**
 * Post-commit half of v22: puts the files of the deleted projects on the list of files to remove, without those that a surviving row
 * still names. The note goes in the same transaction, and the start works the list off.
 */
export function listPublicProjectFiles(session: DbSession): void {
  const { client, directory } = session
  const row = client
    .prepare('SELECT value FROM store_settings WHERE key = ?')
    .get(PUBLIC_PROJECT_FILES_SETTING)
  if (!row) return
  const files = retiredFilesSchema.parse(JSON.parse(String(row.value)))
  const inUse = new Set(
    client
      .prepare(
        'SELECT credential_id AS id FROM personas UNION SELECT credential_id FROM model_providers',
      )
      .all()
      .map(({ id }) => String(id)),
  )
  session.transaction(() => {
    session.filesToRemove.add([
      ...files.runs.flatMap(({ runId, sessionIds, artifactIds }) => {
        const flat = session.filterUnreferencedFlatArtifacts(new Set(artifactIds))
        return filesOfRun(directory, runId, sessionIds, flat)
      }),
      ...files.credentialIds
        .filter(id => isSafePathSegment(id) && !inUse.has(id))
        .map(id => ({
          kind: 'credential' as const,
          path: join(kovoCredentialsDir(directory), id),
        })),
      ...files.projectIds
        .filter(isSafePathSegment)
        .map(id => ({ kind: 'path' as const, path: join(directory, 'repos', id) })),
    ])
    client.prepare('DELETE FROM store_settings WHERE key = ?').run(PUBLIC_PROJECT_FILES_SETTING)
  })
  removeBlobFiles(
    files.runs.flatMap(({ tenantId, artifactIds }) =>
      session.filterUnreferencedTenantBlobs(tenantId, new Set(artifactIds)),
    ),
  )
}
