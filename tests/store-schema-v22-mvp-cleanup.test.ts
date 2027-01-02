/**
 * Step v22 deletes the projects for public sites with their files, then the columns and tables of the retired features. A lab
 * project stays whole, also one that only carries the default `environment = 'public'` of a Kovo that no longer wrote it.
 */
import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { STORE_SCHEMA_VERSION, tenantBlobFile } from '../src/server/storage/store-session.ts'
import { Store } from '../src/server/store.ts'

const NOW = 1_700_000_000_000
const PUBLIC_SITE = 'https://app-a.example.test'
const LAB_SITE = 'http://app-b.localhost:3000'
const PENDING_FILES = 'public_project_files_retired'

const LEGACY_COLUMNS = {
  projects: ['environment'],
  project_assets: ['include_subdomains', 'prepared', 'dns_source'],
  runs: ['source_mode', 'environment_mode', 'route_denylist'],
} as const
const LEGACY_TABLES = ['approval_leases', 'approval_requests', 'project_schedules'] as const

function dataDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-store-v22-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function openStore(t: TestContext, dir: string, readOnly = false): Store {
  const store = new Store(dir, { autoRecover: false, readOnly })
  t.after(() => store.close())
  return store
}

const blobId = (text: string) => `blob-${createHash('sha256').update(text).digest('hex')}`
const SHARED_BLOB = blobId('an answer that every seeded project got')

interface SeededProject {
  readonly id: string
  readonly runId: string
  /** Files that only this project names. */
  readonly files: readonly string[]
}

function seedProject(
  db: DatabaseSync,
  dir: string,
  id: string,
  { environment, seeds }: { environment: string; seeds: readonly string[] },
): SeededProject {
  const [runId, credential, session, evidence] = ['run', 'cred', 'sess', 'ev'].map(
    kind => `${kind}-${id}`,
  ) as [string, string, string, string]
  const own = blobId(id)
  const json = JSON.stringify(seeds)
  db.prepare(
    `INSERT INTO projects (id, workspace_id, tenant_id, name, environment, seeds, default_scope, created_at)
     VALUES (?, 'ws-1', 'tenant-a', ?, ?, ?, ?, ${NOW})`,
  ).run(id, id, environment, json, json)
  db.prepare(
    `INSERT INTO project_assets (id, project_id, origin, source, third_party, include_subdomains, prepared, dns_source)
     VALUES (?, ?, ?, 'Seed host', 0, 1, '{}', 'zone')`,
  ).run(`asset-${id}`, id, seeds[0] ?? LAB_SITE)
  db.prepare(
    `INSERT INTO personas (id, project_id, workspace_id, handle, role_label, origin_allowlist, auth_kind, credential_id,
       canary_markers, created_at)
     VALUES (?, ?, 'ws-1', 'alice', 'Member', '[]', 'bearer', ?, '[]', ${NOW})`,
  ).run(`persona-${id}`, id, credential)
  db.prepare(
    `INSERT INTO runs (id, project_id, workspace_id, original_goal, goal, goal_revision, scope_revision, coordinator_id, phase,
       status, approved_persona_ids, candidates, approved, source_mode, environment_mode, route_denylist, created_at)
     VALUES (?, ?, 'ws-1', 'Audit', 'Audit', 1, 1, 'coord', 'complete', 'complete', '[]', '[]', '[]', 'prepared',
       'prod_readonly', '["/admin"]', ${NOW})`,
  ).run(runId, id)
  db.prepare(
    `INSERT INTO assignments (id, run_id, phase, status, scope_revision, goal_revision, session_id, parent_fact_ids,
       source_origins, title, objective, created_at)
     VALUES (?, ?, 'investigation', 'complete', 1, 1, ?, '[]', '[]', 'Step', 'Obj', ${NOW})`,
  ).run(`assign-${id}`, runId, session)
  for (const body of [own, SHARED_BLOB])
    db.prepare(
      `INSERT INTO broker_exchanges (id, run_id, assignment_id, scope_revision, origin, final_origin, redirect_origins, method,
         path_and_query, status, media_type, req_headers, resp_headers, body_preview, body_artifact_id, body_sha256,
         extent, duration_ms, created_at)
       VALUES (?, ?, ?, 1, 'o', 'o', '[]', 'GET', '/', 200, 'text/plain', '{}', '{}', '', ?, 'x', 'whole', 1, ${NOW})`,
    ).run(randomUUID(), runId, `assign-${id}`, body)
  db.prepare(
    `INSERT INTO evidence (id, run_id, assignment_id, scope_revision, goal_revision, title, kind, created_at)
     VALUES (?, ?, ?, 1, 1, 'Proof', 'exchange', ${NOW})`,
  ).run(evidence, runId, `assign-${id}`)
  db.prepare(
    `INSERT INTO approval_requests (id, run_id, assignment_id, scope_revision, origin, method, path_and_query, rationale,
       request_preview, status, expires_at, created_at)
     VALUES (?, ?, ?, 1, 'o', 'POST', '/', 'r', 'p', 'denied', ${NOW}, ${NOW})`,
  ).run(randomUUID(), runId, `assign-${id}`)
  db.prepare(
    `INSERT INTO approval_leases (id, run_id, scope_revision, origin, method, route_pattern, status, created_by, created_at,
       updated_at)
     VALUES (?, ?, 1, 'o', 'POST', '/', 'revoked', 'operator', ${NOW}, ${NOW})`,
  ).run(randomUUID(), runId)
  db.prepare('INSERT INTO project_schedules (project_id, updated_at) VALUES (?, ?)').run(id, NOW)
  db.prepare(
    `INSERT INTO tenant_audit_log (id, tenant_id, run_id, actor, action, resource_kind, outcome, detail, prev_hash, entry_hash,
       created_at)
     VALUES (?, 'tenant-a', ?, 'a', 'b', 'run', 'ok', '{}', ?, 'h', ${NOW})`,
  ).run(randomUUID(), runId, `prev-${id}`)

  const files = [
    join(dir, 'repos', id, 'app', 'index.ts'),
    join(dir, 'credentials', credential),
    join(dir, 'credentials', `${credential}.headers`),
    join(dir, 'artifacts', runId, 'aa', 'body.txt'),
    join(dir, 'artifacts', `${evidence}.txt`),
    join(dir, 'runs', runId, 'state.json'),
    join(dir, 'agent-sessions', `${session}.sqlite`),
    tenantBlobFile(dir, 'tenant-a', own),
  ]
  for (const file of [...files, tenantBlobFile(dir, 'tenant-a', SHARED_BLOB)]) {
    mkdirSync(dirname(file), { recursive: true, mode: 0o700 })
    writeFileSync(file, 'x', { mode: 0o600 })
  }
  return { id, runId, files }
}

/** A database of form 21 with what its scheduler added, and the connection to seed it. */
function form21(dir: string, seed: (db: DatabaseSync) => void): void {
  const db = new DatabaseSync(join(dir, 'kovo.sqlite'))
  try {
    Store.runMigrations(
      db,
      Store.migrations.filter(step => step.version <= 21),
    )
    db.exec(`
      CREATE TABLE project_schedules (
        project_id TEXT PRIMARY KEY NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
        updated_at INTEGER NOT NULL
      );
      INSERT INTO workspaces (id, name, actor_id, created_at) VALUES ('ws-1', 'Old', 'actor-1', ${NOW});`)
    seed(db)
  } finally {
    db.close()
  }
}

/** A foreign key of an older Kovo: without `ON DELETE CASCADE`. */
function withoutCascade(db: DatabaseSync, table: string): void {
  const { sql } = db.prepare('SELECT sql FROM sqlite_master WHERE name = ?').get(table) as {
    sql: string
  }
  const old = sql.replaceAll(' ON DELETE CASCADE', '')
  assert.notEqual(old, sql)
  db.exec(`PRAGMA foreign_keys = OFF; PRAGMA legacy_alter_table = ON; DROP TABLE ${table}; ${old};
    PRAGMA legacy_alter_table = OFF; PRAGMA foreign_keys = ON`)
}

function legacyLeft(db: Pick<DatabaseSync, 'prepare'>): string[] {
  const columns = Object.entries(LEGACY_COLUMNS).flatMap(([table, names]) => {
    const present = new Set(
      db
        .prepare('SELECT name FROM pragma_table_info(?)')
        .all(table)
        .map(row => row.name),
    )
    return names.filter(name => present.has(name)).map(name => `${table}.${name}`)
  })
  const tables = LEGACY_TABLES.filter(
    name => db.prepare('SELECT 1 FROM sqlite_master WHERE name = ?').get(name) !== undefined,
  )
  return [...columns, ...tables]
}

const count = (store: Store, sql: string, ...args: string[]) =>
  Number(store.client.prepare(sql).get(...args)?.n)

function assertUpgraded(
  store: Store,
  dir: string,
  gone: SeededProject,
  kept: readonly SeededProject[],
): void {
  assert.equal(store.client.prepare('PRAGMA user_version').get()?.user_version, 24)
  assert.deepEqual(legacyLeft(store.client), [])
  assert.deepEqual(
    store.client
      .prepare('SELECT id FROM projects ORDER BY id')
      .all()
      .map(row => row.id),
    kept.map(({ id }) => id).toSorted(),
  )
  for (const table of ['assignments', 'broker_exchanges', 'evidence']) {
    const rows = `SELECT count(*) AS n FROM ${table} WHERE run_id = ?`
    assert.equal(count(store, rows, gone.runId), 0, table)
    for (const { runId } of kept) assert.ok(count(store, rows, runId) > 0, table)
  }
  for (const table of ['runs', 'personas', 'project_assets']) {
    const rows = `SELECT count(*) AS n FROM ${table} WHERE project_id = ?`
    assert.equal(count(store, rows, gone.id), 0, table)
    for (const { id } of kept) assert.equal(count(store, rows, id), 1, table)
  }
  assert.deepEqual(store.client.prepare('PRAGMA foreign_key_check').all(), [])
  const audit = 'SELECT count(*) AS n FROM tenant_audit_log WHERE run_id = ?'
  assert.equal(count(store, audit, gone.runId), 1, 'the audit log stays')
  const told = store.client
    .prepare("SELECT json_extract(detail, '$.projectId') AS id FROM events WHERE kind = ?")
    .all('project.deleted')
  assert.deepEqual(
    told.map(row => row.id),
    [gone.id],
  )

  assert.deepEqual(
    gone.files.filter(file => existsSync(file)),
    [],
  )
  assert.equal(existsSync(join(dir, 'repos', gone.id)), false)
  for (const { files } of kept)
    assert.deepEqual(
      files.filter(file => !existsSync(file)),
      [],
    )
  assert.equal(
    existsSync(tenantBlobFile(dir, 'tenant-a', SHARED_BLOB)),
    kept.length > 0,
    'an answer that two projects share stays while one of them is there',
  )
  assert.equal(
    count(store, 'SELECT count(*) AS n FROM store_settings WHERE key = ?', PENDING_FILES),
    0,
  )
}

test('from form 21, public projects go with their rows and files, and lab projects stay whole', t => {
  const dir = dataDir(t)
  let gone!: SeededProject
  const kept: SeededProject[] = []
  form21(dir, db => {
    gone = seedProject(db, dir, 'public', { environment: 'public', seeds: [PUBLIC_SITE] })
    kept.push(seedProject(db, dir, 'lab', { environment: 'local-lab', seeds: [LAB_SITE] }))
    // As form 21 stored every new project: nothing wrote the column, so its default stands.
    kept.push(seedProject(db, dir, 'lab-by-seeds', { environment: 'public', seeds: [LAB_SITE] }))
  })
  const store = openStore(t, dir)
  assert.deepEqual(store.migrationReport.applied, [
    { version: 22, name: 'v22_mvp_cleanup' },
    { version: 23, name: 'v23_run_llm_costs' },
    { version: 24, name: 'v24_parked_approvals_and_write_rules' },
  ])
  assertUpgraded(store, dir, gone, kept)
  assert.equal(store.project('lab').name, 'lab')
  store.close()
  assert.deepEqual(openStore(t, dir).migrationReport.applied, [])
})

test('foreign keys of an older Kovo, without a cascade, do not stop the step', t => {
  const dir = dataDir(t)
  let gone!: SeededProject
  const kept: SeededProject[] = []
  form21(dir, db => {
    for (const table of ['project_assets', 'personas', 'runs', 'assignments', 'evidence'])
      withoutCascade(db, table)
    gone = seedProject(db, dir, 'public', { environment: 'public', seeds: [PUBLIC_SITE] })
    kept.push(seedProject(db, dir, 'lab', { environment: 'local-lab', seeds: [LAB_SITE] }))
  })
  assertUpgraded(openStore(t, dir), dir, gone, kept)
})

test('a server that ended between the commit and the sweep leaves the files to the next start', t => {
  const dir = dataDir(t)
  let gone!: SeededProject
  form21(dir, db => {
    gone = seedProject(db, dir, 'public', { environment: 'public', seeds: [PUBLIC_SITE] })
  })
  const db = new DatabaseSync(join(dir, 'kovo.sqlite'))
  Store.runMigrations(db)
  db.close()
  assert.ok(
    gone.files.every(file => existsSync(file)),
    'the step itself touches no file',
  )
  assertUpgraded(openStore(t, dir), dir, gone, [])
})

test('a step that fails rolls back: rows, columns and files are as before', t => {
  const dir = dataDir(t)
  let project!: SeededProject
  form21(dir, db => {
    project = seedProject(db, dir, 'public', { environment: 'public', seeds: [PUBLIC_SITE] })
    db.exec('CREATE INDEX blocks_the_drop ON runs (route_denylist)')
  })
  assert.throws(() => new Store(dir, { autoRecover: false }), /Migration v22/)
  assert.ok(project.files.every(file => existsSync(file)))
  const db = new DatabaseSync(join(dir, 'kovo.sqlite'), { readOnly: true })
  t.after(() => db.close())
  assert.equal(db.prepare('PRAGMA user_version').get()?.user_version, 21)
  assert.equal(db.prepare('SELECT count(*) AS n FROM projects').get()?.n, 1)
  assert.equal(legacyLeft(db).length, 10)
})

test('a new database reaches the newest form without the legacy columns and tables', t => {
  const store = openStore(t, dataDir(t))
  assert.equal(STORE_SCHEMA_VERSION, 24)
  assert.equal(store.client.prepare('PRAGMA user_version').get()?.user_version, 24)
  assert.deepEqual(legacyLeft(store.client), [])
})

test('a database that already lost some of the columns and tables is taken to form 22', t => {
  const dir = dataDir(t)
  form21(dir, db =>
    db.exec(`ALTER TABLE projects DROP COLUMN environment; ALTER TABLE runs DROP COLUMN source_mode;
      DROP TABLE approval_leases; DROP TABLE project_schedules`),
  )
  assert.deepEqual(legacyLeft(openStore(t, dir).client), [])
})

test('a read-only open of form 21 reads it and changes nothing; a writable schema check refuses a legacy column', t => {
  const dir = dataDir(t)
  // A start of that Kovo also added what is beside the numbered steps, so a whole start comes first, then the older form.
  openStore(t, dir).close()
  const db = new DatabaseSync(join(dir, 'kovo.sqlite'))
  db.exec(`
    ALTER TABLE projects ADD COLUMN environment TEXT NOT NULL DEFAULT 'public';
    ALTER TABLE project_assets ADD COLUMN include_subdomains INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE project_assets ADD COLUMN prepared TEXT;
    ALTER TABLE project_assets ADD COLUMN dns_source TEXT;
    ALTER TABLE runs ADD COLUMN source_mode TEXT NOT NULL DEFAULT 'public';
    ALTER TABLE runs ADD COLUMN environment_mode TEXT NOT NULL DEFAULT 'prod_readonly';
    ALTER TABLE runs ADD COLUMN route_denylist TEXT NOT NULL DEFAULT '[]';
    CREATE TABLE approval_requests (id TEXT PRIMARY KEY NOT NULL, host_floor TEXT);
    PRAGMA user_version = 21;
    INSERT INTO projects (id, workspace_id, name, seeds, default_scope, created_at)
      SELECT 'old', id, 'Old', '["${PUBLIC_SITE}"]', '[]', ${NOW} FROM workspaces;`)
  assert.throws(() => Store.verifySchema(db), /unexpected column "projects\.environment"/)
  db.close()

  const store = openStore(t, dir, true)
  assert.equal(store.migrationReport.toVersion, 21)
  assert.equal(store.project('old').name, 'Old')
  assert.equal(legacyLeft(store.client).length, 8)
})
