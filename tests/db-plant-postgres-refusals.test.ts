/**
 * Lab DB plant on Postgres multi-tenant (Rails-shaped) schemas: every table carries `created_at` / `updated_at`
 * `NOT NULL` with no DB default and a required tenant FK (`organization_id NOT NULL`), which used to refuse EVERY owned
 * table `insert_unsatisfiable` (0 planted, N refused on a cleanly attested persona). Rung 1, hermetic, `$0`, < 5s.
 *
 * - The Postgres catalog is read from `pg_constraint` keyed by table OID (`conrelid`): same-named FK constraints on
 *   two tables never multiply into phantom composite keys, and a foreign-schema parent renders schema-qualified.
 * - `insertOwned` fills a required temporal column with the engine's `CURRENT_TIMESTAMP` and a required FK with the
 *   ONE row of its parent table the owner's own FK closure reaches; a required non-temporal non-text column, or an FK
 *   the owner's closure does not pin, still refuses; a closure reaching another tenant root still refuses every table.
 * - The Postgres-dialect SQL the port emits runs over node:sqlite (hex text literals and JSON aggregates rewritten),
 *   against a scripted Postgres catalog of the same schema.
 * - `scripts/kovo-db-plant.mts --auto` (real process, PATH `docker` shim) reports the `refusalsByReason` histogram.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { after, describe, test } from 'node:test'
import { DatabaseSync } from 'node:sqlite'
import {
  createDbPlant,
  type DbConnection,
  type DbPlantExecutor,
} from '../src/server/runtime/lab/db-plant.ts'
import { runLabDbPlantStartup } from '../src/server/runtime/lab/lab-db-plant-startup.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const signal = new AbortController().signal
const root = mkdtempSync(join(tmpdir(), 'kovo-db-plant-pg-'))
after(() => rmSync(root, { recursive: true, force: true }))

const STAMPS = 'created_at TIMESTAMP NOT NULL, updated_at TIMESTAMP NOT NULL'

/** Rails multi-tenant shape: users belong to one organization; `ownerOfOrg` adds a creator FK back to users. */
function seed(file: string, ownerOfOrg: boolean): void {
  const db = new DatabaseSync(file, { enableForeignKeyConstraints: false })
  db.exec(`
    CREATE TABLE organizations (id INTEGER PRIMARY KEY, name VARCHAR(255),
      ${ownerOfOrg ? 'owner_id INTEGER REFERENCES users(id),' : ''} ${STAMPS});
    CREATE TABLE users (id INTEGER PRIMARY KEY, organization_id INTEGER NOT NULL REFERENCES organizations(id),
      email VARCHAR(255) NOT NULL, ${STAMPS});
    CREATE TABLE projects (id INTEGER PRIMARY KEY, organization_id INTEGER NOT NULL REFERENCES organizations(id),
      user_id INTEGER NOT NULL REFERENCES users(id), name VARCHAR(255), ${STAMPS});
    CREATE TABLE ledgers (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
      amount_cents INTEGER NOT NULL, memo TEXT, ${STAMPS});
    CREATE TABLE tasks (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
      project_id INTEGER NOT NULL REFERENCES projects(id), title TEXT, ${STAMPS});
    INSERT INTO organizations (id, name, ${ownerOfOrg ? 'owner_id, ' : ''}created_at, updated_at)
      VALUES (1, 'org a', ${ownerOfOrg ? '9, ' : ''}'2026-01-01', '2026-01-01'),
             (2, 'org b', ${ownerOfOrg ? '9, ' : ''}'2026-01-01', '2026-01-01');
    INSERT INTO users VALUES (1, 1, 'alice@a.test', '2026-01-01', '2026-01-01'),
      (2, 2, 'bob@b.test', '2026-01-01', '2026-01-01'), (9, 1, 'root@a.test', '2026-01-01', '2026-01-01');
  `)
  db.close()
}

/** The Postgres catalog JSON of `seed`'s schema (what the `pg_constraint` / `information_schema` queries render). */
function pgCatalog(ownerOfOrg: boolean) {
  const col = (t: string, c: string, ty: string, cls: string, req: boolean) => ({
    t,
    c,
    ty,
    len: ty === 'character varying' ? 255 : null,
    cls,
    fill: req ? 'required' : c === 'id' ? 'engine_filled' : 'nullable',
  })
  const stamps = (t: string) => [
    col(t, 'created_at', 'timestamp without time zone', 'temporal', true),
    col(t, 'updated_at', 'timestamp without time zone', 'temporal', true),
  ]
  const id = (t: string) => col(t, 'id', 'bigint', 'other', false)
  const fkCol = (t: string, c: string, req: boolean) => col(t, c, 'bigint', 'other', req)
  // Rails `fk_rails_*` names are per table; Postgres only requires FK names to be unique per table, so two tables
  // sharing `user_fk` must stay two single-column keys (an information_schema name join made them "composite").
  const fk = (t: string, k: string, c: string, rt: string) => ({ t, k, seq: 1, c, rt, rc: 'id' })
  return {
    columns: [
      id('organizations'),
      col('organizations', 'name', 'character varying', 'text', false),
      ...(ownerOfOrg ? [fkCol('organizations', 'owner_id', false)] : []),
      ...stamps('organizations'),
      id('users'),
      fkCol('users', 'organization_id', true),
      col('users', 'email', 'character varying', 'text', true),
      ...stamps('users'),
      id('projects'),
      fkCol('projects', 'organization_id', true),
      fkCol('projects', 'user_id', true),
      col('projects', 'name', 'character varying', 'text', false),
      ...stamps('projects'),
      id('ledgers'),
      fkCol('ledgers', 'user_id', true),
      col('ledgers', 'amount_cents', 'integer', 'other', true),
      col('ledgers', 'memo', 'text', 'text', false),
      ...stamps('ledgers'),
      id('tasks'),
      fkCol('tasks', 'user_id', true),
      fkCol('tasks', 'project_id', true),
      col('tasks', 'title', 'text', 'text', false),
      ...stamps('tasks'),
    ],
    primaryKeys: ['organizations', 'users', 'projects', 'ledgers', 'tasks'].map(t => ({
      t,
      c: 'id',
      seq: 1,
    })),
    foreignKeys: [
      ...(ownerOfOrg ? [fk('organizations', 'owner_fk', 'owner_id', 'users')] : []),
      fk('users', 'org_fk', 'organization_id', 'organizations'),
      fk('projects', 'org_fk', 'organization_id', 'organizations'),
      fk('projects', 'user_fk', 'user_id', 'users'),
      fk('ledgers', 'user_fk', 'user_id', 'users'),
      fk('tasks', 'user_fk', 'user_id', 'users'),
      fk('tasks', 'project_fk', 'project_id', 'projects'),
    ],
  }
}

/** Postgres-dialect DML / SELECT the port emits, rewritten to node:sqlite (hex text literals, JSON aggregates). */
function sqliteOfPostgres(sql: string): string {
  return sql
    .replace(/convert_from\(decode\('([0-9a-f]*)', 'hex'\), 'UTF8'\)/g, "CAST(X'$1' AS TEXT)")
    .replace(/\b(FROM|UPDATE) ONLY /g, '$1 ')
    .replaceAll('COALESCE(json_agg(', 'COALESCE(json_group_array(')
    .replaceAll('json_build_object(', 'json_object(')
    .replaceAll("'[]'::json", "'[]'")
    .replaceAll(' COLLATE "C"', ' COLLATE BINARY')
    .replaceAll(' COLLATE "default"', '')
}

interface PgLab {
  readonly exec: DbPlantExecutor
  readonly argvLog: string[][]
  readonly catalogSql: Map<string, string>
}

/** `ps` / `inspect` of one Postgres compose container, then `exec <ctr> psql ... --command=<sql>` over node:sqlite. */
function pgLab(file: string, ownerOfOrg: boolean): PgLab {
  const catalog = pgCatalog(ownerOfOrg)
  const argvLog: string[][] = []
  const catalogSql = new Map<string, string>()
  const exec: DbPlantExecutor = {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      argvLog.push([...argv])
      if (argv[0] === 'ps') return 'ctr-pg'
      if (argv[0] === 'inspect') {
        const env = ['POSTGRES_USER=app', 'POSTGRES_DB=app', 'POSTGRES_PASSWORD=lab-only']
        return JSON.stringify(['/lab-db-1', env, '/'])
      }
      assert.ok(argv.includes('psql'), JSON.stringify(argv))
      const sql = argv.at(-1)!.replace(/^--command=/, '')
      if (sql.includes('pg_index')) return '[]'
      for (const [what, needle] of [
        ['foreignKeys', "contype = 'f'"],
        ['primaryKeys', "contype = 'p'"],
        ['columns', 'attisdropped'],
      ] as const) {
        if (!sql.includes(needle)) continue
        catalogSql.set(what, sql)
        return JSON.stringify(catalog[what])
      }
      const db = new DatabaseSync(file)
      try {
        const lite = sqliteOfPostgres(sql)
        if (!lite.startsWith('SELECT')) {
          db.exec(lite)
          return ''
        }
        return String(Object.values(db.prepare(lite).get() ?? {})[0] ?? '')
      } finally {
        db.close()
      }
    },
  }
  return { exec, argvLog, catalogSql }
}

const PG: DbConnection = {
  engine: 'postgres',
  container: 'ctr-pg',
  user: 'app',
  database: 'app',
  auth: { kind: 'password_env', password: 'lab-only' },
}
const alice = { table: 'users', pk: '1' }
const insertReq = (table: string, column: string) =>
  ({
    table,
    column,
    owner: alice,
    scope: { kind: 'cross_tenant', tenantRoot: alice },
  }) as const

describe('DbPlant Postgres catalog (pg_constraint by table OID)', () => {
  test('same-named FK constraints on two tables stay single-column keys; foreign schemas qualify', async () => {
    const file = join(root, 'catalog.db')
    seed(file, false)
    const lab = pgLab(file, false)
    const graph = await createDbPlant(PG, lab.exec).introspect(signal)
    for (const table of ['projects', 'ledgers', 'tasks'])
      assert.deepEqual(graph.tables.get(table)?.compositeForeignKeys, [], table)
    assert.deepEqual(graph.tables.get('projects')?.foreignKeys, [
      { column: 'organization_id', target: 'in_graph', refTable: 'organizations', refColumn: 'id' },
      { column: 'user_id', target: 'in_graph', refTable: 'users', refColumn: 'id' },
    ])
    assert.equal(graph.tables.get('users')?.columns.get('created_at')?.valueClass, 'temporal')
    const fkSql = lab.catalogSql.get('foreignKeys')!
    const pkSql = lab.catalogSql.get('primaryKeys')!
    for (const sql of [fkSql, pkSql]) {
      assert.ok(sql.includes('pg_catalog.pg_constraint'), sql)
      assert.ok(sql.includes('cl.oid = con.conrelid'), 'constraints are keyed by table OID')
      assert.ok(
        !sql.includes('key_column_usage'),
        'no constraint-name join over information_schema',
      )
    }
    const qualified = "quote_ident(rns.nspname) || '.' || quote_ident(rcl.relname)"
    assert.ok(fkSql.includes(qualified), 'foreign-schema parents qualify')
    assert.ok(fkSql.includes('pc.conrelid = con.conrelid'), 'partition FK clones are skipped')
  })
})

describe('DbPlant.insertOwned on a Rails-shaped Postgres schema', () => {
  test('timestamps take CURRENT_TIMESTAMP, the tenant FK the owner closure row; the row is planted', async () => {
    const file = join(root, 'rails.db')
    seed(file, false)
    const plant = createDbPlant(PG, pgLab(file, false).exec)
    const [out] = await plant.insertOwned([insertReq('projects', 'name')], signal)
    assert.equal(out?.kind, 'planted', JSON.stringify(out))
    if (out?.kind !== 'planted') return
    const db = new DatabaseSync(file)
    const row = db.prepare('SELECT * FROM projects WHERE id = ?').get(out.canary.cell.pk)
    db.close()
    assert.equal(row?.['organization_id'], 1, "alice's own organization, read from her closure")
    assert.equal(row?.['user_id'], 1)
    assert.equal(row?.['name'], out.canary.plaintext)
    assert.ok(typeof row?.['created_at'] === 'string' && row['created_at'] === row['updated_at'])
  })

  test('a required non-temporal value and an FK the owner closure does not pin still refuse', async () => {
    const file = join(root, 'refusals.db')
    seed(file, false)
    const plant = createDbPlant(PG, pgLab(file, false).exec)
    for (const [table, column] of [
      ['ledgers', 'memo'],
      ['tasks', 'title'],
    ] as const)
      assert.deepEqual(await plant.insertOwned([insertReq(table, column)], signal), [
        { kind: 'refused', reason: 'insert_unsatisfiable' },
      ])
    const db = new DatabaseSync(file)
    const n = db
      .prepare('SELECT (SELECT count(*) FROM ledgers) + (SELECT count(*) FROM tasks) AS n')
      .get()
    db.close()
    assert.equal(n?.['n'], 0, 'nothing is written for a refused table')
  })

  test('an organization whose creator FK reaches another user refuses every table (never planted)', async () => {
    const file = join(root, 'shared-org.db')
    seed(file, true)
    const plant = createDbPlant(PG, pgLab(file, true).exec)
    assert.deepEqual(await plant.insertOwned([insertReq('projects', 'name')], signal), [
      { kind: 'refused', reason: 'multi_tenant_closure' },
    ])
    const db = new DatabaseSync(file)
    assert.equal(db.prepare('SELECT count(*) AS n FROM projects').get()?.['n'], 0)
    db.close()
  })
})

describe('runLabDbPlantStartup over a Postgres lab container', () => {
  test('a cleanly attested persona plants its owned Rails rows (not 0 planted / all refused)', async () => {
    const file = join(root, 'startup.db')
    seed(file, false)
    const lab = pgLab(file, false)
    const outcome = await runLabDbPlantStartup({
      exec: lab.exec,
      scope: { kind: 'compose_project', project: 'lab', runtime: 'docker' },
      personas: [
        { handle: 'org_a_low_priv_token', tenant: 'tenant-a', identities: ['alice@a.test'] },
        { handle: 'org_b_low_priv_token', tenant: 'tenant-b', identities: ['bob@b.test'] },
      ],
      signal,
    })
    assert.equal(outcome.kind, 'planted', JSON.stringify(outcome))
    if (outcome.kind !== 'planted') return
    assert.deepEqual(
      outcome.databases[0]!.rows.map(r => [
        r.ownerPersona,
        r.table,
        r.status === 'refused' ? r.reason : r.status,
      ]),
      [
        ['org_a_low_priv_token', 'ledgers', 'insert_unsatisfiable'],
        ['org_a_low_priv_token', 'projects', 'planted'],
        ['org_a_low_priv_token', 'tasks', 'insert_unsatisfiable'],
        ['org_b_low_priv_token', 'ledgers', 'insert_unsatisfiable'],
        ['org_b_low_priv_token', 'projects', 'planted'],
        ['org_b_low_priv_token', 'tasks', 'insert_unsatisfiable'],
      ],
    )
    assert.ok(lab.argvLog.some(a => a.includes('psql') && a.includes('PGPASSWORD=lab-only')))
  })
})

// ------------------------------------------------------------------------------------------------ real process

const ORIGIN = 'http://127.0.0.1:4310'
const CONTAINER_DB_FILE = '/srv/app/data/app.db'

/** PATH `docker` shim: one compose container whose env names a SQLite file; `exec sqlite3` runs node:sqlite. */
function installShim(dir: string, dbFile: string): void {
  const shim = join(dir, 'docker')
  writeFileSync(
    shim,
    `#!/usr/bin/env node
const { DatabaseSync } = require('node:sqlite')
const argv = process.argv.slice(2)
if (argv[0] === 'ps') { process.stdout.write(argv.includes('label=com.docker.compose.project=lab') ? 'ctr-app\\n' : ''); process.exit(0) }
if (argv[0] === 'inspect') { process.stdout.write(JSON.stringify(['/lab-app-1', ['DATABASE_URL=sqlite://${CONTAINER_DB_FILE}'], '/srv'])); process.exit(0) }
if (argv[0] !== 'exec' || argv[2] !== 'sqlite3') process.exit(7)
const db = new DatabaseSync(${JSON.stringify(dbFile)})
const sql = argv.at(-1)
if (sql.startsWith('SELECT')) process.stdout.write(String(Object.values(db.prepare(sql).get() || {})[0] ?? ''))
else db.exec(sql)
db.close()
`,
  )
  chmodSync(shim, 0o755)
}

describe('scripts/kovo-db-plant.mts --auto refusalsByReason (real process, PATH engine shim)', () => {
  test('the JSON report and the summary line name every refusal reason with its count', async t => {
    const dir = mkdtempSync(join(root, 'cli-'))
    const dbFile = join(dir, 'lab.sqlite')
    const db = new DatabaseSync(dbFile)
    db.exec(`
      CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL);
      CREATE TABLE notes (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), body TEXT);
      CREATE TABLE threads (id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES users(id), subject TEXT,
        archived BOOLEAN NOT NULL);
      INSERT INTO users VALUES (1, 'user-a@bench.local'), (2, 'user-b@bench.local');
    `)
    db.close()
    installShim(dir, dbFile)
    const entry = (handle: string, tenantRef: string, email: string) => ({
      handle,
      email,
      roleLabel: 'member',
      tenantRef,
      authKind: 'bearer',
      originAllowlist: [ORIGIN],
      secret: `secret-${handle}-9f3c`,
    })
    const input = join(dir, 'personas.json')
    const bundle = {
      version: 1,
      personas: [
        entry('user_a', 'tenant-a', 'user-a@bench.local'),
        entry('user_b', 'tenant-b', 'user-b@bench.local'),
      ],
    }
    writeFileSync(input, JSON.stringify(bundle), { mode: 0o600 })
    chmodSync(input, 0o600)
    const run = (extra: string[]) =>
      spawnAsync(
        t,
        process.execPath,
        [
          'scripts/kovo-db-plant.mts',
          '--auto',
          '--plant',
          '--personas',
          input,
          '--compose-project',
          'lab',
        ].concat(extra),
        {
          cwd: process.cwd(),
          env: {
            ...process.env,
            NODE_TEST_CONTEXT: '',
            PATH: `${dir}${delimiter}${process.env.PATH ?? ''}`,
            DOCKER_HOST: `unix://${join(dir, 'docker.sock')}`,
          },
          signal: t.signal,
        },
      )
    const json = await run(['--json', '--write-personas', join(dir, 'out.json')])
    assert.equal(json.status, 0, json.stderr)
    const report = JSON.parse(json.stdout.trim()) as Record<string, unknown>
    assert.deepEqual(report['telemetry'], {
      rowsPlanted: 2,
      rowsRefused: 2,
      wave2RowsPlanted: 0,
      rowsWithCustody: 2,
      sequencesBumped: 0,
      engines: ['sqlite'],
    })
    assert.deepEqual(report['refusalsByReason'], { insert_unsatisfiable: 2 })
    const text = await run(['--write-personas', join(dir, 'out2.json')])
    assert.equal(text.status, 0, text.stderr)
    assert.ok(
      text.stdout.includes(
        'MATRIX-WIRE: a  planted 2, refused 2 (sqlite)  refusals: insert_unsatisfiable=2',
      ),
      text.stdout,
    )
  })
})
