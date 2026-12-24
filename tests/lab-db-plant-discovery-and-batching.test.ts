/**
 * Lab-startup DB plant host-only recall: engine auto-detection, multi-database Postgres, SQLite mount / placeholder
 * discovery and batched SQL. Rung 1, hermetic, `$0`, < 5s:
 *   - `scripts/kovo-db-plant.mts --auto` without `--runtime` (real process, PATH engine shim): the endpoint serving
 *     running containers wins (rootless Podman socket over an empty default socket), its engine classified from its
 *     own `info` document; a declared engine CLI (`KOVO_DOCKER_BIN`) skips the probe; any other CLI is a usage error;
 *   - a Postgres server whose `POSTGRES_DB` holds no table is planted in its other database (catalog-enumerated);
 *   - SQLite files are found in writable mounts and the working directory (one `find`, read-only mounts skipped), and an
 *     env path with an unexpanded `%placeholder%` segment resolves to the discovered file with its literal tail;
 *   - every read rides one `UNION ALL` select and every insert one write exec (> 10x fewer engine execs than SQL
 *     statements), while a row the engine rejects mid-batch refuses only itself (`insert_rejected`).
 */
import assert from 'node:assert/strict'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { after, describe, test, type TestContext } from 'node:test'
import { DatabaseSync } from 'node:sqlite'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import {
  type LabPlantPersona,
  runLabDbPlantStartup,
} from '../src/server/runtime/lab/lab-db-plant-startup.ts'
import { loadPersonaBundleFile } from '../src/server/runtime/lab/persona-bundle.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const signal = new AbortController().signal
const root = mkdtempSync(join(tmpdir(), 'kovo-lab-db-discovery-'))
after(() => rmSync(root, { recursive: true, force: true }))

/** Users + one owned table per name in `owned` (each `<name>.user_id -> users.id`, a text `body`). */
function seed(file: string, owned: readonly string[], extra = ''): void {
  const db = new DatabaseSync(file)
  db.exec(`
    CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL, name TEXT);
    INSERT INTO users VALUES (1, 'user-a@bench.local', 'A'), (2, 'user-b@bench.local', 'B'),
      (3, 'user-c@bench.local', 'C');
    ${owned.map(t => `CREATE TABLE ${t} (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), body TEXT);`).join('\n')}
    ${extra}
  `)
  db.close()
}

/** One `exec <ctr> sqlite3 ... <file> <sql>` over node:sqlite (fail-stop multi-statement writes, like `-bail`). */
function runSqlite(dbFile: string, sql: string): string {
  const db = new DatabaseSync(dbFile)
  try {
    if (!sql.startsWith('SELECT')) {
      db.exec(sql)
      return ''
    }
    return String(Object.values(db.prepare(sql).get() ?? {})[0] ?? '')
  } finally {
    db.close()
  }
}

const persona = (handle: string, tenant: string, identities: string[]): LabPlantPersona => ({
  handle,
  tenant,
  identities,
})

// ------------------------------------------------------------------------------------------------ batching

describe('batched SQL execution', () => {
  const OWNED = Array.from({ length: 12 }, (_, i) => `owned_${String(i).padStart(2, '0')}`)

  async function plantBatched(extra: string) {
    const dbFile = join(mkdtempSync(join(root, 'batch-')), 'lab.sqlite')
    seed(dbFile, OWNED, extra)
    const log: string[][] = []
    const exec: DbPlantExecutor = {
      async run(argv) {
        assertSandboxRuleArgv(argv, 'lab')
        log.push([...argv])
        if (argv[0] === 'ps') return 'ctr-app\n'
        if (argv[0] === 'inspect')
          return JSON.stringify(['/lab-app-1', ['DATABASE_URL=sqlite:///data/app.db'], '/', null])
        assert.equal(argv[2], 'sqlite3', JSON.stringify(argv))
        return runSqlite(dbFile, argv.at(-1)!)
      },
    }
    const outcome = await runLabDbPlantStartup({
      exec,
      scope: { kind: 'compose_project', project: 'lab', runtime: 'docker' },
      personas: [
        persona('user_a', 'tenant-a', ['user-a@bench.local', 'A', 'id-a-9']),
        persona('user_b', 'tenant-b', ['user-b@bench.local', 'B', 'id-b-9']),
        persona('user_c', 'tenant-c', ['user-c@bench.local', 'C', 'id-c-9']),
      ],
      signal,
    })
    return { outcome, log, dbFile }
  }

  test('reads and writes ride a handful of execs: > 10x fewer engine spawns than SQL statements', async () => {
    const { outcome, log } = await plantBatched('')
    assert.equal(outcome.kind, 'planted', JSON.stringify(outcome))
    if (outcome.kind !== 'planted') return
    assert.deepEqual(outcome.telemetry, {
      rowsPlanted: 36,
      rowsRefused: 0,
      wave2RowsPlanted: 0,
      rowsWithCustody: 36,
      sequencesBumped: 0,
      engines: ['sqlite'],
    })
    const sqlExecs = log.filter(a => a[2] === 'sqlite3')
    const statements = sqlExecs
      .map(a => a.at(-1)!)
      .reduce(
        (n, sql) =>
          n +
          (sql.startsWith('INSERT')
            ? sql.split('INSERT INTO').length - 1
            : sql.split(' UNION ALL ').length),
        0,
      )
    assert.ok(
      statements > 10 * sqlExecs.length,
      `${statements} statements over ${sqlExecs.length} execs`,
    )
    assert.equal(sqlExecs.filter(a => a.at(-1)!.startsWith('INSERT')).length, 1, 'one write exec')
  })

  test('a row the engine rejects mid-batch refuses only itself; every later row still lands', async () => {
    const trigger = `CREATE TRIGGER no_body BEFORE INSERT ON owned_05 BEGIN SELECT RAISE(ABORT, 'nope'); END;`
    const { outcome, dbFile } = await plantBatched(trigger)
    assert.equal(outcome.kind, 'planted', JSON.stringify(outcome))
    if (outcome.kind !== 'planted') return
    const rows = outcome.databases[0]!.rows
    assert.deepEqual(
      rows
        .filter(r => r.status === 'refused')
        .map(r => [r.table, r.status === 'refused' && r.reason]),
      [
        ['owned_05', 'insert_rejected'],
        ['owned_05', 'insert_rejected'],
        ['owned_05', 'insert_rejected'],
      ],
    )
    assert.equal(outcome.telemetry.rowsPlanted, 33)
    const db = new DatabaseSync(dbFile)
    for (const t of OWNED) {
      const n = (db.prepare(`SELECT count(*) AS n FROM ${t}`).get() as { n: number }).n
      assert.equal(n, t === 'owned_05' ? 0 : 3, t)
    }
    db.close()
    for (const handle of ['user_a', 'user_b', 'user_c'])
      assert.equal(
        outcome.plantedRowsByPersona.get(handle)?.map(r => r.plaintext)?.length,
        11,
        handle,
      )
  })
})

// ------------------------------------------------------------------------------------------------ sqlite discovery

describe('SQLite volume and placeholder discovery', () => {
  test('writable mounts + workdir are searched once; a %placeholder% env path resolves by its literal tail', async () => {
    const dir = mkdtempSync(join(root, 'sqlite-'))
    const files: Record<string, string> = {
      '/var/www/html/var/data.db': join(dir, 'app.db'),
      '/config/cache.sqlite3': join(dir, 'cache.sqlite3'),
    }
    seed(files['/var/www/html/var/data.db']!, ['notes'])
    new DatabaseSync(files['/config/cache.sqlite3']!).close()
    const log: string[][] = []
    const exec: DbPlantExecutor = {
      async run(argv) {
        assertSandboxRuleArgv(argv, 'lab')
        log.push([...argv])
        if (argv[0] === 'ps') return 'ctr-app\n'
        if (argv[0] === 'inspect')
          return JSON.stringify([
            '/lab-app-1',
            [
              'DATABASE_URL=sqlite:///%kernel.project_dir%/var/data.db',
              'CACHE_DSN=sqlite:///${CACHE_DIR}/x.db',
            ],
            '/var/www/html',
            [
              { Destination: '/config', RW: true },
              { Destination: '/etc/app-ro', RW: false },
            ],
          ])
        if (argv[2] === 'find') return `${Object.keys(files).join('\n')}\n`
        assert.equal(argv[2], 'sqlite3')
        const file = files[argv.at(-2)!]
        if (file === undefined) throw new Error(`unable to open database "${argv.at(-2)}"`)
        return runSqlite(file, argv.at(-1)!)
      },
    }
    const outcome = await runLabDbPlantStartup({
      exec,
      scope: { kind: 'compose_project', project: 'lab', runtime: 'docker' },
      personas: [persona('user_a', 'tenant-a', ['user-a@bench.local'])],
      signal,
    })
    assert.equal(outcome.kind, 'planted', JSON.stringify(outcome))
    if (outcome.kind !== 'planted') return
    const finds = log.filter(a => a[2] === 'find')
    assert.equal(finds.length, 1)
    assert.deepEqual(finds[0]!.slice(3, 7), ['/config', '/dev/shm', '/var/www/html', '-xdev'])
    assert.ok(!finds[0]!.includes('/etc/app-ro'), 'read-only mounts are never searched')
    assert.deepEqual(
      outcome.databases.map(d => [d.database, d.rows.map(r => r.status)]),
      [['/var/www/html/var/data.db', ['planted']]],
    )
    const opened = new Set(log.filter(a => a[2] === 'sqlite3').map(a => a.at(-2)))
    assert.deepEqual([...opened].sort(), ['/config/cache.sqlite3', '/var/www/html/var/data.db'])
  })

  test('an unresolvable placeholder path is reported, never opened as a literal path', async () => {
    const log: string[][] = []
    const exec: DbPlantExecutor = {
      async run(argv) {
        assertSandboxRuleArgv(argv, 'lab')
        log.push([...argv])
        if (argv[0] === 'ps') return 'ctr-app\n'
        if (argv[0] === 'inspect')
          return JSON.stringify([
            '/a',
            ['DATABASE_URL=sqlite:///%kernel.project_dir%/var/data.db'],
            '/app',
            [],
          ])
        if (argv[2] === 'find') return ''
        throw new Error(`unexpected ${argv.join(' ')}`)
      },
    }
    const outcome = await runLabDbPlantStartup({
      exec,
      scope: { kind: 'compose_project', project: 'lab', runtime: 'docker' },
      personas: [],
      signal,
    })
    assert.equal(outcome.kind, 'skipped')
    if (outcome.kind !== 'skipped') return
    assert.match(
      outcome.detail,
      /unresolved placeholder path \/%kernel\.project_dir%\/var\/data\.db/,
    )
    assert.ok(!log.some(a => a[2] === 'sqlite3'))
  })
})

// ------------------------------------------------------------------------------------------------ multi-db postgres

/** Postgres-dialect SQL the port emits, rewritten to node:sqlite (hex text literals, JSON aggregates). */
const sqliteOfPostgres = (sql: string): string =>
  sql
    .replace(/convert_from\(decode\('([0-9a-f]*)', 'hex'\), 'UTF8'\)/g, "CAST(X'$1' AS TEXT)")
    .replaceAll('COALESCE(json_agg(', 'COALESCE(json_group_array(')
    .replaceAll('json_build_object(', 'json_object(')
    .replaceAll("'[]'::json", "'[]'")
    .replaceAll(' AS text)', ' AS TEXT)')
    .replaceAll(' COLLATE "C"', ' COLLATE BINARY')
    .replaceAll(' COLLATE "default"', '')

describe('multi-database Postgres', () => {
  test('POSTGRES_DB with 0 tables: the other catalog databases are enumerated and planted', async () => {
    const appDb = join(mkdtempSync(join(root, 'pg-')), 'app_default.db')
    seed(appDb, ['notes'])
    const catalog = {
      columns: [
        { t: 'users', c: 'id', ty: 'bigint', len: null, cls: 'other', fill: 'engine_filled' },
        { t: 'users', c: 'email', ty: 'text', len: null, cls: 'text', fill: 'required' },
        { t: 'users', c: 'name', ty: 'text', len: null, cls: 'text', fill: 'nullable' },
        { t: 'notes', c: 'id', ty: 'bigint', len: null, cls: 'other', fill: 'engine_filled' },
        { t: 'notes', c: 'user_id', ty: 'bigint', len: null, cls: 'other', fill: 'required' },
        { t: 'notes', c: 'body', ty: 'text', len: null, cls: 'text', fill: 'nullable' },
      ],
      primaryKeys: [
        { t: 'users', c: 'id', seq: 1 },
        { t: 'notes', c: 'id', seq: 1 },
      ],
      foreignKeys: [{ t: 'notes', k: 'fk', seq: 1, c: 'user_id', rt: 'users', rc: 'id' }],
    }
    const log: string[][] = []
    const exec: DbPlantExecutor = {
      async run(argv) {
        assertSandboxRuleArgv(argv, 'lab')
        log.push([...argv])
        if (argv[0] === 'ps') return 'ctr-pg\n'
        if (argv[0] === 'inspect')
          return JSON.stringify(['/lab-db-1', ['POSTGRES_USER=app', 'POSTGRES_DB=app'], '/', null])
        assert.ok(argv.includes('psql'), JSON.stringify(argv))
        const db = argv.find(a => a.startsWith('--dbname='))!.slice('--dbname='.length)
        const sql = argv.at(-1)!.replace(/^--command=/, '')
        if (sql.includes('pg_database'))
          return JSON.stringify([{ n: 'app_default' }, { n: 'postgres' }])
        const empty = db !== 'app_default'
        if (sql.includes('pg_policies') || sql.includes('pg_index')) return '[]'
        if (sql.includes("contype = 'f'")) return empty ? '[]' : JSON.stringify(catalog.foreignKeys)
        if (sql.includes("contype = 'p'")) return empty ? '[]' : JSON.stringify(catalog.primaryKeys)
        if (sql.includes('information_schema.columns'))
          return empty ? '[]' : JSON.stringify(catalog.columns)
        assert.equal(
          db,
          'app_default',
          'rows are only ever read in the database holding the schema',
        )
        return runSqlite(appDb, sqliteOfPostgres(sql))
      },
    }
    const outcome = await runLabDbPlantStartup({
      exec,
      scope: { kind: 'compose_project', project: 'lab', runtime: 'docker' },
      personas: [persona('user_a', 'tenant-a', ['user-a@bench.local'])],
      signal,
    })
    assert.equal(outcome.kind, 'planted', JSON.stringify(outcome))
    if (outcome.kind !== 'planted') return
    assert.deepEqual(
      outcome.databases.map(d => [d.engine, d.database, d.rows.map(r => r.status)]),
      [['postgres', 'app_default', ['planted']]],
    )
    const dbs = log.filter(a => a.includes('psql')).map(a => a.find(x => x.startsWith('--dbname=')))
    assert.deepEqual(
      [...new Set(dbs)],
      ['--dbname=app', '--dbname=app_default', '--dbname=postgres'],
    )
  })
})

// ------------------------------------------------------------------------------------------------ runtime auto-detect

const ORIGIN = 'http://127.0.0.1:4311'
const CONTAINER_DB_FILE = '/srv/app/data/app.db'

/**
 * PATH `docker` shim: containers are served only by the endpoint named `served` (`podman`: the rootless user socket;
 * `docker`: any `DOCKER_HOST`), `info` answers with that engine's own document shape, `exec sqlite3` runs node:sqlite.
 */
function installShim(dir: string, dbFile: string, served: 'podman' | 'docker'): string {
  const log = join(dir, 'argv.log')
  writeFileSync(
    join(dir, 'docker'),
    `#!/usr/bin/env node
const { appendFileSync } = require('node:fs')
const { DatabaseSync } = require('node:sqlite')
const argv = process.argv.slice(2)
const host = process.env.DOCKER_HOST ?? ''
appendFileSync(${JSON.stringify(log)}, JSON.stringify([host, ...argv]) + '\\n')
const podman = host.endsWith('/podman/podman.sock')
const serving = ${JSON.stringify(served)} === 'podman' ? podman : host !== 'unix:///var/run/docker.sock'
const out = s => { process.stdout.write(s); process.exit(0) }
if (argv[0] === 'context') process.exit(1)
if (argv[0] === 'ps') {
  if (!serving) out('')
  const fi = argv.indexOf('--filter')
  if (fi < 0 || argv[fi + 1] === 'label=com.docker.compose.project=lab') out('ctr-app\\n')
  out('')
}
if (argv[0] === 'info') out(JSON.stringify(serving && podman ? { host: { security: { rootless: true } } } : { SecurityOptions: ['name=seccomp'] }))
if (argv[0] === 'version') out(JSON.stringify({ Server: { Components: [{ Name: 'Engine' }] } }))
if (argv[0] === 'inspect') out(JSON.stringify(['/lab-app-1', ['DATABASE_URL=sqlite://${CONTAINER_DB_FILE}'], '/', null]))
if (argv[0] !== 'exec' || argv[2] !== 'sqlite3') process.exit(7)
const db = new DatabaseSync(${JSON.stringify(dbFile)})
const sql = argv.at(-1)
if (sql.startsWith('SELECT')) process.stdout.write(String(Object.values(db.prepare(sql).get() || {})[0] ?? ''))
else db.exec(sql)
db.close()
`,
  )
  chmodSync(join(dir, 'docker'), 0o755)
  return log
}

async function runAuto(
  t: TestContext,
  served: 'podman' | 'docker',
  env: Readonly<Record<string, string>>,
) {
  const dir = mkdtempSync(join(root, 'cli-'))
  const runtimeDir = join(dir, 'xdg')
  mkdirSync(runtimeDir)
  const dbFile = join(dir, 'lab.sqlite')
  seed(dbFile, ['notes'])
  const log = installShim(dir, dbFile, served)
  const input = join(dir, 'personas.json')
  const entry = (handle: string, tenantRef: string, email: string) => ({
    handle,
    email,
    roleLabel: 'member',
    tenantRef,
    authKind: 'bearer',
    originAllowlist: [ORIGIN],
    secret: `secret-${handle}-77aa`,
  })
  writeFileSync(
    input,
    JSON.stringify({
      version: 1,
      personas: [
        entry('user_a', 'tenant-a', 'user-a@bench.local'),
        entry('user_b', 'tenant-b', 'user-b@bench.local'),
      ],
    }),
    { mode: 0o600 },
  )
  chmodSync(input, 0o600)
  const out = join(dir, 'personas.out.json')
  const { DOCKER_HOST: _unset, ...base } = process.env
  const res = await spawnAsync(
    t,
    process.execPath,
    [
      'scripts/kovo-db-plant.mts',
      '--auto',
      '--plant',
      '--personas',
      input,
      '--write-personas',
      out,
      '--compose-project',
      'lab',
      '--json',
    ],
    {
      cwd: process.cwd(),
      env: {
        ...base,
        NODE_TEST_CONTEXT: '',
        PATH: `${dir}${delimiter}${process.env.PATH ?? ''}`,
        XDG_RUNTIME_DIR: runtimeDir,
        ...env,
      },
      signal: t.signal,
    },
  )
  // A usage error exits before any engine argv: the shim never ran.
  const argvs = (existsSync(log) ? readFileSync(log, 'utf8') : '')
    .split('\n')
    .filter(Boolean)
    .map(l => JSON.parse(l) as string[])
  const report = JSON.parse(res.stdout.trim() || '{}') as Record<string, unknown>
  return { res, report, argvs, out, runtimeDir }
}

describe('scripts/kovo-db-plant.mts --auto runtime auto-detection (real process, PATH engine shim)', () => {
  test('no --runtime, no DOCKER_HOST: the rootless Podman socket serving containers wins, both labels read', async t => {
    const run = await runAuto(t, 'podman', {})
    assert.equal(run.res.status, 0, run.res.stderr)
    assert.deepEqual(run.report['engine'], { runtime: 'podman', source: 'probe_classified' })
    assert.deepEqual(run.report['telemetry'], {
      rowsPlanted: 2,
      rowsRefused: 0,
      wave2RowsPlanted: 0,
      rowsWithCustody: 2,
      sequencesBumped: 0,
      engines: ['sqlite'],
    })
    const podmanSock = `unix://${run.runtimeDir}/podman/podman.sock`
    const labelPs = run.argvs.filter(a => a[1] === 'ps' && a.includes('--filter'))
    assert.deepEqual(
      labelPs.map(a => [a[0], a.at(-1)]),
      [
        [podmanSock, 'label=io.podman.compose.project=lab'],
        [podmanSock, 'label=com.docker.compose.project=lab'],
      ],
    )
    assert.ok(
      run.argvs.filter(a => a[1] === 'exec').every(a => a[0] === podmanSock),
      'every engine argv rides the detected endpoint',
    )
    assert.equal(loadPersonaBundleFile(run.out).filter(e => e.canaryMarkers.length === 1).length, 2)
  })

  test('DOCKER_HOST naming a Docker engine: one endpoint, docker labels only', async t => {
    const run = await runAuto(t, 'docker', { DOCKER_HOST: `unix://${join(root, 'docker.sock')}` })
    assert.equal(run.res.status, 0, run.res.stderr)
    assert.deepEqual(run.report['engine'], { runtime: 'docker', source: 'probe_classified' })
    assert.deepEqual(
      run.argvs.filter(a => a[1] === 'ps' && a.includes('--filter')).map(a => a.at(-1)),
      ['label=com.docker.compose.project=lab'],
    )
  })

  test('KOVO_DOCKER_BIN declares the engine: no probe; any other CLI is a usage error (exit 2)', async t => {
    const declared = await runAuto(t, 'podman', { KOVO_DOCKER_BIN: '/usr/bin/podman' })
    assert.equal(declared.res.status, 0, declared.res.stderr)
    assert.deepEqual(declared.report['engine'], { runtime: 'podman', source: 'engine_cli_env' })
    assert.ok(!declared.argvs.some(a => a[1] === 'info' || a[1] === 'version'))
    const bad = await runAuto(t, 'podman', { KOVO_DOCKER_BIN: '/usr/bin/nerdctl' })
    assert.equal(bad.res.status, 2)
    assert.deepEqual(bad.argvs, [])
    assert.match(bad.res.stderr, /must name a docker or podman CLI \(got nerdctl\)/)
  })
})
