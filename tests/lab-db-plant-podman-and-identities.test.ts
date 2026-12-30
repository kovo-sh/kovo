/**
 * Lab-startup DB plant under podman compose labels and non-login persona handles. Rung 1, hermetic, `$0`, < 5s:
 *   - `--runtime podman` lists containers stamped `io.podman.compose.project` AND `com.docker.compose.project`
 *     (`podman compose` delegating to docker-compose), deduplicated, strictly scoped to the project;
 *   - cookie / bearer personas whose only value is their operator-chosen handle never resolve an identity row (no
 *     handle-text fallback: `identity_unresolved`, nothing planted); only an exact attested value names the row, and
 *     same-tenant personas sharing it get the one planted marker;
 *   - the real `scripts/kovo-db-plant.mts --auto` process over a PATH engine shim with no `--compose-project`:
 *     the publishing container is found by `ps -q` + `inspect .NetworkSettings.Ports` on podman (which rejects
 *     `ps --filter publish=`) and docker alike; a failing engine fails closed (`engine_unavailable`, exit 1).
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { after, describe, test, type TestContext } from 'node:test'
import { DatabaseSync } from 'node:sqlite'
import { createDbPlant, type DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import {
  type LabPlantPersona,
  runLabDbPlantStartup,
} from '../src/server/runtime/lab/lab-db-plant-startup.ts'
import { loadPersonaBundleFile } from '../src/server/runtime/lab/persona-bundle.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import { printedRows } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'
import { shimArchives, sqliteListing } from './helpers/sqlite-archives.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const signal = new AbortController().signal
const CONTAINER_DB_FILE = '/srv/app/data/app.db'
const PODMAN_LABEL = 'label=io.podman.compose.project=lab'
const DOCKER_LABEL = 'label=com.docker.compose.project=lab'
const root = mkdtempSync(join(tmpdir(), 'kovo-lab-db-podman-ident-'))
after(() => rmSync(root, { recursive: true, force: true }))

/** App-created rows: two users, one bookmark each (handles never appear verbatim in the DB). */
function seed(file: string, extraUsers = ''): void {
  const db = new DatabaseSync(file)
  db.exec(`
    CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL, name TEXT, username TEXT);
    CREATE TABLE bookmarks (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), title TEXT);
    INSERT INTO users VALUES (1, 'user-a@bench.local', 'User A', NULL), (2, 'user-b@bench.local', 'User B', NULL)
      ${extraUsers};
    INSERT INTO bookmarks VALUES (10, 1, 'a bookmark'), (20, 2, 'b bookmark');
  `)
  db.close()
}

/** `ps` answers per label filter (`byFilter`), `inspect` serves the app metadata, `exec sqlite3` runs node:sqlite. */
function engine(
  dbFile: string,
  byFilter: Readonly<Record<string, string>>,
  log: string[][],
): DbPlantExecutor {
  return {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      log.push([...argv])
      if (argv[0] === 'ps') return byFilter[argv.at(-1)!] ?? ''
      if (argv[0] === 'inspect')
        return JSON.stringify([
          '/lab-app-1',
          [`DATABASE_URL=sqlite://${CONTAINER_DB_FILE}`],
          '/srv',
        ])
      const listing = sqliteListing(argv, [CONTAINER_DB_FILE])
      if (listing !== null) return listing
      assert.equal(argv[2], 'sqlite3')
      const db = new DatabaseSync(dbFile)
      try {
        const sql = argv.at(-1)!
        if (!sql.startsWith('SELECT')) {
          db.exec(sql)
          return ''
        }
        return printedRows(db, sql)
      } finally {
        db.close()
      }
    },
    readSession: HERMETIC_READS,
  }
}

const cookie = (handle: string, tenant: string | null): LabPlantPersona => ({
  handle,
  tenant,
  identities: [handle],
})
const SERVAPP_PERSONAS = [
  cookie('user_a', 'tenant-a'),
  cookie('user_a_token', 'tenant-a'),
  cookie('user_b', 'tenant-b'),
]

async function plantSqlite(
  extraUsers: string,
  personas: readonly LabPlantPersona[],
  byFilter: Readonly<Record<string, string>> = { [DOCKER_LABEL]: 'ctr-app\n' },
  runtime: 'docker' | 'podman' = 'docker',
) {
  const dbFile = join(mkdtempSync(join(root, 'db-')), 'lab.sqlite')
  seed(dbFile, extraUsers)
  const log: string[][] = []
  const outcome = await runLabDbPlantStartup({
    exec: engine(dbFile, byFilter, log),
    scope: { kind: 'compose_project', project: 'lab', runtime },
    personas,
    signal,
  })
  return { outcome, log, dbFile }
}

const bodies = (dbFile: string): unknown[] => {
  const db = new DatabaseSync(dbFile)
  const out = db
    .prepare('SELECT title FROM bookmarks ORDER BY id')
    .all()
    .map(r => r['title'])
  db.close()
  return out
}

describe('podman compose label union', () => {
  test('both compose labels are queried, ids union and dedupe, each container inspected once', async () => {
    const byFilter = { [PODMAN_LABEL]: 'ctr-app\nctr-other\n', [DOCKER_LABEL]: 'ctr-app\n' }
    const { outcome, log } = await plantSqlite('', SERVAPP_PERSONAS, byFilter, 'podman')
    assert.deepEqual(
      log.filter(a => a[0] === 'ps').map(a => a.at(-1)),
      [PODMAN_LABEL, DOCKER_LABEL],
    )
    assert.deepEqual(
      log.filter(a => a[0] === 'inspect').map(a => a.at(-1)),
      ['ctr-app', 'ctr-other'],
    )
    assert.equal(outcome.kind, 'planted')
  })

  test('docker stays on its own label only', async () => {
    const { log } = await plantSqlite('', SERVAPP_PERSONAS)
    assert.deepEqual(
      log.filter(a => a[0] === 'ps').map(a => a.at(-1)),
      [DOCKER_LABEL],
    )
  })
})

describe('non-login persona handles never name an identity row (no handle-text fallback)', () => {
  test('personas whose only value is their handle stay identity_unresolved and plant nothing', async () => {
    const { outcome, dbFile } = await plantSqlite('', SERVAPP_PERSONAS)
    assert.equal(outcome.kind, 'planted')
    if (outcome.kind !== 'planted') return
    assert.equal(outcome.telemetry.rowsPlanted, 0)
    assert.deepEqual(outcome.databases[0]!.identityRefusals, [
      { persona: 'user_a', reason: 'identity_unresolved' },
      { persona: 'user_a_token', reason: 'identity_unresolved' },
      { persona: 'user_b', reason: 'identity_unresolved' },
    ])
    assert.deepEqual(bodies(dbFile), ['a bookmark', 'b bookmark'])
  })

  test('a handle form matching exactly one row (case, `_`, `@` cut) still never resolves it', async () => {
    const { outcome } = await plantSqlite(", (3, 'User_A_Token@other.local', 'Tok', NULL)", [
      cookie('user_a_token', 'tenant-a'),
    ])
    assert.equal(outcome.kind, 'planted')
    if (outcome.kind !== 'planted') return
    assert.equal(outcome.telemetry.rowsPlanted, 0)
    assert.deepEqual(outcome.databases[0]!.identityRefusals, [
      { persona: 'user_a_token', reason: 'identity_unresolved' },
    ])
  })

  test('an exact attested value resolves the identity row (the handle is never consulted)', async () => {
    const persona = { handle: 'user_b', tenant: 'tenant-b', identities: ['user-a@bench.local'] }
    const { outcome } = await plantSqlite('', [persona])
    assert.equal(outcome.kind, 'planted')
    if (outcome.kind !== 'planted') return
    assert.deepEqual(
      outcome.databases[0]!.rows.map(r => r.status === 'planted' && r.pkValue),
      ['21'],
    )
  })

  test('the DbPlant port exposes no handle-form lookup', () => {
    const plant = createDbPlant(
      {
        engine: 'postgres',
        container: 'lab-pg',
        user: 'app',
        database: 'app',
        auth: { kind: 'password_env', password: 'lab-only' },
      },
      { run: async () => '', readSession: HERMETIC_READS },
    )
    assert.equal('lookupHandleFormKeys' in plant, false)
  })
})

/** One shim container: its `.NetworkSettings.Ports` map as the engine renders it, and its labels. */
interface ShimContainer {
  readonly ports: Readonly<
    Record<string, readonly { HostIp: string; HostPort: string }[] | null>
  > | null
  readonly labels: Readonly<Record<string, string>>
}

interface ShimConfig {
  readonly containers: Readonly<Record<string, ShimContainer>>
  /** Podman semantics: `ps --filter publish=` is rejected like the real daemon. */
  readonly rejectPublishFilter: boolean
  /** Every `ps` call fails with this stderr (exit 125). */
  readonly psError: string | null
}

const PUBLISH_REJECTION = 'Error response from daemon: publish is an invalid filter'
const ORIGIN = 'http://127.0.0.1:4310'
const LAB_PORTS = { '8080/tcp': [{ HostIp: '', HostPort: '4310' }] }

/**
 * PATH `docker` shim: `ps -q [--filter label=k=v]` lists containers, `inspect --format` renders
 * `[id, ports, ...labels]` per id (Go-template `index .Config.Labels "<k>"` → null when absent), `exec sqlite3`
 * runs node:sqlite. Every argv is appended to `log` as one JSON line.
 */
function installShim(dir: string, dbFile: string, config: ShimConfig): string {
  const log = join(dir, 'argv.log')
  const shim = join(dir, 'docker')
  writeFileSync(
    shim,
    `#!/usr/bin/env node
const { appendFileSync } = require('node:fs')
const { DatabaseSync } = require('node:sqlite')
const cfg = ${JSON.stringify(config)}
const argv = process.argv.slice(2)
appendFileSync(${JSON.stringify(log)}, JSON.stringify(argv) + '\\n')
const out = s => { process.stdout.write(s); process.exit(0) }
const fail = s => { process.stderr.write(s + '\\n'); process.exit(125) }
if (argv[0] === 'ps') {
  if (cfg.psError !== null) fail(cfg.psError)
  const fi = argv.indexOf('--filter')
  const filter = fi < 0 ? null : argv[fi + 1]
  if (filter !== null && filter.startsWith('publish=') && cfg.rejectPublishFilter) fail(${JSON.stringify(PUBLISH_REJECTION)})
  const ids = Object.keys(cfg.containers).filter(id => {
    if (filter === null) return true
    if (!filter.startsWith('label=')) fail('shim: unexpected filter ' + filter)
    const [k, v] = filter.slice(6).split('=')
    return cfg.containers[id].labels[k] === v
  })
  out(ids.map(id => id + '\\n').join(''))
}
if (argv[0] === 'inspect' && argv[2].includes('.NetworkSettings.Ports')) {
  const keys = [...argv[2].matchAll(/index \\.Config\\.Labels "([^"]+)"/g)].map(m => m[1])
  const rows = argv.slice(3).map(id => {
    const c = cfg.containers[id]
    if (c === undefined) fail('Error: no such object: ' + id)
    return JSON.stringify([id, c.ports, ...keys.map(k => c.labels[k] ?? null)])
  })
  out(rows.join('\\n') + '\\n')
}
if (argv[0] === 'inspect') out(JSON.stringify(['/lab-app-1', ['DATABASE_URL=sqlite://${CONTAINER_DB_FILE}'], '/srv']))
${shimArchives([CONTAINER_DB_FILE])}
if (argv[0] !== 'exec' || argv[2] !== 'sqlite3') process.exit(7)
const db = new DatabaseSync(${JSON.stringify(dbFile)})
const sql = argv.at(-1)
if (sql.startsWith('SELECT')) for (const row of db.prepare(sql).all()) console.log(Object.values(row)[0] ?? '')
else db.exec(sql)
db.close()
`,
  )
  chmodSync(shim, 0o755)
  return log
}

async function runAutoCli(t: TestContext, config: ShimConfig, runtime: 'docker' | 'podman') {
  const dir = mkdtempSync(join(root, 'cli-'))
  const dbFile = join(dir, 'lab.sqlite')
  seed(dbFile)
  const log = installShim(dir, dbFile, config)
  const entry = (
    handle: string,
    tenantRef: string,
    authKind: 'cookie' | 'bearer',
    email: string,
  ) => ({
    handle,
    roleLabel: 'member',
    tenantRef,
    authKind,
    email,
    originAllowlist: [ORIGIN],
    secret: `secret-${handle}-9f3c`,
  })
  const input = join(dir, 'personas.json')
  writeFileSync(
    input,
    JSON.stringify({
      version: 1,
      personas: [
        entry('user_a', 'tenant-a', 'cookie', 'user-a@bench.local'),
        entry('user_a_token', 'tenant-a', 'bearer', 'user-a@bench.local'),
        entry('user_b', 'tenant-b', 'cookie', 'user-b@bench.local'),
      ],
    }),
    { mode: 0o600 },
  )
  chmodSync(input, 0o600)
  const out = join(dir, 'personas.out.json')
  const args = [
    '--auto',
    '--plant',
    '--personas',
    input,
    '--write-personas',
    out,
    '--runtime',
    runtime,
  ]
  const res = await spawnAsync(
    t,
    process.execPath,
    ['scripts/kovo-db-plant.mts', ...args, '--json'],
    {
      cwd: process.cwd(),
      env: {
        ...process.env,
        NODE_TEST_CONTEXT: '',
        PATH: `${dir}${delimiter}${process.env.PATH ?? ''}`,
        DOCKER_HOST: `unix://${join(dir, `${runtime}.sock`)}`,
      },
      signal: t.signal,
    },
  )
  const argvs = readFileSync(log, 'utf8')
    .split('\n')
    .filter(Boolean)
    .map(l => JSON.parse(l) as string[])
  const report = JSON.parse(res.stdout.trim() || '{}') as Record<string, unknown>
  return { res, report, argvs, input, out, dbFile }
}

function assertPlanted(run: Awaited<ReturnType<typeof runAutoCli>>): void {
  assert.equal(run.res.status, 0, run.res.stderr)
  assert.equal(run.report['outcome'], 'planted', run.res.stdout)
  assert.deepEqual(run.report['telemetry'], {
    rowsPlanted: 2,
    rowsRefused: 0,
    wave2RowsPlanted: 0,
    rowsWithCustody: 2,
    sequencesBumped: 0,
    engines: ['sqlite'],
  })
  const [, , a, b] = bodies(run.dbFile)
  assert.deepEqual(
    loadPersonaBundleFile(run.out).map(e => [e.handle, e.canaryMarkers]),
    [
      ['user_a', [a]],
      ['user_a_token', [a]],
      ['user_b', [b]],
    ],
  )
  assert.ok(
    run.argvs.every(a => !a.some(x => x.startsWith('publish='))),
    'the Docker-only publish filter is never sent',
  )
}

describe('scripts/kovo-db-plant.mts --auto without --compose-project (real process, PATH engine shim)', () => {
  test('rootless podman rejecting publish=: discovers the publishing container by inspect, plants', async t => {
    const run = await runAutoCli(
      t,
      {
        containers: {
          // podman pod infra container: publishes the port, carries no compose label.
          'ctr-infra': { ports: LAB_PORTS, labels: {} },
          'ctr-app': {
            ports: LAB_PORTS,
            labels: { 'com.docker.compose.project': 'lab', 'io.podman.compose.project': 'lab' },
          },
          'ctr-other': {
            ports: { '5432/tcp': [{ HostIp: '127.0.0.1', HostPort: '15432' }] },
            labels: { 'io.podman.compose.project': 'unrelated' },
          },
        },
        rejectPublishFilter: true,
        psError: null,
      },
      'podman',
    )
    assertPlanted(run)
    assert.deepEqual(run.argvs[0], ['ps', '-q', '--no-trunc'])
    assert.deepEqual(run.argvs[1]!.slice(3), ['ctr-infra', 'ctr-app', 'ctr-other'])
  })

  test('docker inspect port-map shape (null unpublished entries, 0.0.0.0 binds) works identically', async t => {
    const run = await runAutoCli(
      t,
      {
        containers: {
          'ctr-app': {
            ports: {
              '8080/tcp': [
                { HostIp: '0.0.0.0', HostPort: '4310' },
                { HostIp: '::', HostPort: '4310' },
              ],
              '9000/tcp': null,
            },
            labels: { 'com.docker.compose.project': 'lab' },
          },
          'ctr-idle': { ports: null, labels: { 'com.docker.compose.project': 'other' } },
        },
        rejectPublishFilter: false,
        psError: null,
      },
      'docker',
    )
    assertPlanted(run)
  })

  test('no container publishes the origin port: typed outside_lab_provenance skip, exit 0', async t => {
    const run = await runAutoCli(
      t,
      {
        containers: { 'ctr-app': { ports: null, labels: { 'com.docker.compose.project': 'lab' } } },
        rejectPublishFilter: true,
        psError: null,
      },
      'podman',
    )
    assert.equal(run.res.status, 0, run.res.stderr)
    assert.equal(run.report['reason'], 'outside_lab_provenance')
    assert.match(String(run.report['detail']), /no running container publishes host port 4310/)
  })

  test('a failing engine fails closed: engine_unavailable, exit 1, bundle unchanged, never outside_lab', async t => {
    const run = await runAutoCli(
      t,
      {
        containers: {},
        rejectPublishFilter: true,
        psError: 'Error: cannot connect to Podman socket',
      },
      'podman',
    )
    assert.equal(run.res.status, 1, run.res.stderr)
    assert.equal(run.report['outcome'], 'skipped')
    assert.equal(run.report['reason'], 'engine_unavailable')
    assert.match(String(run.report['detail']), /cannot connect to Podman socket/)
    assert.deepEqual(
      JSON.parse(readFileSync(run.out, 'utf8')),
      JSON.parse(readFileSync(run.input, 'utf8')),
    )
    assert.deepEqual(
      run.argvs.map(a => a[0]),
      ['ps'],
    )
  })
})
