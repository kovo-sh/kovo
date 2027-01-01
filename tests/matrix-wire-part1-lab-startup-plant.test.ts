/**
 * MATRIX-WIRE (a) part 1: the lab-startup DB plant populates persona `canaryMarkers`. Rung 1, hermetic, `$0`, < 5s:
 *
 *   - in process: a real temp SQLite lab DB behind a SANDBOX-RULE-admitting stub engine (`ps` / `inspect` / `exec
 *     sqlite3` on node:sqlite). `runLabDbPlantStartup` detects the DB from compose container metadata (a
 *     `POSTGRES_*` app container whose catalog never answers is dropped), resolves each persona's identity row by its
 *     own login email, INSERTs one fresh `kovo_tc_` marker row per FK-owned table (never writing an app row) and
 *     refuses a table whose other required columns the catalog cannot satisfy. The enriched bundle passes the persona-bundle loader, and through the real
 *     `resolvePersonas` + `buildWorkerSystemPrompt` the planted markers stay host custody (never on Turn 0)
 *     while `CodingProvePersonaInfo.seedMarkers` feeds the host planted matrix's owner-exclusive markers;
 *   - real process: `scripts/kovo-db-plant.mts --auto` (PATH `docker` shim) writes the enriched `0600` bundle, and
 *     fails open (exit 0, bundle unchanged, typed skip) when the compose project has no DB container.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { after, describe, test, type TestContext } from 'node:test'
import { DatabaseSync } from 'node:sqlite'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { resolvePersonas } from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import { buildWorkerSystemPrompt } from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { runLabDbPlantStartup } from '../src/server/runtime/lab/lab-db-plant-startup.ts'
import {
  loadPersonaBundleFile,
  type PersonaBundleEntry,
} from '../src/server/runtime/lab/persona-bundle.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { Store } from '../src/server/store.ts'
import { ownerPlantedMarkers } from '../src/server/verify/coding-prove/prove-planted-matrix.ts'
import { buildLiveTestSeam } from './helpers/live-run-graph.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { printedRows } from './helpers/fake-sqlite3-cli.ts'
import { catalogAnswer } from './helpers/db-row-stream.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { shimListings, sqliteFiles } from './helpers/sqlite-archives.ts'
import { placeRun } from './helpers/place-run.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:4310'
const MARKER_SHAPE = /^kovo_tc_[0-9a-f]{32}$/
const TENANTS = { alice: 'tenant-a', bob: 'tenant-b' } as const
const CONTAINER_DB_FILE = '/srv/app/data/app.db'

const root = mkdtempSync(join(tmpdir(), 'kovo-matrix-wire-p1-'))
after(() => rmSync(root, { recursive: true, force: true }))

/** App-created lab rows: one note each, plus one thread both reference (a required non-text column: never insertable). */
function seedLabDb(file: string): void {
  const db = new DatabaseSync(file)
  db.exec(`
    CREATE TABLE accounts (id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE, display_name TEXT);
    CREATE TABLE notes (id INTEGER PRIMARY KEY, account_id INTEGER NOT NULL REFERENCES accounts(id), body TEXT);
    CREATE TABLE threads (id INTEGER PRIMARY KEY, author_id INTEGER REFERENCES accounts(id),
      peer_id INTEGER REFERENCES accounts(id), subject TEXT, archived BOOLEAN NOT NULL);
    INSERT INTO accounts VALUES (1, 'alice@lab.test', 'Alice'), (2, 'bob@lab.test', 'Bob');
    INSERT INTO notes VALUES (10, 1, 'alice private note'), (20, 2, 'bob private note');
    INSERT INTO threads VALUES (5, 1, 2, 'shared thread', 0);
  `)
  db.close()
}

const bundleEntry = (handle: 'alice' | 'bob') => ({
  handle,
  roleLabel: 'member',
  tenantRef: TENANTS[handle],
  authKind: 'login',
  originAllowlist: [ORIGIN],
  secret: `pw-${handle}-5c1e9a07`,
  loginConfig: { adapter: 'json', email: `${handle}@lab.test`, loginUrl: `${ORIGIN}/login` },
})

function writeBundle(path: string): void {
  writeFileSync(
    path,
    JSON.stringify({ version: 1, personas: [bundleEntry('alice'), bundleEntry('bob')] }),
    {
      mode: 0o600,
    },
  )
  chmodSync(path, 0o600)
}

/** Compose metadata: an app container naming the SQLite file by URL, and a server container whose psql never answers. */
const CONTAINERS: Readonly<Record<string, { name: string; env: string[] }>> = {
  'ctr-app': {
    name: '/lab-app-1',
    env: [`DATABASE_URL=sqlite://${CONTAINER_DB_FILE}`, 'NODE_ENV=production'],
  },
  'ctr-cache': { name: '/lab-cache-1', env: ['POSTGRES_PASSWORD=unused-lab-password'] },
}

/** Hermetic engine: SANDBOX-RULE admission first, then `ps` / `inspect` / `exec sqlite3` over node:sqlite. */
function stubEngine(dbFile: string, argvLog: string[][]): DbPlantExecutor {
  return {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      argvLog.push([...argv])
      const [verb] = argv
      if (verb === 'ps') {
        assert.ok(argv.includes('label=com.docker.compose.project=lab'))
        return Object.keys(CONTAINERS).join('\n')
      }
      if (verb === 'inspect') {
        const c = CONTAINERS[argv.at(-1)!]!
        return JSON.stringify([c.name, c.env, '/srv/app'])
      }
      assert.equal(verb, 'exec')
      if (argv[2] !== 'sqlite3')
        throw new Error(`Docker command failed (exec): ${argv[2]} not found`)
      assert.equal(argv[1], 'ctr-app')
      assert.equal(argv.at(-2), CONTAINER_DB_FILE)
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
    listSqliteFiles: (query, on) => {
      argvLog.push([...query.argv])
      return sqliteFiles([CONTAINER_DB_FILE])(query, on)
    },
    readSession: HERMETIC_READS,
  }
}

/** The tactical provider the live seam binds (the external LLM edge): no turn runs, so it is never dialed. */
const UNCALLED_PROFILE: ResolvedModelProfile = {
  id: 'prof-matrix-wire-p1',
  name: 'Matrix wire P1 fixture',
  model: 'fixture-model',
  key: 'fixture-key-matrix-wire',
  endpoint: 'http://127.0.0.1:9/v1',
  protocol: 'chat-completions',
  enabled: true,
  priority: 100,
  contextWindow: 128_000,
  maxTokens: 4096,
  thinkingLevel: 'medium',
  roleAffinity: 'any',
  inputCostPerMtok: 0,
  cachedInputCostPerMtok: 0,
  outputCostPerMtok: 0,
  retention: 'none',
  region: 'any',
  healthState: 'closed',
  cooldownUntil: null,
  lastError: null,
}

/**
 * The live seam's own persona projection over the enriched personas: each is vaulted into a real `Store` project and
 * granted to an approved local-lab run, and the production composition root (`buildLiveTestSeam`) builds the seam
 * whose grant personas + grid principals `resolvePersonas` projects.
 */
async function seamPersonas(t: TestContext, entries: readonly PersonaBundleEntry[]) {
  const dir = mkdtempSync(join(root, 'seam-'))
  const storage = new Store(dir)
  const { runId } = await setupApprovedRun(storage, {
    environment: 'local-lab',
    seeds: [ORIGIN],
    personas: entries.map(e => {
      const base = {
        handle: e.handle,
        roleLabel: e.roleLabel,
        ...(e.tenantRef === null ? {} : { tenantRef: e.tenantRef }),
        secret: e.secret,
        canaryMarkers: [...e.canaryMarkers],
        plantedRows: [...e.plantedRows],
      }
      assert.equal(e.authKind, 'login', `${e.handle}: a login persona`)
      return { ...base, authKind: 'login' as const, loginConfig: e.loginConfig }
    }),
  })
  placeRun(storage, runId, { status: 'running', phase: 'threat_model' })
  t.after(() => {
    disposeRunScope(runId)
    storage.close()
  })
  const seam = buildLiveTestSeam(
    {
      storage,
      broker: new RequestBroker(),
      personaAuth: new PersonaAuthManager(),
      canaryBroker: new CanaryBroker({ storage }),
      profiles: [UNCALLED_PROFILE],
      signal: new AbortController().signal,
      maxDurationMs: 60_000,
      permitted: () => true,
    },
    storage.run(runId),
  )
  return resolvePersonas(seam)
}

describe('lab-startup DB plant -> enriched persona bundle -> Turn 0 + host planted matrix', () => {
  test('plants FK-owned rows, refuses the shared row, and both markers stay custody and feed the planted matrix', async t => {
    const dir = mkdtempSync(join(root, 'inproc-'))
    const dbFile = join(dir, 'lab.sqlite')
    seedLabDb(dbFile)
    const bundlePath = join(dir, 'personas.json')
    writeBundle(bundlePath)
    const entries = loadPersonaBundleFile(bundlePath)
    const argvLog: string[][] = []
    const outcome = await runLabDbPlantStartup({
      exec: stubEngine(dbFile, argvLog),
      scope: { kind: 'compose_project', project: 'lab', runtime: 'docker' },
      personas: entries.map(e => ({
        handle: e.handle,
        tenant: e.tenantRef,
        identities: [e.handle, e.authKind === 'login' ? (e.loginConfig.email ?? '') : ''],
      })),
      signal: AbortSignal.timeout(4_000),
    })
    assert.equal(outcome.kind, 'planted')
    if (outcome.kind !== 'planted') return
    assert.deepEqual(outcome.telemetry, {
      rowsPlanted: 2,
      rowsRefused: 2,
      wave2RowsPlanted: 0,
      rowsWithCustody: 2,
      sequencesBumped: 0,
      engines: ['sqlite'],
    })
    const [report] = outcome.databases
    assert.equal(outcome.databases.length, 1)
    assert.deepEqual(report!.identityRefusals, [])
    assert.deepEqual(
      report!.rows.map(r => [
        r.ownerPersona,
        r.table,
        r.status === 'planted' ? r.pkValue : null,
        r.col,
        r.status === 'refused' ? r.reason : r.status,
      ]),
      [
        ['alice', 'notes', '21', 'body', 'planted'],
        ['alice', 'threads', null, 'subject', 'insert_unsatisfiable'],
        ['bob', 'notes', '22', 'body', 'planted'],
        ['bob', 'threads', null, 'subject', 'insert_unsatisfiable'],
      ],
    )
    // Every planted marker is a fresh plant-inserted row (no UPDATE of app state), read back by primary key.
    const db = new DatabaseSync(dbFile)
    const notes = db
      .prepare('SELECT id, body FROM notes ORDER BY id')
      .all()
      .map(r => ({ ...r }))
    assert.equal(db.prepare('SELECT subject FROM threads').get()?.['subject'], 'shared thread')
    assert.equal((db.prepare('SELECT count(*) AS n FROM threads').get() as { n: number }).n, 1)
    db.close()
    const alice = outcome.plantedRowsByPersona.get('alice')!.map(r => r.plaintext)
    const bob = outcome.plantedRowsByPersona.get('bob')!.map(r => r.plaintext)
    assert.deepEqual(notes, [
      { id: 10, body: 'alice private note' },
      { id: 20, body: 'bob private note' },
      { id: 21, body: alice[0] },
      { id: 22, body: bob[0] },
    ])
    for (const m of [...alice, ...bob]) assert.match(m, MARKER_SHAPE)
    assert.ok(!argvLog.some(a => a.join(' ').includes('UPDATE')))
    // Both personas' owned rows ride ONE batched write exec (each row keeps its own verdict).
    assert.equal(argvLog.filter(a => a.join(' ').includes('INSERT INTO')).length, 1)
    assert.ok(
      argvLog.some(a => a[0] === 'exec' && a.includes('psql')),
      'the POSTGRES_* candidate was probed and dropped',
    )

    // Enriched bundle -> persona-bundle validation -> seam persona projection.
    const raw = JSON.parse(readFileSync(bundlePath, 'utf8')) as {
      personas: Record<string, unknown>[]
    }
    const enrichedPath = join(dir, 'personas.enriched.json')
    writeFileSync(
      enrichedPath,
      JSON.stringify({
        ...raw,
        personas: raw.personas.map(p => ({
          ...p,
          canaryMarkers: outcome.plantedRowsByPersona
            .get(String(p['handle']))
            ?.map(r => r.plaintext),
          plantedRows: outcome.plantedRowsByPersona.get(String(p['handle'])),
        })),
      }),
      { mode: 0o600 },
    )
    const enriched = loadPersonaBundleFile(enrichedPath)
    assert.deepEqual(
      enriched.map(e => [e.handle, e.canaryMarkers]),
      [
        ['alice', alice],
        ['bob', bob],
      ],
    )
    const { summaries, prove } = await seamPersonas(t, enriched)
    for (const kind of ['root', 'child_prover'] as const) {
      const prompt = buildWorkerSystemPrompt(
        {
          repo: null,
          allowedOrigins: [ORIGIN],
          personas: summaries,
          kernel: { listOracles: () => ['cross_tenant_read'] },
          telemetry: { recordCounter: () => undefined },
        },
        ORIGIN,
        kind,
      )
      const facts = prompt.split('\nRun facts:\n')[1] ?? ''
      for (const m of [...alice, ...bob])
        assert.ok(!facts.includes(m), `${kind}: ${m} not on Turn 0`)
    }
    assert.deepEqual(
      prove.map(p => [p.id, p.seedMarkers]),
      [
        ['alice', alice],
        ['bob', bob],
      ],
    )

    // The host planted matrix admits each persona's own planted rows as owner-exclusive markers.
    assert.deepEqual(
      ownerPlantedMarkers(prove, 'alice').map(m => m.plaintext),
      [...new Set(alice)],
    )
    assert.deepEqual(
      ownerPlantedMarkers(prove, 'bob').map(m => m.plaintext),
      [...new Set(bob)],
    )
  })

  test('outside lab provenance fails open without touching the engine', async () => {
    const argvLog: string[][] = []
    const outcome = await runLabDbPlantStartup({
      exec: stubEngine(join(root, 'absent.sqlite'), argvLog),
      scope: { kind: 'outside_lab', reason: 'non-loopback origin' },
      personas: [{ handle: 'alice', tenant: TENANTS.alice, identities: ['alice@lab.test'] }],
      signal: AbortSignal.timeout(4_000),
    })
    assert.deepEqual(outcome, {
      kind: 'skipped',
      reason: 'outside_lab_provenance',
      detail: 'non-loopback origin',
    })
    assert.deepEqual(argvLog, [])
  })
})

// ------------------------------------------------------------------------- container env contract detection

interface FakeContainer {
  readonly env: readonly string[]
  /** In-container files `cat` can read (secret mounts). */
  readonly files: Readonly<Record<string, string>>
  /** SQLite files that no client here can open. */
  readonly unopened?: readonly string[]
  /** `inspect .Mounts` (a `_FILE` secret is read only under a read-only `/run/*` mount). */
  readonly mounts?: readonly { readonly Destination: string; readonly RW: boolean }[]
  /** The in-container SQLite file and the host temp file standing in for it. */
  readonly sqlite: { readonly path: string; readonly dbFile: string } | null
  /** The server client's required password env (wrong or missing: access denied). */
  readonly server: { readonly pwEnv: 'MYSQL_PWD' | 'PGPASSWORD'; readonly password: string } | null
}

/** One-table catalog (no FKs) so a reached server engine yields a report without any planting SQL. */
function serverCatalog(engine: 'postgres' | 'mysql', arg: string): string {
  const catalog = {
    columns: [{ t: 'accounts', c: 'id', ty: 'int', cls: 'other', fill: 'engine_filled' }],
    primaryKeys: [{ t: 'accounts', c: 'id', seq: 1 }],
  }
  return catalogAnswer(engine, arg.replace(/^--(command|execute)=/, ''), catalog) ?? ''
}

/** Hermetic engine over fake containers: SANDBOX-RULE admission, then `cat` / `sqlite3` / server clients. */
function containerEngine(
  containers: Readonly<Record<string, FakeContainer>>,
  argvLog: string[][],
): DbPlantExecutor {
  return {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      argvLog.push([...argv])
      if (argv[0] === 'ps') return Object.keys(containers).join('\n')
      if (argv[0] === 'inspect')
        return JSON.stringify([
          `/${argv.at(-1)}`,
          containers[argv.at(-1)!]!.env,
          '/srv/app',
          containers[argv.at(-1)!]!.mounts ?? null,
        ])
      assert.equal(argv[0], 'exec')
      const env = new Map<string, string>()
      let i = 1
      for (; argv[i] === '--env'; i += 2) {
        const kv = argv[i + 1]!
        env.set(kv.slice(0, kv.indexOf('=')), kv.slice(kv.indexOf('=') + 1))
      }
      const c = containers[argv[i]!]!
      const [cmd, ...rest] = argv.slice(i + 1)
      if (cmd === 'cat') {
        assert.equal(rest[0], '--')
        const body = c.files[rest[1]!]
        if (body === undefined) throw new Error(`cat: ${rest[1]}: No such file or directory`)
        return body
      }
      if (cmd === 'sqlite3') {
        // The client ladder's presence probe after a failed exec: this container ships `sqlite3`.
        if (rest.length === 1 && rest[0] === '-version') return '3.50.0\n'
        const [file, sql] = rest.slice(-2) as [string, string]
        const writes = sql.startsWith('UPDATE') || sql.startsWith('INSERT')
        assert.equal(rest.includes('-readonly'), !writes, 'reads open -readonly')
        if (c.sqlite?.path !== file) throw new Error(`unable to open database "${file}"`)
        const db = new DatabaseSync(c.sqlite.dbFile)
        try {
          if (!sql.startsWith('SELECT')) {
            db.exec(sql)
            return ''
          }
          return printedRows(db, sql)
        } finally {
          db.close()
        }
      }
      if ((cmd === 'mariadb' || cmd === 'mysql' || cmd === 'psql') && c.server !== null) {
        // The MySQL-family client ladder's presence probe (`resolveMysqlFamilyBin`): no login needed.
        if (rest.length === 1 && rest[0] === '--version') return `${cmd} Ver 15.1\n`
        if (env.get(c.server.pwEnv) !== c.server.password) throw new Error('access denied')
        return serverCatalog(cmd === 'psql' ? 'postgres' : 'mysql', argv.at(-1)!)
      }
      throw new Error(`Docker command failed (exec): ${cmd} not found`)
    },
    listSqliteFiles: (query, on) => {
      argvLog.push([...query.argv])
      const at = query.argv.find(arg => arg in containers || arg.includes(':/')) ?? ''
      const of = containers[at.split(':')[0]!]
      const files = [...(of?.unopened ?? []), ...(of?.sqlite ? [of.sqlite.path] : [])]
      return sqliteFiles(files)(query, on)
    },
    readSession: HERMETIC_READS,
  }
}

const LAB_PERSONAS = (['alice', 'bob'] as const).map(handle => ({
  handle,
  tenant: TENANTS[handle],
  identities: [`${handle}@lab.test`],
}))

const plantIn = (containers: Readonly<Record<string, FakeContainer>>, argvLog: string[][]) =>
  runLabDbPlantStartup({
    exec: containerEngine(containers, argvLog),
    scope: { kind: 'compose_project', project: 'lab', runtime: 'docker' },
    personas: LAB_PERSONAS,
    signal: AbortSignal.timeout(4_000),
  })

const execsOf = (argvLog: string[][], cmd: string) =>
  argvLog.filter(a => a[0] === 'exec' && a.includes(cmd))

describe('lab DB detection over the image env contract (`<KEY>_FILE` secrets, bare SQLite paths)', () => {
  const secret = 'db-s3cret-7f2a'
  const server = (env: string[], pwEnv: 'MYSQL_PWD' | 'PGPASSWORD'): FakeContainer => ({
    env,
    files: { '/run/kovo-secrets/db_password': `${secret}\n` },
    mounts: [{ Destination: '/run/kovo-secrets', RW: false }],
    sqlite: null,
    server: { pwEnv, password: secret },
  })

  for (const [engine, env, pwEnv, login] of [
    [
      'mariadb',
      [
        'MARIADB_DATABASE=appdb',
        'MARIADB_USER=app',
        'MARIADB_PASSWORD_FILE=/run/kovo-secrets/db_password',
      ],
      'MYSQL_PWD',
      ['--user=app', '--database=appdb'],
    ],
    [
      'mariadb',
      ['MARIADB_DATABASE=appdb', 'MARIADB_ROOT_PASSWORD_FILE=/run/kovo-secrets/db_password'],
      'MYSQL_PWD',
      ['--user=root', '--database=appdb'],
    ],
    [
      'mysql',
      ['MYSQL_DATABASE=appdb', 'MYSQL_ROOT_PASSWORD_FILE=/run/kovo-secrets/db_password'],
      'MYSQL_PWD',
      ['--user=root', '--database=appdb'],
    ],
    [
      'postgres',
      ['POSTGRES_USER=app', 'POSTGRES_PASSWORD_FILE=/run/kovo-secrets/db_password'],
      'PGPASSWORD',
      ['--username=app', '--dbname=app'],
    ],
  ] as const) {
    test(`${engine} configured only via ${env.at(-1)!.split('=')[0]} is detected and introspected`, async () => {
      const argvLog: string[][] = []
      const outcome = await plantIn({ 'ctr-db': server([...env], pwEnv) }, argvLog)
      assert.equal(outcome.kind, 'planted', JSON.stringify(outcome))
      if (outcome.kind !== 'planted') return
      assert.deepEqual(
        outcome.databases.map(d => [d.engine, d.container]),
        [[engine, 'ctr-db']],
      )
      // A MySQL-family root `_FILE` secret is read again by the sibling listing's admin login (`resolveAdminDbConnection`).
      const reads = engine !== 'postgres' && login[0] === '--user=root' ? 2 : 1
      assert.deepEqual(
        execsOf(argvLog, 'cat'),
        Array.from({ length: reads }, () => [
          'exec',
          'ctr-db',
          'cat',
          '--',
          '/run/kovo-secrets/db_password',
        ]),
      )
      const client = execsOf(argvLog, engine === 'postgres' ? 'psql' : engine).filter(
        a => a.at(-1) !== '--version',
      )
      // MySQL / MariaDB first resolve the client binary once (`--version`, no login).
      if (engine !== 'postgres')
        assert.deepEqual(
          argvLog.filter(a => a.at(-1) === '--version'),
          [['exec', 'ctr-db', engine, '--version']],
        )
      // Catalog reads (columns, primary / foreign / unique keys) + the key-counter
      // catalog read (no counters, so no key-max read or raise) + the server's sibling-database enumeration (0 planted:
      // `pg_database` / `information_schema.SCHEMATA`, read through the same login here).
      assert.equal(client.length, 6)
      for (const a of client) {
        assert.deepEqual(
          a.slice(1, 3),
          ['--env', `${pwEnv}=${secret}`],
          'trailing newline stripped',
        )
        for (const flag of login) assert.ok(a.includes(flag), `${flag} in ${a.join(' ')}`)
      }
    })
  }

  for (const file of [
    '/run/kovo-secrets/../../etc/shadow',
    '/etc/passwd',
    '/run/secrets/',
    'run/kovo-secrets/db_password',
    '/run/kovo-secrets-evil/db_password',
  ]) {
    test(`a *_PASSWORD_FILE outside the secret mounts fails closed without a read: ${file}`, async () => {
      const argvLog: string[][] = []
      const c = server(
        ['MARIADB_DATABASE=appdb', 'MARIADB_USER=app', `MARIADB_PASSWORD_FILE=${file}`],
        'MYSQL_PWD',
      )
      const outcome = await plantIn({ 'ctr-db': { ...c, files: { [file]: secret } } }, argvLog)
      assert.equal(outcome.kind, 'skipped')
      if (outcome.kind !== 'skipped') return
      assert.equal(outcome.reason, 'secret_file_refused')
      assert.match(
        outcome.detail,
        /MARIADB_PASSWORD_FILE (is not a normalized absolute file path|is not under a \/run\/\* mount)/,
      )
      assert.ok(!outcome.detail.includes(secret))
      assert.deepEqual(
        argvLog.filter(a => a[0] === 'exec' && a[2] !== 'find'),
        [],
        'no cat, no client',
      )
    })
  }

  test('both MARIADB_PASSWORD and MARIADB_PASSWORD_FILE set is refused (image contract: exclusive)', async () => {
    const argvLog: string[][] = []
    const c = server(
      [
        'MARIADB_DATABASE=appdb',
        'MARIADB_USER=app',
        `MARIADB_PASSWORD=${secret}`,
        'MARIADB_PASSWORD_FILE=/run/kovo-secrets/db_password',
      ],
      'MYSQL_PWD',
    )
    const outcome = await plantIn({ 'ctr-db': c }, argvLog)
    assert.equal(outcome.kind, 'skipped')
    assert.equal(outcome.kind === 'skipped' ? outcome.reason : '', 'secret_file_refused')
    assert.match(outcome.kind === 'skipped' ? outcome.detail : '', /both set/)
    assert.deepEqual(execsOf(argvLog, 'cat'), [])
  })

  test('DB_CONNECTION=sqlite + bare DB_DATABASE path plants; extension-only paths probed; plain dirs ignored', async () => {
    const dir = mkdtempSync(join(root, 'bare-'))
    const dbFile = join(dir, 'lab.sqlite')
    seedLabDb(dbFile)
    const dbPath = '/var/www/html/database/database.sqlite'
    const argvLog: string[][] = []
    const outcome = await plantIn(
      {
        'ctr-app': {
          env: ['DB_CONNECTION=sqlite', `DB_DATABASE=${dbPath}`, 'PHP_INI_DIR=/usr/local/etc/php'],
          files: {},
          sqlite: { path: dbPath, dbFile },
          server: null,
        },
        'ctr-worker': {
          env: ['SQLITE_PATH=/data/app.db', 'APP_HOME=/srv/app', 'PATH=/usr/local/bin:/usr/bin'],
          files: {},
          unopened: ['/data/app.db'],
          sqlite: null,
          server: null,
        },
      },
      argvLog,
    )
    assert.equal(outcome.kind, 'planted', JSON.stringify(outcome))
    if (outcome.kind !== 'planted') return
    assert.deepEqual(outcome.telemetry, {
      rowsPlanted: 2,
      rowsRefused: 2,
      wave2RowsPlanted: 0,
      rowsWithCustody: 2,
      sequencesBumped: 0,
      engines: ['sqlite'],
    })
    const opens = execsOf(argvLog, 'sqlite3').filter(a => a.at(-1) !== '-version')
    const probed = [...new Set(opens.map(a => `${a[1]}:${a.at(-2)}`))].sort()
    assert.deepEqual(probed, [`ctr-app:${dbPath}`, 'ctr-worker:/data/app.db'])
    const db = new DatabaseSync(dbFile)
    const bodies = db
      .prepare('SELECT body FROM notes ORDER BY id')
      .all()
      .map(r => r['body'])
    db.close()
    assert.deepEqual(bodies, [
      'alice private note',
      'bob private note',
      outcome.plantedRowsByPersona.get('alice')!.map(r => r.plaintext)[0],
      outcome.plantedRowsByPersona.get('bob')!.map(r => r.plaintext)[0],
    ])
  })
})

// ---------------------------------------------------------------------------------------------- real process

/** PATH `docker` shim: `ps` lists `containers`, `inspect` serves the app metadata, `exec sqlite3` runs node:sqlite. */
function installDockerShim(dir: string, dbFile: string, containers: string): void {
  const shim = join(dir, 'docker')
  writeFileSync(
    shim,
    `#!/usr/bin/env node
const { DatabaseSync } = require('node:sqlite')
const argv = process.argv.slice(2)
if (argv[0] === 'ps') { process.stdout.write(${JSON.stringify(containers)}); process.exit(0) }
if (argv[0] === 'inspect') {
  process.stdout.write(JSON.stringify(['/lab-app-1', ['DATABASE_URL=sqlite://${CONTAINER_DB_FILE}'], '/srv/app']))
  process.exit(0)
}
${shimListings([CONTAINER_DB_FILE])}
if (argv[0] !== 'exec' || argv[2] !== 'sqlite3' || argv.at(-2) !== ${JSON.stringify(CONTAINER_DB_FILE)}) process.exit(7)
const db = new DatabaseSync(${JSON.stringify(dbFile)})
const sql = argv.at(-1)
if (sql.startsWith('SELECT')) for (const row of db.prepare(sql).all()) console.log(Object.values(row)[0] ?? '')
else db.exec(sql)
db.close()
`,
  )
  chmodSync(shim, 0o755)
}

async function runAuto(t: TestContext, containers: string) {
  const dir = mkdtempSync(join(root, 'cli-'))
  const dbFile = join(dir, 'lab.sqlite')
  seedLabDb(dbFile)
  installDockerShim(dir, dbFile, containers)
  const input = join(dir, 'personas.json')
  writeBundle(input)
  const out = join(dir, 'personas.out.json')
  const args = [
    '--auto',
    '--plant',
    '--personas',
    input,
    '--write-personas',
    out,
    '--compose-project',
    'lab',
    '--json',
  ]
  const res = await spawnAsync(t, process.execPath, ['scripts/kovo-db-plant.mts', ...args], {
    cwd: process.cwd(),
    env: {
      ...process.env,
      NODE_TEST_CONTEXT: '',
      PATH: `${dir}${delimiter}${process.env.PATH ?? ''}`,
      DOCKER_HOST: `unix://${join(dir, 'docker.sock')}`,
    },
    signal: t.signal,
  })
  return { res, input, out, dbFile }
}

describe('scripts/kovo-db-plant.mts --auto (real process, PATH docker shim)', () => {
  test('writes the 0600 bundle with each owner persona planted marker merged into canaryMarkers', async t => {
    const { res, out, dbFile } = await runAuto(t, 'ctr-app\n')
    assert.equal(res.status, 0, res.stderr)
    const report = JSON.parse(res.stdout.trim()) as Record<string, unknown>
    assert.equal(report['outcome'], 'planted', res.stdout)
    assert.deepEqual(report['telemetry'], {
      rowsPlanted: 2,
      rowsRefused: 2,
      wave2RowsPlanted: 0,
      rowsWithCustody: 2,
      sequencesBumped: 0,
      engines: ['sqlite'],
    })
    // No `--whoami-path`: no planting identity is wire-attested, so no planted row counts as owner wire visible.
    assert.deepEqual(report['counters'], {
      'lab_db_plant.rows_owner_wire_visible': 0,
      'lab_db_plant.rows_with_custody': 2,
      'lab_db_plant.wave2_rows_planted': 0,
      'lab_db_plant.sequences_bumped': 0,
    })
    assert.ok(!res.stdout.includes('kovo_tc_'), 'markers stay in the persona file')
    assert.equal(statSync(out).mode & 0o777, 0o600)
    const entries = loadPersonaBundleFile(out)
    const db = new DatabaseSync(dbFile)
    const planted = db.prepare('SELECT id, account_id, body FROM notes ORDER BY id').all().slice(2)
    db.close()
    assert.deepEqual(
      entries.map(e => e.canaryMarkers),
      planted.map(r => [r['body']]),
    )
    for (const e of entries) assert.match(e.canaryMarkers[0]!, MARKER_SHAPE)
    // C106 M2: each marker's lossless planted row custody rides along (pk + marker columns, owner FK edge).
    assert.deepEqual(
      entries.map(e => e.plantedRows),
      planted.map(r => [
        {
          plaintext: r['body'],
          table: 'notes',
          pkCol: 'id',
          markerCol: 'body',
          pk: String(r['id']),
          fkParents: [
            {
              fkCol: 'account_id',
              parentTable: 'accounts',
              parentPkCol: 'id',
              parentPk: String(r['account_id']),
            },
          ],
          ownerFkWalk: 'owned',
        },
      ]),
    )
  })

  test('no DB container in the compose project: exit 0, typed skip, bundle written unchanged', async t => {
    const { res, input, out } = await runAuto(t, '')
    assert.equal(res.status, 0, res.stderr)
    const report = JSON.parse(res.stdout.trim()) as Record<string, unknown>
    assert.equal(report['outcome'], 'skipped')
    assert.equal(report['reason'], 'no_db_container')
    assert.deepEqual(JSON.parse(readFileSync(out, 'utf8')), JSON.parse(readFileSync(input, 'utf8')))
    assert.deepEqual(
      loadPersonaBundleFile(out).map(e => e.canaryMarkers),
      [[], []],
    )
    assert.deepEqual(
      loadPersonaBundleFile(out).map(e => e.plantedRows),
      [[], []],
    )
  })
})
