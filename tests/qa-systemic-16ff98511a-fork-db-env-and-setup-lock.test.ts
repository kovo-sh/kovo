/**
 * QA-SYSTEMIC-16FF98511A: fail-closed fork DB env rewrite and a boot-safe `kovo setup` lock (hermetic, < 5s, no Docker).
 *
 * - `rewriteForkDbEnv` rewrites JDBC postgres URLs and libpq conninfo strings component-exactly, never clobbers a
 *   credential that merely equals the live DB name, and refuses when any env value still reaches the live DB.
 * - `LabForkRouter`: one caller's `AbortSignal` never reaches the shared warm pool, and a fork launch racing
 *   `disposeRun` is torn down (container, target file, DB fork) before `disposeRun` resolves.
 * - `setup-lock.mjs`: a lock whose pid was recycled (boot / start-time identity mismatch) or belongs to another user
 *   (`EPERM`) is stale and taken over.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import type { Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { ContainerSupervisor, writeLabRunRecord } from '../src/server/lab-runner.ts'
import { LabForkRouter, rewriteForkDbEnv } from '../src/server/runtime/lab/lab-fork-router.ts'
import type { LabForkTemplate } from '../src/server/runtime/lab/lab-fork-router.ts'
import { LAB_FORK_SOCKET_FILE } from '../src/server/runtime/lab/lab-proxy-relay.ts'
import type {
  LabUniverseForkHandle,
  LabUniversePort,
  LabUniverseStartOutcome,
} from '../src/server/runtime/lab/lab-runner-types.ts'
import { listenDisposableStream } from '../src/server/runtime/disposable-handles.ts'
import { fromTest } from './helpers/disposable.ts'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')

const LIVE_PG = {
  engine: 'postgres',
  container: 'kovo-lab-db-0011aabbcc',
  user: 'app',
  database: 'appdb',
  auth: { kind: 'container_local' },
} as const
const FORK_DB = 'kovo_fork_00112233aabbccdd'
const FORK_PG = { ...LIVE_PG, database: FORK_DB } as const
const PRIMARY = { name: 'kovo-lab-app-aabbccdd00', id: 'a'.repeat(64) }
const BASE = { primaryData: { kind: 'none' }, primaryContainer: PRIMARY } as const

const pgRewrite = (env: Record<string, string>, live = LIVE_PG as typeof LIVE_PG | typeof SHARED) =>
  rewriteForkDbEnv({
    ...BASE,
    pairs: [{ live, fork: { ...live, database: FORK_DB } }],
    env,
    extraEnv: {},
  })

/** The live DB and its owner role share one name (the stock postgres image default). */
const SHARED = { ...LIVE_PG, user: 'app', database: 'app' } as const

test('jdbc:postgresql URLs and libpq conninfo strings are redirected to the fork DB with zero residual', () => {
  const out = pgRewrite({
    JDBC_URL: 'jdbc:postgresql://db:5432/appdb?user=app&password=pw',
    JDBC_OPAQUE: 'jdbc:postgresql:appdb',
    PG_DSN: "host=db port=5432 dbname='appdb' user=app",
    PG_DSN_BARE: 'dbname=appdb host=db',
    URL_PARAM: 'postgresql://app@db/?dbname=appdb',
    OTHER: 'host=db dbname=otherdb',
  })
  assert.equal(out.kind, 'rewritten')
  if (out.kind !== 'rewritten') return
  assert.equal(out.env.JDBC_URL, `jdbc:postgresql://db:5432/${FORK_DB}?user=app&password=pw`)
  assert.equal(out.env.JDBC_OPAQUE, `jdbc:postgresql:${FORK_DB}`)
  assert.equal(out.env.PG_DSN, `host=db port=5432 dbname=${FORK_DB} user=app`)
  assert.equal(out.env.PG_DSN_BARE, `dbname=${FORK_DB} host=db`)
  assert.equal(new URL(out.env.URL_PARAM ?? '').searchParams.get('dbname'), FORK_DB)
  assert.equal(out.env.OTHER, 'host=db dbname=otherdb')
  assert.deepEqual(
    [...out.keys].sort(),
    ['JDBC_OPAQUE', 'JDBC_URL', 'PG_DSN', 'PG_DSN_BARE', 'URL_PARAM'].sort(),
  )
  for (const value of Object.values(out.env)) assert.ok(!value.includes('appdb'), value)

  // libpq's default database is the user name: a conninfo / URL without one that resolves to the live DB is pinned.
  const implicit = pgRewrite({ DSN: 'host=db user=app', URL: 'postgres://app:pw@db' }, SHARED)
  assert.equal(implicit.kind, 'rewritten')
  if (implicit.kind !== 'rewritten') return
  assert.equal(implicit.env.DSN, `host=db user=app dbname=${FORK_DB}`)
  assert.equal(implicit.env.URL, `postgres://app:pw@db/${FORK_DB}`)
})

test('stock postgres image compose env (POSTGRES_DB == POSTGRES_USER) forks only once PGDATABASE pins the client DB', () => {
  const compose = {
    POSTGRES_DB: 'app',
    POSTGRES_USER: 'app',
    POSTGRES_PASSWORD: 'pw',
    DATABASE_URL: 'postgresql://app:pw@db:5432/app',
  }
  // `POSTGRES_DB` is a server-image init var no client reads: the user-named default still reaches the live DB.
  assert.deepEqual(pgRewrite(compose, SHARED), { kind: 'refused', reason: 'db_env_unrewritable' })
  const pinned = pgRewrite({ ...compose, PGDATABASE: 'app' }, SHARED)
  assert.equal(pinned.kind, 'rewritten')
  if (pinned.kind !== 'rewritten') return
  assert.deepEqual(pinned.env, {
    POSTGRES_DB: FORK_DB,
    POSTGRES_USER: 'app',
    POSTGRES_PASSWORD: 'pw',
    DATABASE_URL: `postgresql://app:pw@db:5432/${FORK_DB}`,
    PGDATABASE: FORK_DB,
  })
  assert.deepEqual([...pinned.keys].sort(), ['DATABASE_URL', 'PGDATABASE', 'POSTGRES_DB'])

  // A password that equals the live DB name is a credential slot: preserved, never clobbered or refused.
  const passwordIsDb = pgRewrite(
    { POSTGRES_DB: 'app', POSTGRES_USER: 'app', POSTGRES_PASSWORD: 'app', PGDATABASE: 'app' },
    SHARED,
  )
  assert.equal(passwordIsDb.kind, 'rewritten')
  if (passwordIsDb.kind !== 'rewritten') return
  assert.deepEqual(passwordIsDb.env, {
    POSTGRES_DB: FORK_DB,
    POSTGRES_USER: 'app',
    POSTGRES_PASSWORD: 'app',
    PGDATABASE: FORK_DB,
  })

  // The spec-exact slots never launder a residual live reference elsewhere.
  for (const residual of [
    'postgres+asyncpg://app:pw@db:5432/app',
    'pgsql:host=db;port=5432;dbname=app',
  ]) {
    assert.deepEqual(
      pgRewrite(
        { POSTGRES_DB: 'app', POSTGRES_USER: 'app', PGDATABASE: 'app', OTHER_DB_URL: residual },
        SHARED,
      ),
      { kind: 'refused', reason: 'db_env_unrewritable' },
      residual,
    )
  }
  // A free-form key holding the shared bare name stays ambiguous: refused.
  assert.deepEqual(pgRewrite({ POSTGRES_DB: 'app', DB_NAME: 'app' }, SHARED), {
    kind: 'refused',
    reason: 'db_env_unrewritable',
  })
})

test('an unrewritable live DB reference beside a rewritten key fails closed', () => {
  const rewritable = { DATABASE_URL: 'postgres://app:pw@db:5432/appdb' }
  for (const residual of [
    'postgres+asyncpg://app:pw@db:5432/appdb',
    'jdbc:postgresql://db1:5432,db2:5432/appdb',
    'pgsql:host=db;port=5432;dbname=appdb',
    'Host=db;Database=appdb;Username=app',
    'postgres://app:pw@db/%E0%A4%A',
  ]) {
    assert.deepEqual(
      pgRewrite({ ...rewritable, SECOND_DB_URL: residual }),
      { kind: 'refused', reason: 'db_env_unrewritable' },
      residual,
    )
  }
  // A value that merely mentions the name outside any URL / DSN component is not a DB reference.
  assert.equal(pgRewrite({ ...rewritable, BANNER: 'appdb-service' }).kind, 'rewritten')

  const live = { engine: 'sqlite', container: PRIMARY.id, file: '/app/data/app.db' } as const
  const sqlite = rewriteForkDbEnv({
    env: { DATABASE_URL: 'sqlite:/app/data/app.db', RELATIVE_DB: 'file:./data/app.db?mode=rwc' },
    extraEnv: {},
    pairs: [{ live, fork: { ...live, file: '/app/data/kovo-fork-00112233aabbccdd.sqlite' } }],
    primaryData: {
      kind: 'volume',
      volumeName: 'kovo-lab-data-runforka-app-aa11',
      volumeNonce: 'aa11',
      dataDir: '/app/data',
      baselineVolume: null,
      user: '10001:10001',
    },
    primaryContainer: PRIMARY,
  })
  assert.deepEqual(sqlite, { kind: 'refused', reason: 'db_env_unrewritable' })
})

test('exact-value rewrite never clobbers a credential that equals the live DB name', () => {
  const distinct = pgRewrite({ DB_USER: 'app', DB_NAME: 'appdb', DB_PASSWORD: 'pw' })
  assert.equal(distinct.kind, 'rewritten')
  if (distinct.kind !== 'rewritten') return
  assert.deepEqual(distinct.env, { DB_USER: 'app', DB_NAME: FORK_DB, DB_PASSWORD: 'pw' })

  // User and DB share `app`: URL / conninfo components and the libpq-spec env slots disambiguate exactly.
  const shared = pgRewrite(
    {
      DATABASE_URL: 'postgres://app:pw@db:5432/app',
      PG_DSN: 'host=db user=app dbname=app',
      PGUSER: 'app',
      PGDATABASE: 'app',
    },
    SHARED,
  )
  assert.equal(shared.kind, 'rewritten')
  if (shared.kind !== 'rewritten') return
  assert.deepEqual(shared.env, {
    DATABASE_URL: `postgres://app:pw@db:5432/${FORK_DB}`,
    PG_DSN: `host=db user=app dbname=${FORK_DB}`,
    PGUSER: 'app',
    PGDATABASE: FORK_DB,
  })

  // A bare `app` under a free-form key could be the user OR the DB: refused, never silently clobbered.
  assert.deepEqual(pgRewrite({ DB_USER: 'app', DB_NAME: 'app' }, SHARED), {
    kind: 'refused',
    reason: 'db_env_unrewritable',
  })
  const passwordLive = { ...LIVE_PG, auth: { kind: 'password_env', password: 'appdb' } } as const
  assert.deepEqual(
    rewriteForkDbEnv({
      ...BASE,
      pairs: [{ live: passwordLive, fork: { ...passwordLive, database: FORK_DB } }],
      env: { DATABASE_URL: 'postgres://app:appdb@db/appdb', DB_PASS: 'appdb' },
      extraEnv: {},
    }),
    { kind: 'refused', reason: 'db_env_unrewritable' },
  )
})

function deferred<T>(): { promise: Promise<T>; resolve: (value: T) => void } {
  let resolve!: (value: T) => void
  const promise = new Promise<T>(r => (resolve = r))
  return { promise, resolve }
}

async function routerHarness(
  t: TestContext,
  opts: { start: () => Promise<LabUniverseStartOutcome>; dockerRun: () => Promise<void> },
) {
  const stateDir = mkdtempSync(join(tmpdir(), 'kqs-'))
  const proxyDir = mkdtempSync(join(tmpdir(), 'kqd-'))
  t.after(() => {
    rmSync(stateDir, { recursive: true, force: true })
    rmSync(proxyDir, { recursive: true, force: true })
  })
  const calls: string[][] = []
  const docker: DockerRunner = async args => {
    calls.push(args)
    if (args[0] === 'run') await opts.dockerRun()
    return ''
  }
  const supervisor = new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid })
  writeLabRunRecord(stateDir, {
    version: 1,
    runId: 'run-fork-a',
    networkName: 'kovo-lab-runfork-0011aabb',
    containerNames: [PRIMARY.name],
    containerIds: [PRIMARY.id],
    volumes: [],
    startedAt: Date.now(),
    updatedAt: Date.now(),
    pid: process.pid,
  })
  const onFork = (socket: Socket): void => {
    socket.once('data', () => socket.end('HTTP/1.0 200 OK\r\n\r\n'))
  }
  await listenDisposableStream(fromTest(t), onFork, {
    socketPath: join(proxyDir, LAB_FORK_SOCKET_FILE),
  })
  const drops: string[] = []
  const startSignals: AbortSignal[] = []
  const handle: LabUniverseForkHandle = {
    forkId: FORK_DB,
    backend: 'postgres_template',
    connections: [FORK_PG],
    dispose: async () => {
      drops.push(FORK_DB)
    },
  }
  const universe: Pick<LabUniversePort, 'start' | 'checkout'> = {
    start: (_runId, _conn, _exec, signal) => {
      startSignals.push(signal)
      return opts.start()
    },
    checkout: () => ({ kind: 'forked', handle, checkoutMs: 0, backend: 'postgres_template' }),
  }
  const template: LabForkTemplate = {
    runArgs: {
      containerName: PRIMARY.name,
      networkName: 'kovo-lab-runfork-0011aabb',
      runId: 'run-fork-a',
      serviceName: 'app',
      imageName: 'kovo-lab-img-app-aabbccdd00:local',
      cmd: ['node', '/app/server.js'],
      internalPort: 8080,
      mountArgs: [],
      env: { DATABASE_URL: 'postgres://app:pw@db:5432/appdb' },
      extraEnv: {},
      memoryLimit: '512m',
      cpus: '1.0',
      pidsLimit: 128,
      user: '10001:10001',
      readOnly: true,
      writableTmpfs: [],
      networkAliases: ['app'],
      extraLabels: { 'dev.kovo.owner-pid': '4242' },
      resolver: { kind: 'engine_internal', reason: 'sinkhole_not_bound' },
      networkIdentity: { kind: 'service_aliases' },
    },
    primaryContainer: PRIMARY,
    primaryData: { kind: 'none' },
    proxyDir,
    internalPort: 3000,
    healthPath: '/health',
    healthTimeoutMs: 3_000,
  }
  const router = new LabForkRouter({
    docker,
    exec: { run: async () => '' },
    discover: async () => ({ kind: 'discovered', conns: [LIVE_PG] }),
    volumes: { clone: () => assert.fail('a postgres fork never clones the primary volume') },
    supervisor,
    universe,
    templateFor: runId => (runId === 'run-fork-a' ? template : undefined),
  })
  return { router, calls, drops, startSignals, proxyDir }
}

const WARM: LabUniverseStartOutcome = { kind: 'warm', backend: 'postgres_template', standby: 1 }

test("one caller's abort never tears down the shared warm pool for another caller", async t => {
  const warm = deferred<LabUniverseStartOutcome>()
  const h = await routerHarness(t, { start: () => warm.promise, dockerRun: async () => {} })
  const port = h.router.portFor('run-fork-a')
  const first = new AbortController()
  const firstFork = port.fork(first.signal)
  const secondFork = port.fork(AbortSignal.timeout(4_000))
  await new Promise(r => setImmediate(r))
  assert.equal(h.startSignals.length, 1, 'the pool starts once for the run')
  first.abort(new Error('caller 1 gave up'))
  await assert.rejects(firstFork, /caller 1 gave up/)
  assert.equal(
    h.startSignals[0]?.aborted,
    false,
    "the pool's lifetime is the run's, not caller 1's",
  )
  warm.resolve(WARM)
  const outcome = await secondFork
  assert.equal(outcome.kind, 'forked')
  assert.equal(h.startSignals[0]?.aborted, false)
  await h.router.disposeRun('run-fork-a')
  assert.equal(h.startSignals[0]?.aborted, true, 'disposeRun ends the pool lifetime')
  assert.deepEqual(h.drops, [FORK_DB])
})

test('a fork launched concurrently with disposeRun is torn down, never leaked', async t => {
  const engine = deferred<void>()
  const h = await routerHarness(t, { start: async () => WARM, dockerRun: () => engine.promise })
  const forking = h.router.portFor('run-fork-a').fork(AbortSignal.timeout(4_000))
  for (let i = 0; i < 100 && !h.calls.some(argv => argv[0] === 'run'); i++)
    await new Promise(r => setTimeout(r, 5))
  assert.ok(
    h.calls.some(argv => argv[0] === 'run'),
    'the fork reached docker run',
  )
  const disposing = h.router.disposeRun('run-fork-a')
  engine.resolve() // the engine ignores the abort and finishes the launch anyway
  await disposing
  // The launch either aborts on the run's lifetime or finishes and finds its run gone: never a live `forked` handle.
  const settled = await forking.then(
    outcome => outcome,
    (error: unknown) => error,
  )
  if (settled instanceof Error) assert.match(settled.message, /aborted|disposed/i)
  else assert.deepEqual(settled, { kind: 'unavailable', reason: 'run_disposed' })
  const name = h.calls.find(argv => argv[0] === 'run')?.find(a => a.startsWith('kovo-lab-fork-'))
  assert.ok(name)
  assert.ok(
    h.calls.some(argv => argv[0] === 'container' && argv[1] === 'rm' && argv.includes(name)),
    'the racing fork container is reaped',
  )
  assert.equal(existsSync(join(h.proxyDir, `fork-${FORK_DB}.target`)), false)
  assert.deepEqual(h.drops, [FORK_DB])
})

interface SetupLockModule {
  activeSetupRun(home: string, pid?: number): { pid: number } | null
  acquireSetupLock(
    home: string,
    nowMs: number,
    pid?: number,
  ): { kind: string; release?: () => void }
}
const loadSetupLock = async (): Promise<SetupLockModule> =>
  (await import(
    pathToFileURL(join(ROOT, 'packages/cli/src/setup-lock.mjs')).href
  )) as SetupLockModule

function lockHome(t: TestContext, record: unknown): string {
  const home = mkdtempSync(join(tmpdir(), 'kql-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  mkdirSync(join(home, 'run'), { recursive: true, mode: 0o700 })
  writeFileSync(join(home, 'run', 'setup.lock'), `${JSON.stringify(record)}\n`, { mode: 0o600 })
  return home
}

const procIdentity = (pid: number) => {
  const stat = readFileSync(`/proc/${pid}/stat`, 'utf8')
  return {
    bootId: readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim(),
    startTime: stat.slice(stat.lastIndexOf(')') + 2).split(' ')[19],
  }
}

test(
  'setup lock: a recycled or foreign owner pid is stale; the identical owner process still holds it',
  {
    skip: !existsSync('/proc/sys/kernel/random/boot_id') && 'needs Linux /proc',
  },
  async t => {
    const { activeSetupRun, acquireSetupLock } = await loadSetupLock()
    const owner = process.ppid // alive and owned by this user
    const base = { pid: owner, step: 'install', startedAt: new Date(0).toISOString() }
    const live = lockHome(t, { ...base, identity: procIdentity(owner) })
    assert.equal(activeSetupRun(live)?.pid, owner, 'the very owner process holds the lock')
    assert.equal(acquireSetupLock(live, Date.now()).kind, 'busy')

    const rebooted = lockHome(t, {
      ...base,
      identity: { ...procIdentity(owner), bootId: 'previous-boot' },
    })
    assert.equal(activeSetupRun(rebooted), null, 'a pid recycled after a reboot is stale')
    const recycled = lockHome(t, { ...base, identity: { ...procIdentity(owner), startTime: '1' } })
    assert.equal(activeSetupRun(recycled), null, 'a pid recycled within this boot is stale')
    const lock = acquireSetupLock(recycled, Date.now())
    assert.equal(lock.kind, 'acquired')
    const written = JSON.parse(readFileSync(join(recycled, 'run', 'setup.lock'), 'utf8')) as {
      pid: number
      startedAt: string
      identity: unknown
    }
    assert.deepEqual(written, {
      pid: process.pid,
      step: null,
      startedAt: written.startedAt,
      identity: procIdentity(process.pid),
    })
    lock.release?.()

    if (process.getuid?.() !== 0) {
      const foreign = lockHome(t, { pid: 1, step: null, startedAt: '' })
      assert.equal(
        activeSetupRun(foreign),
        null,
        "an EPERM pid (another user's process) never blocks setup",
      )
    }
  },
)
