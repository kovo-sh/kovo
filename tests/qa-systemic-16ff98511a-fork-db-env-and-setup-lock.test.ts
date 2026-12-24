/**
 * QA-SYSTEMIC-16FF98511A: fail-closed fork DB env rewrite and a boot-safe `kovo setup` lock (hermetic, < 5s, no Docker).
 *
 * - `rewriteForkDbEnv` keeps every postgres env value verbatim (the fork runs isolated on its own bridge against a
 *   clone of the live server), and still refuses a SQLite env value that names the live file.
 * - `LabForkRouter`: one caller's `AbortSignal` never reaches the run's shared `S_0` freeze, and a fork launch racing
 *   `disposeRun` is torn down (container, server clone, bridge, target file, `S_0`) before `disposeRun` resolves.
 * - `setup-lock.mjs`: a lock whose pid was recycled (boot / start-time identity mismatch) or belongs to another user
 *   (`EPERM`) is stale and taken over.
 */
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import type { Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { ContainerSupervisor, writeLabRunRecord } from '../src/server/lab-runner.ts'
import { LabForkRouter } from '../src/server/runtime/lab/lab-fork-router.ts'
import { rewriteForkDbEnv } from '../src/server/runtime/lab/lab-fork-db-env.ts'
import type { LabForkTemplate } from '../src/server/runtime/lab/lab-fork-router.ts'
import { LAB_FORK_SOCKET_FILE } from '../src/server/runtime/lab/lab-proxy-relay.ts'
import type { LabUniversePort } from '../src/server/runtime/lab/lab-runner-types.ts'
import { listenDisposableStream } from '../src/server/runtime/disposable-handles.ts'
import { fromTest } from './helpers/disposable.ts'
import { pgForkEngine } from './helpers/pg-fork-server-engine.ts'
import { S0Ledger } from '../src/server/runtime/lab/lab-s0-forkability.ts'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')

const LIVE_PG = {
  engine: 'postgres',
  container: 'kovo-lab-db-0011aabbcc',
  user: 'app',
  database: 'appdb',
  auth: { kind: 'container_local' },
} as const
const FORK_DB = 'kovo_fork_00112233aabbccdd'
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

test('postgres env (jdbc URLs, libpq conninfo, stock compose slots) rides verbatim to the isolated fork', () => {
  for (const [env, live] of [
    [
      {
        JDBC_URL: 'jdbc:postgresql://db:5432/appdb?user=app&password=pw',
        JDBC_OPAQUE: 'jdbc:postgresql:appdb',
        PG_DSN: "host=db port=5432 dbname='appdb' user=app",
        URL_PARAM: 'postgresql://app@db/?dbname=appdb',
        ASYNC: 'postgres+asyncpg://app:pw@db:5432/appdb',
        PDO: 'pgsql:host=db;port=5432;dbname=appdb',
        NPGSQL: 'Host=db;Database=appdb;Username=app',
      },
      LIVE_PG,
    ],
    [
      {
        POSTGRES_DB: 'app',
        POSTGRES_USER: 'app',
        POSTGRES_PASSWORD: 'app',
        DATABASE_URL: 'postgresql://app:pw@db:5432/app',
        DB_NAME: 'app',
      },
      SHARED,
    ],
  ] as const) {
    const out = pgRewrite({ ...env }, live)
    assert.deepEqual(
      out,
      { kind: 'cloned_server', env, extraEnv: {} },
      'never rewritten, never refused by key-name guessing',
    )
  }
})

test('a SQLite env value still naming the live file beside a rewritten key fails closed', () => {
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

function deferred<T>(): { promise: Promise<T>; resolve: (value: T) => void } {
  let resolve!: (value: T) => void
  const promise = new Promise<T>(r => (resolve = r))
  return { promise, resolve }
}

async function routerHarness(
  t: TestContext,
  opts: { freeze: () => Promise<void>; dockerRun: () => Promise<void> },
) {
  const stateDir = mkdtempSync(join(tmpdir(), 'kqs-'))
  const proxyDir = mkdtempSync(join(tmpdir(), 'kqd-'))
  t.after(() => {
    rmSync(stateDir, { recursive: true, force: true })
    rmSync(proxyDir, { recursive: true, force: true })
  })
  const calls: string[][] = []
  const engine = pgForkEngine({
    network: 'kovo-lab-runfork-0011aabb',
    // The env's `db` host is an engine-attested alias: the fork's server clone answers it on the fork bridge.
    servers: [{ container: LIVE_PG.container, aliases: [LIVE_PG.container, 'db'] }],
    primary: { ...PRIMARY, mountArgs: [] },
  })
  const docker: DockerRunner = async args => {
    calls.push(args)
    if (args[0] === 'run' && args.includes('dev.kovo.role=fork')) await opts.dockerRun()
    return engine.answer(args) ?? ''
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
  const startSignals: AbortSignal[] = []
  // A Postgres universe has ONE `S_0` (its frozen servers): the warm DB pool is never started nor checked out.
  const universe: Pick<LabUniversePort, 'start' | 'checkout' | 'disposeRun'> = {
    disposeRun: async () => {},
    start: () => assert.fail('a Postgres universe never starts the warm DB pool'),
    checkout: () => assert.fail('a Postgres fork never checks out a pool fork'),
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
    services: [],
    liveOrigin: 'http://127.0.0.1:18080',
    internalPort: 3000,
    healthPath: '/health',
    healthTimeoutMs: 3_000,
  }
  const router = new LabForkRouter({
    watchForkSensors: async () => async () => undefined,
    s0: new S0Ledger(),
    docker,
    exec: {
      run: async (argv, signal) => {
        if (argv.includes('pg_dumpall')) {
          startSignals.push(signal)
          await opts.freeze()
        }
        return engine.answer(argv) ?? assert.fail(argv.join(' '))
      },
    },
    discover: async () => ({ kind: 'discovered', conns: [LIVE_PG] }),
    volumes: { clone: () => assert.fail('a postgres fork never clones the primary volume') },
    supervisor,
    universe,
    templateFor: runId => (runId === 'run-fork-a' ? template : undefined),
    dbFronts: () => () => [],
    relayImage: { kind: 'lab_proxy_default' },
    forkResolverFor: () => ({ kind: 'engine_internal' }),
    fsSentinelFor: () => undefined,
  })
  return { router, calls, startSignals, proxyDir, engine }
}

test("one caller's abort never tears down the shared S_0 freeze for another caller", async t => {
  const warm = deferred<void>()
  const h = await routerHarness(t, { freeze: () => warm.promise, dockerRun: async () => {} })
  const port = h.router.portFor('run-fork-a')
  const first = new AbortController()
  const firstFork = port.fork(first.signal)
  const secondFork = port.fork(AbortSignal.timeout(4_000))
  await new Promise(r => setImmediate(r))
  for (let i = 0; i < 100 && h.startSignals.length === 0; i++)
    await new Promise(r => setTimeout(r, 5))
  assert.equal(h.startSignals.length, 1, 'the run freezes its S_0 once')
  first.abort(new Error('caller 1 gave up'))
  await assert.rejects(firstFork, /caller 1 gave up/)
  assert.equal(
    h.startSignals[0]?.aborted,
    false,
    "the freeze's lifetime is the run's, not caller 1's",
  )
  warm.resolve()
  const outcome = await secondFork
  assert.equal(outcome.kind, 'forked')
  if (outcome.kind === 'forked') assert.equal(outcome.fork.backend, 'cloned_server')
  assert.equal(h.startSignals[0]?.aborted, false)
  await h.router.disposeRun('run-fork-a')
  assert.equal(h.startSignals[0]?.aborted, true, 'disposeRun ends the run lifetime')
  assert.deepEqual(
    [...h.engine.removedVolumes].sort(),
    [...h.engine.volumes].sort(),
    'every clone volume and S_0 is removed',
  )
})

test('a fork launched concurrently with disposeRun is torn down, never leaked', async t => {
  const engine = deferred<void>()
  const h = await routerHarness(t, { freeze: async () => {}, dockerRun: () => engine.promise })
  const forking = h.router.portFor('run-fork-a').fork(AbortSignal.timeout(4_000))
  const forkRun = (argv: string[]) => argv[0] === 'run' && argv.includes('dev.kovo.role=fork')
  for (let i = 0; i < 100 && !h.calls.some(forkRun); i++) await new Promise(r => setTimeout(r, 5))
  assert.ok(h.calls.some(forkRun), 'the fork reached docker run')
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
  const nameIn = (argv: readonly string[] | undefined) => argv?.[argv.indexOf('--name') + 1]
  const name = nameIn(h.calls.find(forkRun))
  assert.ok(name)
  const removed = (n: string) =>
    h.calls.some(argv => argv[0] === 'container' && argv[1] === 'rm' && argv.includes(n))
  assert.ok(removed(name), 'the racing fork container is reaped')
  const cloneName = nameIn(h.engine.clones[0])
  assert.ok(cloneName && removed(cloneName), 'its server clone is reaped too')
  assert.deepEqual(h.engine.removedNetworks, h.engine.networks, 'and its bridge')
  assert.deepEqual(
    readdirSync(h.proxyDir).filter(f => f.endsWith('.target')),
    [],
  )
  assert.deepEqual(
    [...h.engine.removedVolumes].sort(),
    [...h.engine.volumes].sort(),
    'and every clone volume and S_0',
  )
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
