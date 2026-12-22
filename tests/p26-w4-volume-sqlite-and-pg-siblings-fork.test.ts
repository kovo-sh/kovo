/**
 * P26-W4: live `S_0` forks on booted volume-backed SQLite stacks and multi-DB Postgres stacks (hermetic, no Docker).
 *
 * - Volume SQLite: every fork mounts its own clone of the primary's data volume (never the live one), the `S_0` fork
 *   file is moved over the live file path after the live `-wal` / `-shm` / `-journal` are removed, the env rides
 *   verbatim (env- and code-configured DB paths alike), and `dispose()` removes the clone.
 * - Multi-DB Postgres: every discovered sibling DB of every server is selected, frozen / minted / dropped as one
 *   atomic tuple; every live server is frozen whole once (`S_0` volume) and each fork runs only on its own bridge
 *   with one clone per server answering that server's names (every sibling DB, the env verbatim), all reaped on
 *   teardown. A primary sharing a PostgreSQL socket dir, or a sibling discovery gap, fails closed.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import type { Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { ContainerSupervisor, writeLabRunRecord } from '../src/server/lab-runner.ts'
import { listenDisposableStream } from '../src/server/runtime/disposable-handles.ts'
import type { DbConnection, DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import {
  LabForkRouter,
  rewriteForkDbEnv,
  selectForkDbConnections,
} from '../src/server/runtime/lab/lab-fork-router.ts'
import type { LabForkTemplate } from '../src/server/runtime/lab/lab-fork-router.ts'
import type { LabForkLiveDbDiscovery } from '../src/server/runtime/lab/lab-fork-universe-discovery.ts'
import { forkVolumeMountArgs } from '../src/server/runtime/lab/lab-fork-volume-clone.ts'
import { LAB_FORK_SOCKET_FILE } from '../src/server/runtime/lab/lab-proxy-relay.ts'
import type { LabPrimaryVolume } from '../src/server/runtime/lab/lab-runner-base.ts'
import type {
  LabUniverseForkHandle,
  LabUniverseMembers,
  LabUniversePort,
} from '../src/server/runtime/lab/lab-runner-types.ts'
import { createLabUniversePort } from '../src/server/runtime/lab/lab-universe-pool.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { fromTest } from './helpers/disposable.ts'
import { flagValues, pgForkEngine } from './helpers/pg-fork-server-engine.ts'

const PRIMARY = { name: 'kovo-lab-app-aabbccdd00', id: 'a'.repeat(64) }
const pg = (database: string, container = 'kovo-lab-db-0011aabbcc'): DbConnection => ({
  engine: 'postgres',
  container,
  user: 'app',
  database,
  auth: { kind: 'container_local' },
})
const APP = pg('appdb')
const REPORTS = pg('reports')
const MAINT = pg('postgres')
const VOLUME: LabPrimaryVolume = {
  kind: 'volume',
  volumeName: 'kovo-lab-data-runforka-app-aa11',
  volumeNonce: 'aa11',
  dataDir: '/app/data',
  baselineVolume: null,
  user: '10001:10001',
}
const CLONE: LabPrimaryVolume = {
  ...VOLUME,
  volumeName: 'kovo-lab-data-runforka-app-bb22',
  volumeNonce: 'bb22',
}
const LIVE_SQLITE: DbConnection = {
  engine: 'sqlite',
  container: PRIMARY.id,
  file: '/app/data/app.db',
}
const FORK_SQLITE: DbConnection = {
  ...LIVE_SQLITE,
  file: '/app/data/kovo-fork-00112233aabbccdd.sqlite',
}
const LIVE_MOUNT = `type=volume,source=${VOLUME.volumeName},target=/app/data`
const CLONE_MOUNT = `type=volume,source=${CLONE.volumeName},target=/app/data`
const signal = AbortSignal.timeout(10_000)

const databaseOf = (conn: DbConnection): string =>
  conn.engine === 'sqlite' ? conn.file : conn.database

// --- selection & env rewrite -------------------------------------------------------------------------------------

test('selectForkDbConnections selects every Postgres DB of every server, never reading the env', () => {
  const DB2_APP = pg('appdb', 'kovo-lab-db2-0011aabbcc')
  assert.deepEqual(selectForkDbConnections([MAINT, APP, REPORTS]), {
    kind: 'selected',
    live: [MAINT, APP, REPORTS],
  })
  // Two servers holding the same database name: each server's own proxy routes its own name.
  assert.deepEqual(selectForkDbConnections([APP, DB2_APP]), {
    kind: 'selected',
    live: [APP, DB2_APP],
  })
  const ambiguous = { kind: 'unavailable', reason: 'db_connections_ambiguous' } as const
  // A SQLite file among several (reachable without any env value).
  assert.deepEqual(selectForkDbConnections([APP, LIVE_SQLITE]), ambiguous)
})

test('rewriteForkDbEnv keeps the env verbatim for every (live_i -> fork_i) pair of every server', () => {
  const base = { extraEnv: {}, primaryData: { kind: 'none' }, primaryContainer: PRIMARY } as const
  const env = {
    DATABASE_URL: 'postgres://app:pw@db:5432/appdb',
    REPORTS_DSN: "host=db dbname='reports' user=ro",
    ODBC: 'Driver=pg;Database=reports',
    PGUSER: 'reports',
  }
  const db2 = 'kovo-lab-db2-0011aabbcc'
  const ok = rewriteForkDbEnv({
    ...base,
    pairs: [
      { live: APP, fork: pg('kovo_fork_a') },
      { live: REPORTS, fork: pg('kovo_fork_b') },
      { live: pg('appdb', db2), fork: pg('kovo_fork_c', db2) },
    ],
    env,
  })
  assert.deepEqual(ok, { kind: 'pg_cloned_server', env, extraEnv: {} })
})

test('a booted volume SQLite primary is an exact volume clone with the env verbatim; anything else refuses', () => {
  const clone = { kind: 'volume_clone', volume: VOLUME } as const
  const envs: Record<string, string>[] = [
    { DATABASE_URL: 'file:/app/data/app.db' },
    { NODE_ENV: 'production' },
  ]
  for (const env of envs) {
    assert.deepEqual(
      rewriteForkDbEnv({
        env,
        extraEnv: {},
        pairs: [{ live: LIVE_SQLITE, fork: FORK_SQLITE }],
        primaryData: clone,
        primaryContainer: PRIMARY,
      }),
      {
        kind: 'exact_volume_clone',
        env,
        extraEnv: {},
        volume: VOLUME,
        liveFile: LIVE_SQLITE.engine === 'sqlite' ? LIVE_SQLITE.file : '',
        forkFile: FORK_SQLITE.engine === 'sqlite' ? FORK_SQLITE.file : '',
      },
    )
  }
  const unshareable = { kind: 'refused', reason: 'sqlite_tmpfs_unshareable' } as const
  const outside: DbConnection = { ...LIVE_SQLITE, file: '/srv/app.db' }
  for (const [live, fork, container] of [
    [outside, { ...outside, file: '/srv/kovo-fork-1.sqlite' }, PRIMARY],
    [LIVE_SQLITE, FORK_SQLITE, { name: 'other', id: 'c'.repeat(64) }],
  ] as const)
    assert.deepEqual(
      rewriteForkDbEnv({
        env: {},
        extraEnv: {},
        pairs: [{ live, fork }],
        primaryData: clone,
        primaryContainer: container,
      }),
      unshareable,
    )
})

test('forkVolumeMountArgs swaps exactly the live data-volume mount and throws when it cannot', () => {
  const others = ['--mount', 'type=volume,source=kovo-lab-data-runforka-app-cache,target=/cache']
  assert.deepEqual(
    forkVolumeMountArgs(['--mount', LIVE_MOUNT, ...others], VOLUME, CLONE.volumeName),
    ['--mount', CLONE_MOUNT, ...others],
  )
  assert.throws(
    () => forkVolumeMountArgs(others, VOLUME, CLONE.volumeName),
    /not mounted exactly once/,
  )
  assert.throws(
    () =>
      forkVolumeMountArgs(['--mount', LIVE_MOUNT, '--mount', LIVE_MOUNT], VOLUME, CLONE.volumeName),
    /not mounted exactly once/,
  )
})

test('forkVolumeMountArgs matches the live volume name component-exactly, never as a substring', () => {
  // A sibling volume whose name extends the live one is a different volume: the swap keeps it verbatim.
  const sibling = ['--mount', `type=volume,source=${VOLUME.volumeName}-cache,target=/cache`]
  assert.deepEqual(
    forkVolumeMountArgs(['--mount', LIVE_MOUNT, ...sibling], VOLUME, CLONE.volumeName),
    ['--mount', CLONE_MOUNT, ...sibling],
  )
  // Any other argument naming the live volume itself (a second `-v` mount, a host path into it) still throws.
  for (const residual of [
    ['-v', `${VOLUME.volumeName}:/backup`],
    ['--mount', `type=bind,source=/var/lib/docker/volumes/${VOLUME.volumeName}/_data,target=/x`],
  ])
    assert.throws(
      () => forkVolumeMountArgs(['--mount', LIVE_MOUNT, ...residual], VOLUME, CLONE.volumeName),
      /not mounted exactly once/,
    )
})

// --- universe pool: atomic multi-DB tuples -------------------------------------------------------------------------

function postgresEngine(failOn: (sql: string) => boolean = () => false) {
  const sqls: string[] = []
  const executor: DbPlantExecutor = {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      const sql = (argv.at(-1) ?? '').replace(/^--command=/, '')
      sqls.push(sql)
      if (failOn(sql)) throw new Error('psql: ERROR: out of disk')
      return ''
    },
  }
  const named = (verb: 'CREATE' | 'DROP') =>
    sqls.flatMap(
      sql => new RegExp(`^${verb} DATABASE (?:IF EXISTS )?"([^"]+)"`).exec(sql)?.[1] ?? [],
    )
  return { sqls, executor, named }
}

test('a multi-DB universe freezes, mints, checks out and drops every member as one tuple', async () => {
  const engine = postgresEngine()
  const port = createLabUniversePort({ standby: 1 })
  assert.deepEqual(await port.start('run-multi', [APP, REPORTS], engine.executor, signal), {
    kind: 'warm',
    backend: 'postgres_template',
    standby: 1,
  })
  const outcome = port.checkout('run-multi')
  assert.equal(outcome.kind, 'forked')
  if (outcome.kind !== 'forked') return
  const [appFork, reportsFork] = outcome.handle.connections.map(databaseOf)
  assert.equal(outcome.handle.connections.length, 2)
  assert.equal(appFork, outcome.handle.forkId, 'the tuple id is its first member fork')
  assert.notEqual(appFork, reportsFork)
  assert.ok(
    engine.sqls.some(sql =>
      sql.endsWith(
        `"${appFork}" WITH TEMPLATE "${engine.named('CREATE')[0]}" STRATEGY = FILE_COPY`,
      ),
    ),
    'the app fork is minted from the app S_0',
  )
  await outcome.handle.dispose()
  assert.deepEqual(engine.named('DROP'), [appFork, reportsFork])
  await port.disposeRun('run-multi')
  assert.deepEqual([...engine.named('DROP')].sort(), [...engine.named('CREATE')].sort())
})

test('a partial tuple mint never reaches a checkout and teardown drops every member', async () => {
  let mints = 0
  const engine = postgresEngine(
    sql => sql.startsWith('CREATE DATABASE "kovo_fork_') && ++mints === 2,
  )
  const port = createLabUniversePort({ standby: 1 })
  await assert.rejects(
    port.start('run-partial', [APP, REPORTS], engine.executor, signal),
    /out of disk/,
  )
  assert.deepEqual(port.checkout('run-partial'), { kind: 'unsupported', reason: 'not_started' })
  // Both S_0s, the first member fork, and the failed second member: every one is dropped all the same.
  assert.equal(engine.named('CREATE').length, 4)
  assert.deepEqual([...new Set(engine.named('DROP'))].sort(), [...engine.named('CREATE')].sort())
})

// --- router ----------------------------------------------------------------------------------------------------------

function runArgs(env: Record<string, string>, mountArgs: string[]): LabForkTemplate['runArgs'] {
  return {
    containerName: PRIMARY.name,
    networkName: 'kovo-lab-runfork-0011aabb',
    runId: 'run-fork-a',
    serviceName: 'app',
    imageName: 'kovo-lab-img-app-aabbccdd00:local',
    cmd: ['node', '/app/server.js'],
    internalPort: 8080,
    mountArgs,
    env,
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
  }
}

async function routerHarness(
  t: TestContext,
  opts: {
    readonly discovery: LabForkLiveDbDiscovery
    readonly forks: LabUniverseMembers
    readonly template: (proxyDir: string) => LabForkTemplate
  },
) {
  const stateDir = mkdtempSync(join(tmpdir(), 'kp26s-'))
  const proxyDir = mkdtempSync(join(tmpdir(), 'kp26d-'))
  t.after(() => {
    rmSync(stateDir, { recursive: true, force: true })
    rmSync(proxyDir, { recursive: true, force: true })
  })
  const calls: string[][] = []
  const engine = pgForkEngine({
    network: 'kovo-lab-runfork-0011aabb',
    servers: [
      { container: 'kovo-lab-db-0011aabbcc', aliases: ['db'] },
      { container: 'kovo-lab-db2-0011aabbcc', aliases: ['db2'] },
    ],
  })
  const docker: DockerRunner = async args => {
    calls.push(args)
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
  await listenDisposableStream(
    fromTest(t),
    (socket: Socket) => socket.once('data', () => socket.end('HTTP/1.0 200 OK\r\n\r\n')),
    { socketPath: join(proxyDir, LAB_FORK_SOCKET_FILE) },
  )
  const started: LabUniverseMembers[] = []
  const drops: string[] = []
  const clones: { readonly from: string; readonly data: LabPrimaryVolume }[] = []
  const handle: LabUniverseForkHandle = {
    forkId: 'kovo-fork-00112233aabbccdd',
    backend: opts.forks[0].engine === 'sqlite' ? 'sqlite_tmpfs' : 'postgres_template',
    connections: opts.forks,
    dispose: async () => void drops.push(handle.forkId),
  }
  const universe: Pick<LabUniversePort, 'start' | 'checkout'> = {
    start: async (_runId, members) => {
      started.push(members)
      return { kind: 'warm', backend: handle.backend, standby: 1 }
    },
    checkout: () => ({ kind: 'forked', handle, checkoutMs: 0, backend: handle.backend }),
  }
  const template = opts.template(proxyDir)
  const router = new LabForkRouter({
    docker,
    exec: { run: async argv => engine.answer(argv) ?? assert.fail(argv.join(' ')) },
    discover: async () => opts.discovery,
    volumes: {
      clone: async (_runId, data, fromVolume) => {
        clones.push({ from: fromVolume, data })
        return CLONE
      },
    },
    supervisor,
    universe,
    templateFor: runId => (runId === 'run-fork-a' ? template : undefined),
    dbFronts: () => () => [],
    relayImage: { kind: 'lab_proxy_default' },
  })
  return { router, calls, drops, clones, started, engine }
}

const templateOf =
  (env: Record<string, string>, mountArgs: string[], primaryData: LabForkTemplate['primaryData']) =>
  (proxyDir: string): LabForkTemplate => ({
    runArgs: runArgs(env, mountArgs),
    primaryContainer: PRIMARY,
    primaryData,
    proxyDir,
    internalPort: 3000,
    healthPath: '/health',
    healthTimeoutMs: 3_000,
  })

for (const [label, env] of [
  ['env-configured', { DATABASE_URL: 'file:/app/data/app.db' }],
  ['code-configured', { NODE_ENV: 'production' }],
] as const)
  test(`LabForkRouter forks ${label} volume SQLite onto its own cloned volume and removes it on dispose`, async t => {
    const h = await routerHarness(t, {
      discovery: { kind: 'discovered', conns: [LIVE_SQLITE] },
      forks: [FORK_SQLITE],
      template: templateOf(env, ['--mount', LIVE_MOUNT], VOLUME),
    })
    const outcome = await h.router.portFor('run-fork-a').fork(AbortSignal.timeout(4_000))
    assert.equal(outcome.kind, 'forked', JSON.stringify(outcome))
    if (outcome.kind !== 'forked') return
    assert.deepEqual(h.clones, [{ from: VOLUME.volumeName, data: VOLUME }])
    const helpers = h.calls.filter(argv => argv[0] === 'run' && argv[1] === '--rm')
    for (const argv of helpers) {
      assertSandboxRuleArgv(argv, 'lab')
      assert.ok(
        argv.includes(CLONE_MOUNT) && !argv.includes(LIVE_MOUNT),
        'helpers touch only the clone',
      )
      assert.equal(argv[argv.indexOf('--network') + 1], 'none')
    }
    assert.deepEqual(
      helpers.map(argv => argv.slice(argv.indexOf('kovo-lab-img-app-aabbccdd00:local') + 1)),
      [
        ['-f', '--', '/app/data/app.db-wal', '/app/data/app.db-shm', '/app/data/app.db-journal'],
        ['-f', '--', '/app/data/kovo-fork-00112233aabbccdd.sqlite', '/app/data/app.db'],
      ],
    )
    assert.deepEqual(
      helpers.map(argv => argv[argv.indexOf('--entrypoint') + 1]),
      ['rm', 'mv'],
    )
    const run = h.calls.find(argv => argv[0] === 'run' && argv[1] === '-d')
    assert.ok(run)
    assertSandboxRuleArgv(run, 'lab')
    assert.ok(run.includes(CLONE_MOUNT), 'the fork mounts its cloned volume')
    assert.ok(!run.some(arg => arg.includes(VOLUME.volumeName)), 'the live volume is never mounted')
    for (const [key, value] of Object.entries(env))
      assert.ok(run.includes(`${key}=${value}`), 'env verbatim')
    assert.ok(
      h.calls.indexOf(run) > h.calls.indexOf(helpers.at(-1) ?? []),
      'snapshot installed before launch',
    )

    await outcome.fork.dispose()
    const removed = h.calls.findIndex(argv => argv[0] === 'volume' && argv[1] === 'rm')
    assert.deepEqual(h.calls[removed], ['volume', 'rm', '--', CLONE.volumeName])
    const reaped = h.calls.findIndex(
      argv =>
        argv[0] === 'container' && argv[1] === 'rm' && argv.includes(outcome.fork.containerName),
    )
    assert.ok(
      reaped >= 0 && reaped < removed,
      'the container is reaped before its volume is removed',
    )
    assert.deepEqual(h.drops, ['kovo-fork-00112233aabbccdd'])
    await h.router.disposeRun('run-fork-a')
  })

test('LabForkRouter fails closed (and removes the clone) when the live volume mount cannot be swapped', async t => {
  const h = await routerHarness(t, {
    discovery: { kind: 'discovered', conns: [LIVE_SQLITE] },
    forks: [FORK_SQLITE],
    template: templateOf({}, [], VOLUME),
  })
  await assert.rejects(
    h.router.portFor('run-fork-a').fork(AbortSignal.timeout(4_000)),
    /not mounted exactly once/,
  )
  assert.ok(
    !h.calls.some(argv => argv[0] === 'run' && argv[1] === '-d'),
    'no fork container launched',
  )
  assert.ok(h.calls.some(argv => argv.join(' ') === `volume rm -- ${CLONE.volumeName}`))
  assert.deepEqual(h.drops, ['kovo-fork-00112233aabbccdd'])
  await h.router.disposeRun('run-fork-a')
})

test('LabForkRouter forks every Postgres sibling of every server atomically onto one clone per server', async t => {
  const env = {
    DATABASE_URL: 'postgres://app:pw@db:5432/appdb',
    REPORTS_URL: 'postgresql://ro@db/reports',
    DB_DIALECT: 'postgres',
    ARCHIVE_URL: 'postgres://ro@db2/appdb',
  }
  const db2 = 'kovo-lab-db2-0011aabbcc'
  const forks: LabUniverseMembers = [
    pg('kovo_fork_m'),
    pg('kovo_fork_a'),
    pg('kovo_fork_b'),
    pg('kovo_fork_c', db2),
  ]
  const h = await routerHarness(t, {
    discovery: { kind: 'discovered', conns: [MAINT, APP, REPORTS, pg('appdb', db2)] },
    forks,
    template: templateOf(env, [], { kind: 'none' }),
  })
  const outcome = await h.router.portFor('run-fork-a').fork(AbortSignal.timeout(4_000))
  assert.equal(outcome.kind, 'forked', JSON.stringify(outcome))
  if (outcome.kind !== 'forked') return
  assert.deepEqual(h.started, [[MAINT, APP, REPORTS, pg('appdb', db2)]])
  // Each live server is frozen whole once: one dump and one `S_0` per server, every sibling DB inside it.
  assert.deepEqual(
    h.engine.dumps.map(argv => argv[argv.indexOf('pg_dumpall') - 1]),
    ['kovo-lab-db-0011aabbcc', db2],
  )
  assert.equal(h.engine.s0Inits.length, 2)
  // One hardened clone per live server, both ONLY on the fork's one bridge, each answering its own server's names.
  const [forkNet] = h.engine.networks
  assert.ok(forkNet && h.engine.networks.length === 1)
  assert.equal(h.engine.clones.length, 2)
  for (const argv of h.engine.clones) {
    assertSandboxRuleArgv(argv, 'lab')
    assert.deepEqual(flagValues(argv, '--network'), [forkNet])
  }
  const [clone1, clone2] = h.engine.clones.map(argv => argv[argv.indexOf('--name') + 1]!)
  assert.ok(flagValues(h.engine.clones[0]!, '--network-alias').includes('db'))
  assert.ok(flagValues(h.engine.clones[1]!, '--network-alias').includes('db2'))
  assert.ok(!flagValues(h.engine.clones[1]!, '--network-alias').includes('db'))
  // The fork's connections: every live member's own database, on its server's clone.
  assert.deepEqual(outcome.fork.connections, [
    { ...MAINT, container: clone1 },
    { ...APP, container: clone1 },
    { ...REPORTS, container: clone1 },
    { ...pg('appdb', db2), container: clone2 },
  ])
  const run = h.calls.find(argv => argv[0] === 'run' && argv.includes('dev.kovo.role=fork'))
  assert.ok(run)
  assertSandboxRuleArgv(run, 'lab')
  assert.deepEqual(flagValues(run, '--network'), [forkNet])
  for (const [key, value] of Object.entries(env))
    assert.ok(run.includes(`${key}=${value}`), `${key} rides verbatim`)
  assert.ok(!run.includes('--add-host'))
  assert.equal(h.clones.length, 0)
  const relayName = h.engine.relays[0]?.[h.engine.relays[0].indexOf('--name') + 1]
  await h.router.disposeRun('run-fork-a')
  for (const name of [outcome.fork.containerName, clone1, clone2, relayName])
    assert.ok(
      h.calls.some(argv => argv[0] === 'container' && argv[1] === 'rm' && argv.includes(name!)),
      `${name} is reaped`,
    )
  assert.deepEqual(h.engine.removedNetworks, [forkNet])
  assert.deepEqual([...h.engine.removedVolumes].sort(), [...h.engine.volumes].sort())
  assert.deepEqual(h.drops, ['kovo-fork-00112233aabbccdd'])
})

test('LabForkRouter refuses a multi-DB fork whose primary mounts a PostgreSQL socket dir, and a sibling discovery gap', async t => {
  const refused = await routerHarness(t, {
    discovery: { kind: 'discovered', conns: [APP, REPORTS] },
    forks: [pg('kovo_fork_a'), pg('kovo_fork_b')],
    template: templateOf(
      { DATABASE_URL: 'postgres://app:pw@db/appdb' },
      ['--mount', 'type=volume,source=kovo-lab-pgsock-0011,target=/run/postgresql'],
      { kind: 'none' },
    ),
  })
  assert.deepEqual(await refused.router.portFor('run-fork-a').fork(AbortSignal.timeout(4_000)), {
    kind: 'unavailable',
    reason: 'db_env_unrewritable',
  })
  assert.ok(!refused.calls.some(argv => argv[0] === 'run' && argv[1] === '-d'), 'nothing launched')
  assert.deepEqual(refused.engine.networks, [], 'no fork bridge')
  assert.deepEqual(refused.drops, ['kovo-fork-00112233aabbccdd'], 'the DB tuple is dropped')
  const gap = await routerHarness(t, {
    discovery: {
      kind: 'gaps',
      gaps: ['postgres@kovo-lab-db-0011aabbcc databases: permission denied'],
    },
    forks: [pg('kovo_fork_a')],
    template: templateOf({ DATABASE_URL: 'postgres://app:pw@db/appdb' }, [], { kind: 'none' }),
  })
  assert.deepEqual(await gap.router.portFor('run-fork-a').fork(AbortSignal.timeout(4_000)), {
    kind: 'unavailable',
    reason: 'db_sibling_discovery_gap',
  })
  assert.deepEqual(gap.started, [], 'no universe is frozen over an unattested DB set')
  assert.deepEqual(gap.engine.dumps, [], 'no server is dumped either')
  await refused.router.disposeRun('run-fork-a')
  assert.deepEqual(refused.engine.removedVolumes, refused.engine.volumes, 'the run S_0 is removed')
  await gap.router.disposeRun('run-fork-a')
})
