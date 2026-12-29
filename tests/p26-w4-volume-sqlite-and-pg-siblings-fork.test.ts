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
 * - Booted MySQL / MariaDB stacks fork the same way (`cloned_server`, never the warm pool's `engine_unforkable`).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, posix } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { ContainerSupervisor, writeLabRunRecord } from '../src/server/lab-runner.ts'
import type { DbConnection } from '../src/server/runtime/lab/db-plant.ts'
import {
  rewriteForkDbEnv,
  selectForkDbConnections,
} from '../src/server/runtime/lab/lab-fork-db-env.ts'
import type { LabForkTemplate } from '../src/server/runtime/lab/lab-fork-adapter-booted.ts'
import type { LabForkLiveDbDiscovery } from '../src/server/runtime/lab/lab-fork-universe-discovery.ts'
import { forkVolumeMountArgs } from '../src/server/runtime/lab/lab-fork-volume-clone.ts'
import type { LabPrimaryVolume } from '../src/server/runtime/lab/lab-runner-base.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { fromTest } from './helpers/disposable.ts'
import { CANNED_OK, serveForkSocket, withForkIngress } from './helpers/fork-ingress-engine.ts'
import { mysqlForkEngine } from './helpers/mysql-fork-server-engine.ts'
import type { MysqlForkFlavor } from './helpers/mysql-fork-server-engine.ts'
import { flagValues, idOf, pgForkEngine } from './helpers/pg-fork-server-engine.ts'
import type { PgForkEngineHost } from './helpers/pg-fork-server-engine.ts'
import { S0Ledger } from '../src/server/runtime/lab/lab-s0-forkability.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'
import { bareRefusal } from './helpers/bare-refusal.ts'
import { hostBootedForks, FRESH_STATE, databasesOf } from './helpers/fork-db-ports.ts'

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

// --- selection & env rewrite -------------------------------------------------------------------------------------

test('selectForkDbConnections selects every Postgres DB of every server, never reading the env', () => {
  const DB2_APP = pg('appdb', 'kovo-lab-db2-0011aabbcc')
  assert.deepEqual(selectForkDbConnections({ conns: [MAINT, APP, REPORTS], gaps: [] }), {
    kind: 'selected',
    sql: { kind: 'sql', connections: [MAINT, APP, REPORTS], gaps: [] },
  })
  // Two servers holding the same database name: each server's own proxy routes its own name.
  assert.deepEqual(selectForkDbConnections({ conns: [APP, DB2_APP], gaps: [] }), {
    kind: 'selected',
    sql: { kind: 'sql', connections: [APP, DB2_APP], gaps: [] },
  })
  const ambiguous = { kind: 'unavailable', reason: 'db_connections_ambiguous' } as const
  // A SQLite file among several (reachable without any env value).
  assert.deepEqual(selectForkDbConnections({ conns: [APP, LIVE_SQLITE], gaps: [] }), ambiguous)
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
  assert.deepEqual(ok, { kind: 'cloned_server', env, extraEnv: {} })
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
    forkVolumeMountArgs(
      ['--mount', LIVE_MOUNT, ...others],
      VOLUME,
      CLONE.volumeName,
      'volume_root',
    ),
    ['--mount', CLONE_MOUNT, ...others],
  )
  assert.throws(
    () => forkVolumeMountArgs(others, VOLUME, CLONE.volumeName, 'volume_root'),
    /not mounted exactly once/,
  )
  assert.throws(
    () =>
      forkVolumeMountArgs(
        ['--mount', LIVE_MOUNT, '--mount', LIVE_MOUNT],
        VOLUME,
        CLONE.volumeName,
        'volume_root',
      ),
    /not mounted exactly once/,
  )
})

test('forkVolumeMountArgs matches the live volume name component-exactly, never as a substring', () => {
  // A sibling volume whose name extends the live one is a different volume: the swap keeps it verbatim.
  const sibling = ['--mount', `type=volume,source=${VOLUME.volumeName}-cache,target=/cache`]
  assert.deepEqual(
    forkVolumeMountArgs(
      ['--mount', LIVE_MOUNT, ...sibling],
      VOLUME,
      CLONE.volumeName,
      'volume_root',
    ),
    ['--mount', CLONE_MOUNT, ...sibling],
  )
  // Any other argument naming the live volume itself (a second `-v` mount, a host path into it) still throws.
  for (const residual of [
    ['-v', `${VOLUME.volumeName}:/backup`],
    ['--mount', `type=bind,source=/var/lib/docker/volumes/${VOLUME.volumeName}/_data,target=/x`],
  ])
    assert.throws(
      () =>
        forkVolumeMountArgs(
          ['--mount', LIVE_MOUNT, ...residual],
          VOLUME,
          CLONE.volumeName,
          'volume_root',
        ),
      /not mounted exactly once/,
    )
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
    readonly template: (proxyDir: string) => LabForkTemplate
    /** The live servers answer as this MySQL-family flavor (default: PostgreSQL). */
    readonly mysql?: MysqlForkFlavor
    /** The running containers on no network of the run. */
    readonly others?: readonly PgForkEngineHost[]
    /** `HostConfig.NetworkMode`, and the network it names, by container id, for an inspect of that container alone. */
    readonly networkModes?: Readonly<Record<string, string>>
  },
) {
  const stateDir = mkdtempSync(join(tmpdir(), 'kp26s-'))
  const proxyDir = mkdtempSync(join(tmpdir(), 'kp26d-'))
  t.after(() => {
    rmSync(stateDir, { recursive: true, force: true })
    rmSync(proxyDir, { recursive: true, force: true })
  })
  const calls: string[][] = []
  const template = opts.template(proxyDir)
  const servers = {
    primary: { ...PRIMARY, mountArgs: template.runArgs.mountArgs },
    network: 'kovo-lab-runfork-0011aabb',
    servers: [
      { container: 'kovo-lab-db-0011aabbcc', aliases: ['db'] },
      { container: 'kovo-lab-db2-0011aabbcc', aliases: ['db2'] },
    ],
  }
  const mysql =
    opts.mysql === undefined ? null : mysqlForkEngine({ ...servers, flavor: opts.mysql })
  const engine = mysql ?? pgForkEngine({ ...servers, others: opts.others ?? [] })
  const inspected = (argv: readonly string[]): string | undefined => {
    const alone = argv[0] === 'inspect' && argv[4] === '{{json .}}' && argv.length === 6
    const NetworkMode = alone ? opts.networkModes?.[argv[5] ?? ''] : undefined
    const answer = engine.answer(argv)
    if (NetworkMode === undefined || answer === undefined) return answer
    const Networks = NetworkMode.startsWith('container:') ? {} : { [NetworkMode]: {} }
    const at = { HostConfig: { NetworkMode }, NetworkSettings: { Networks } }
    return JSON.stringify({ ...JSON.parse(answer), ...at })
  }
  const engineCli: DockerRunner = async args => {
    calls.push(args)
    return engine.answer(args) ?? ''
  }
  const { docker } = withForkIngress(fromTest(t), engineCli, CANNED_OK)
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
  await serveForkSocket(fromTest(t), proxyDir, CANNED_OK)
  const s0Execs: string[][] = []
  const router = hostBootedForks({
    watchForkSensors: async () => async () => undefined,
    s0: new S0Ledger(),
    docker,
    exec: {
      run: async argv => {
        // The one `S_0` freeze: a snapshot beside the live file, removed again once its volume holds it.
        if (argv[2] === 'sqlite3' || argv[2] === 'rm') {
          s0Execs.push([...argv])
          return ''
        }
        return inspected(argv) ?? assert.fail(argv.join(' '))
      },
      readSession: HERMETIC_READS,
    },
    discover: async () => opts.discovery,
    supervisor,
    templateFor: runId => (runId === 'run-fork-a' ? template : undefined),
    dbFronts: () => () => [],
    relayImage: { kind: 'lab_proxy_default' },
    forkResolverFor: () => ({ kind: 'engine_internal' }),
    fsSentinelFor: () => undefined,
  })
  return { router, calls, engine, mysql, s0Execs }
}

const templateOf =
  (env: Record<string, string>, mountArgs: string[], primaryData: LabForkTemplate['primaryData']) =>
  (proxyDir: string): LabForkTemplate => ({
    runArgs: runArgs(env, mountArgs),
    primaryContainer: PRIMARY,
    primaryData,
    proxyContainer: 'kovo-lab-proxy-0011aabb',
    proxyDir,
    liveOrigin: 'http://127.0.0.1:18080',
    internalPort: 3000,
    healthPath: '/health',
    healthTimeoutMs: 3_000,
  })

for (const [label, env] of [
  ['env-configured', { DATABASE_URL: 'file:/app/data/app.db' }],
  ['code-configured', { NODE_ENV: 'production' }],
] as const)
  test(`bootedLabForks forks ${label} volume SQLite onto its own cloned volume and removes it on dispose`, async t => {
    const h = await routerHarness(t, {
      discovery: { kind: 'discovered', conns: [LIVE_SQLITE] },
      template: templateOf(env, ['--mount', LIVE_MOUNT], VOLUME),
    })
    const outcome = await h.router
      .portFor('run-fork-a')
      .fork(AbortSignal.timeout(4_000), FRESH_STATE)
    assert.equal(outcome.kind, 'forked', JSON.stringify(outcome))
    if (outcome.kind !== 'forked') return
    const helpers = h.calls.filter(argv => argv.some(a => a.startsWith('kovo-lab-volclone-')))
    const digests = h.calls.filter(argv => argv.some(a => a.startsWith('kovo-lab-s0read-')))
    assert.equal(digests.length, 1, 'S_0 is digested once, for the whole run')
    assert.equal(helpers.length, 2, 'S_0 is copied off the live volume once, and once per fork')
    const [s0Volume = '', cloneName = ''] = h.engine.volumes
    const [freeze = [], clone = []] = helpers
    assert.deepEqual(
      [freeze, clone].map(helper => flagValues(helper, '--mount')),
      [
        [VOLUME.volumeName, s0Volume],
        [s0Volume, cloneName],
      ].map(([from, into]) => [
        `type=volume,source=${from},target=/kovo-baseline,readonly`,
        `type=volume,source=${into},target=${VOLUME.dataDir}`,
      ]),
    )
    const [vacuum, removal] = h.s0Execs
    const snapshot = removal?.[5] ?? ''
    assert.equal(posix.dirname(snapshot), '/app/data', 'S_0 is snapshotted beside the live file')
    assert.ok(vacuum?.at(-1)?.includes(Buffer.from(snapshot).toString('hex')))
    assert.deepEqual(freeze.slice(-2), ['/app/data/app.db', snapshot], 'and installed over it')
    const run = h.calls.find(argv => argv[0] === 'run' && argv[1] === '-d')
    assert.ok(run)
    assertSandboxRuleArgv(run, 'lab')
    assert.ok(
      run.includes(CLONE_MOUNT.replace(CLONE.volumeName, cloneName)),
      'the fork mounts its cloned volume',
    )
    assert.ok(!run.some(arg => arg.includes(VOLUME.volumeName)), 'the live volume is never mounted')
    for (const [key, value] of Object.entries(env))
      assert.ok(run.includes(`${key}=${value}`), 'env verbatim')
    // Its host-side reads see the file the forked app writes, never the untouched `S_0` beside it.
    const own = { ...LIVE_SQLITE, container: outcome.fork.containerName }
    assert.deepEqual(databasesOf(outcome.fork).connections, [own])
    await outcome.fork.dispose()
    const removed = h.calls.findIndex(argv => argv[0] === 'volume' && argv[1] === 'rm')
    assert.deepEqual(h.engine.removedVolumes, [cloneName])
    const reaped = h.calls.findIndex(
      argv =>
        argv[0] === 'container' && argv[1] === 'rm' && argv.includes(outcome.fork.containerName),
    )
    assert.ok(
      reaped >= 0 && reaped < removed,
      'the container is reaped before its volume is removed',
    )
    await h.router.disposeRun('run-fork-a')
    assert.deepEqual(h.engine.removedVolumes, [cloneName, s0Volume], 'S_0 goes with the run')
  })

test('bootedLabForks fails closed (and removes the clone) when the live volume mount cannot be swapped', async t => {
  const h = await routerHarness(t, {
    discovery: { kind: 'discovered', conns: [LIVE_SQLITE] },
    template: templateOf({}, [], VOLUME),
  })
  await assert.rejects(
    h.router.portFor('run-fork-a').fork(AbortSignal.timeout(4_000), FRESH_STATE),
    /not mounted exactly once/,
  )
  assert.ok(
    !h.calls.some(argv => argv[0] === 'run' && argv[1] === '-d'),
    'no fork container launched',
  )
  const [s0Volume, cloneName] = h.engine.volumes
  assert.deepEqual(h.engine.removedVolumes, [cloneName])
  await h.router.disposeRun('run-fork-a')
  assert.deepEqual(h.engine.removedVolumes, [cloneName, s0Volume])
})

test('bootedLabForks forks every Postgres sibling of every server atomically onto one clone per server', async t => {
  const env = {
    DATABASE_URL: 'postgres://app:pw@db:5432/appdb',
    REPORTS_URL: 'postgresql://ro@db/reports',
    DB_DIALECT: 'postgres',
    ARCHIVE_URL: 'postgres://ro@db2/appdb',
  }
  const db2 = 'kovo-lab-db2-0011aabbcc'
  const h = await routerHarness(t, {
    discovery: { kind: 'discovered', conns: [MAINT, APP, REPORTS, pg('appdb', db2)] },
    template: templateOf(env, [], { kind: 'none' }),
  })
  const outcome = await h.router.portFor('run-fork-a').fork(AbortSignal.timeout(4_000), FRESH_STATE)
  assert.equal(outcome.kind, 'forked', JSON.stringify(outcome))
  if (outcome.kind !== 'forked') return
  assert.equal(outcome.fork.backend, 'cloned_server')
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
  assert.deepEqual(databasesOf(outcome.fork).connections, [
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
  await h.router.disposeRun('run-fork-a')
  for (const name of [outcome.fork.containerName, clone1, clone2])
    assert.ok(
      h.calls.some(argv => argv[0] === 'container' && argv[1] === 'rm' && argv.includes(name!)),
      `${name} is reaped`,
    )
  assert.deepEqual(h.engine.removedNetworks, [forkNet])
  assert.deepEqual([...h.engine.removedVolumes].sort(), [...h.engine.volumes].sort())
})

test('bootedLabForks forks a server DB beside SQLite private to a sidecar, records one it may dial, and refuses one it may read', async t => {
  const container = 'sidecar-a'
  const sidecar = idOf(container)
  const sqlite: DbConnection = { engine: 'sqlite', container: sidecar, file: '/state/s.db' }
  const env = { DATABASE_URL: 'postgres://app:pw@db:5432/appdb' }
  const forkBeside = async (mode: string) => {
    const h = await routerHarness(t, {
      discovery: { kind: 'discovered', conns: [APP, sqlite] },
      template: templateOf(env, [], { kind: 'none' }),
      others: [{ container, aliases: [] }],
      networkModes: { [PRIMARY.id]: 'kovo-lab-runfork-0011aabb', [sidecar]: mode },
    })
    const outcome = await h.router
      .portFor('run-fork-a')
      .fork(AbortSignal.timeout(4_000), FRESH_STATE)
    return { h, outcome }
  }
  const unobserved = {
    ...{ permanence: 'standing', reason: 'sibling_private_sqlite_unobserved' },
    detail: `sqlite@${sidecar.slice(0, 12)}: /state/s.db`,
  }
  for (const [mode, left] of [
    ['none', []],
    ['kovo-lab-runfork-0011aabb', [unobserved]],
  ] as const) {
    const { h, outcome } = await forkBeside(mode)
    assert.equal(outcome.kind, 'forked', JSON.stringify(outcome))
    if (outcome.kind !== 'forked') return
    const [clone] = h.engine.clones
    assert.ok(clone && h.engine.clones.length === 1)
    const { connections, gaps } = databasesOf(outcome.fork)
    assert.deepEqual(connections, [{ ...APP, container: clone[clone.indexOf('--name') + 1] }])
    assert.deepEqual(gaps, left, mode)
    await h.router.disposeRun('run-fork-a')
  }
  const joined = await forkBeside(`container:${PRIMARY.id}`)
  assert.equal(joined.outcome.kind, 'unavailable')
  assert.deepEqual(joined.h.engine.clones, [], 'nothing is cloned')
  await joined.h.router.disposeRun('run-fork-a')
})

test('bootedLabForks forks a server DB beside SQLite of its primary, and records that file as unobserved', async t => {
  const own: DbConnection = { engine: 'sqlite', container: PRIMARY.id, file: '/srv/captcha.sq3' }
  const h = await routerHarness(t, {
    discovery: { kind: 'discovered', conns: [APP, own] },
    template: templateOf({ DATABASE_URL: 'postgres://app:pw@db:5432/appdb' }, [], { kind: 'none' }),
    networkModes: { [PRIMARY.id]: 'kovo-lab-runfork-0011aabb' },
  })
  const outcome = await h.router
    .portFor('run-fork-a')
    .fork(AbortSignal.timeout(4_000), FRESH_STATE)
  assert.equal(outcome.kind, 'forked', JSON.stringify(outcome))
  if (outcome.kind !== 'forked') return
  const { connections, gaps } = databasesOf(outcome.fork)
  assert.deepEqual(
    connections.map(({ engine }) => engine),
    ['postgres'],
  )
  const detail = `sqlite@${PRIMARY.id.slice(0, 12)}: /srv/captcha.sq3`
  assert.deepEqual(gaps, [{ permanence: 'standing', reason: 'primary_sqlite_unobserved', detail }])
  await h.router.disposeRun('run-fork-a')
})

test('bootedLabForks forks a booted MySQL / MariaDB stack (every sibling DB) onto one clone per server', async t => {
  for (const flavor of ['mysql', 'mariadb'] as const) {
    const my = (database: string): DbConnection => ({
      engine: flavor,
      container: 'kovo-lab-db-0011aabbcc',
      user: 'app',
      database,
      auth: { kind: 'password_env', password: 'app_pw' },
    })
    const env = { DATABASE_URL: 'mysql://app:app_pw@db:3306/app' }
    const h = await routerHarness(t, {
      discovery: { kind: 'discovered', conns: [my('app'), my('app2')] },
      template: templateOf(env, [], { kind: 'none' }),
      mysql: flavor,
    })
    const outcome = await h.router
      .portFor('run-fork-a')
      .fork(AbortSignal.timeout(4_000), FRESH_STATE)
    assert.equal(outcome.kind, 'forked', `${flavor}: ${JSON.stringify(outcome)}`)
    if (outcome.kind !== 'forked') return
    assert.equal(outcome.fork.backend, 'cloned_server')
    const clones = h.mysql?.mysqlClones ?? []
    assert.equal(clones.length, 1, 'one clone for the one live server')
    assert.equal(h.mysql?.mysqlDumps.length, 1, 'the server is frozen whole once')
    const [forkNet] = h.engine.networks
    const name = clones[0]![clones[0]!.indexOf('--name') + 1]!
    assert.deepEqual(flagValues(clones[0]!, '--network'), [forkNet])
    assert.deepEqual(databasesOf(outcome.fork).connections, [
      { ...my('app'), container: name },
      { ...my('app2'), container: name },
    ])
    const run = h.calls.find(argv => argv[0] === 'run' && argv.includes('dev.kovo.role=fork'))
    assert.ok(run?.includes(`DATABASE_URL=${env.DATABASE_URL}`), 'the env rides verbatim')
    assert.deepEqual(flagValues(run ?? [], '--network'), [forkNet])
    await h.router.disposeRun('run-fork-a')
    assert.ok(
      h.calls.some(argv => argv[0] === 'container' && argv[1] === 'rm' && argv.includes(name)),
    )
    assert.deepEqual([...h.engine.removedVolumes].sort(), [...h.engine.volumes].sort())
  }
})

test('bootedLabForks refuses a multi-DB fork whose primary mounts a PostgreSQL socket dir, and a sibling discovery gap', async t => {
  const refused = await routerHarness(t, {
    discovery: { kind: 'discovered', conns: [APP, REPORTS] },
    template: templateOf(
      { DATABASE_URL: 'postgres://app:pw@db/appdb' },
      ['--mount', 'type=volume,source=kovo-lab-pgsock-0011,target=/run/postgresql'],
      { kind: 'none' },
    ),
  })
  assert.deepEqual(
    await refused.router.portFor('run-fork-a').fork(AbortSignal.timeout(4_000), FRESH_STATE),
    {
      kind: 'unavailable',
      reason: 'live_mount_shared',
    },
  )
  assert.ok(!refused.calls.some(argv => argv[0] === 'run' && argv[1] === '-d'), 'nothing launched')
  assert.deepEqual(refused.engine.networks, [], 'no fork bridge')
  const gap = await routerHarness(t, {
    discovery: {
      kind: 'gaps',
      reason: 'db_sibling_discovery_gap',
      gaps: ['postgres@kovo-lab-db-0011aabbcc databases: permission denied'],
    },
    template: templateOf({ DATABASE_URL: 'postgres://app:pw@db/appdb' }, [], { kind: 'none' }),
  })
  assert.deepEqual(
    bareRefusal(
      await gap.router.portFor('run-fork-a').fork(AbortSignal.timeout(4_000), FRESH_STATE),
    ),
    {
      kind: 'unavailable',
      reason: 'db_sibling_discovery_gap',
    },
  )
  assert.deepEqual(gap.engine.dumps, [], 'no server is dumped either')
  await refused.router.disposeRun('run-fork-a')
  assert.deepEqual(refused.engine.removedVolumes, refused.engine.volumes, 'the run S_0 is removed')
  await gap.router.disposeRun('run-fork-a')
})
