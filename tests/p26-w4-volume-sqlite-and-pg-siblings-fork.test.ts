/**
 * P26-W4: live `S_0` forks on booted volume-backed SQLite stacks and multi-DB Postgres stacks (hermetic, no Docker).
 *
 * - Volume SQLite: every fork mounts its own clone of the primary's data volume (never the live one), copied from the one
 *   `S_0` that was frozen while the primary stood still; the file stays at its path with its journals, the env rides
 *   verbatim (env- and code-configured DB paths alike), and `dispose()` removes the clone.
 * - Rootfs SQLite: the primary's changed rootfs is committed under the same pause, and every fork runs that image.
 * - Multi-DB Postgres: every discovered sibling DB of every server is selected, frozen / minted / dropped as one
 *   atomic tuple; every live server is frozen whole once (`S_0` volume) and each fork runs only on its own bridge
 *   with one clone per server answering that server's names (every sibling DB, the env verbatim), all reaped on
 *   teardown. A primary sharing a PostgreSQL socket dir, or a sibling discovery gap, fails closed.
 * - Booted MySQL / MariaDB stacks fork the same way (`cloned_server`, never the warm pool's `engine_unforkable`).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { labRunIds, textOf } from '../src/server/core/ids/lab-ids.ts'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { ContainerSupervisor, writeLabRunRecord } from '../src/server/lab-runner.ts'
import type { DbConnection } from '../src/server/runtime/lab/db-plant.ts'
import type { LabForkTemplate } from '../src/server/runtime/lab/lab-fork-adapter-booted.ts'
import type { LabForkLiveDbDiscovery } from '../src/server/runtime/lab/lab-fork-universe-discovery.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { fromTest } from './helpers/disposable.ts'
import { CANNED_OK, serveForkSocket, withForkIngress } from './helpers/fork-ingress-engine.ts'
import { mysqlForkEngine } from './helpers/mysql-fork-server-engine.ts'
import type { MysqlForkFlavor } from './helpers/mysql-fork-server-engine.ts'
import { flagValues, pgForkEngine } from './helpers/pg-fork-server-engine.ts'
import { S0Ledger } from '../src/server/runtime/lab/lab-s0-forkability.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { bareRefusal } from './helpers/bare-refusal.ts'
import { hostBootedForks, FRESH_STATE, databasesOf } from './helpers/fork-db-ports.ts'
import { unwatchedForks } from './helpers/fork-sensor-watch.ts'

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
const VOLUME = 'kovo-lab-data-runforka-app-aa11'
const LIVE_SQLITE: DbConnection = {
  engine: 'sqlite',
  container: PRIMARY.id,
  file: '/app/data/app.db',
}
const LIVE_MOUNT = `type=volume,source=${VOLUME},target=/app/data`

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
    /** What `docker diff` says the primary's rootfs changed (default: nothing). */
    readonly changed?: string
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
  const engine = mysql ?? pgForkEngine(servers)
  const engineCli: DockerRunner = async args => {
    calls.push(args)
    if (args[0] === 'diff') return opts.changed ?? ''
    if (args[0] === 'commit') return `sha256:${'e'.repeat(64)}\n`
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
  const router = hostBootedForks({
    watchForkSensors: unwatchedForks,
    s0: new S0Ledger(),
    docker,
    exec: {
      run: async argv => engine.answer(argv) ?? assert.fail(argv.join(' ')),
      listSqliteFiles: noSqliteSearch,
      readSession: HERMETIC_READS,
    },
    discover: async () => opts.discovery,
    supervisor,
    templateFor: lab => (textOf(lab) === 'run-fork-a' ? template : undefined),
    dbFronts: () => () => [],
    relayImage: { kind: 'lab_proxy_default' },
    forkResolverFor: () => ({ kind: 'engine_internal' }),
    fsSentinelFor: () => undefined,
  })
  return { router, calls, engine, mysql }
}

const templateOf =
  (env: Record<string, string>, mountArgs: string[]) =>
  (proxyDir: string): LabForkTemplate => ({
    runArgs: runArgs(env, mountArgs),
    primaryContainer: PRIMARY,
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
      template: templateOf(env, ['--mount', LIVE_MOUNT]),
    })
    const outcome = await h.router
      .portFor(labRunIds.of('run-fork-a'))
      .fork(AbortSignal.timeout(4_000), FRESH_STATE)
    assert.equal(outcome.kind, 'forked', JSON.stringify(outcome))
    if (outcome.kind !== 'forked') return
    const helpers = h.calls.filter(argv => argv.some(a => a.startsWith('kovo-lab-volclone-')))
    const digests = h.calls.filter(argv => argv.some(a => a.startsWith('kovo-lab-s0read-')))
    assert.equal(digests.length, 1, 'S_0 is digested once, for the whole run')
    assert.equal(helpers.length, 2, 'S_0 is copied off the live volume once, and once per fork')
    const [s0Volume = '', scratch = '', cloneName = ''] = h.engine.volumes
    assert.deepEqual(
      helpers.map(helper => flagValues(helper, '--mount')),
      [
        [`${VOLUME}`, s0Volume],
        [`${s0Volume},volume-subpath=kovo-clone`, cloneName],
      ].map(([from, into]) => [
        `type=volume,source=${from},target=/kovo-baseline,readonly`,
        `type=volume,source=${into},target=/tmp`,
      ]),
    )
    assert.deepEqual(h.engine.removedVolumes, [scratch], 'SQLite looked at a copy of its own')
    const inLive = h.calls.filter(argv => argv[0] === 'exec' && argv.includes(PRIMARY.id))
    assert.deepEqual(inLive, [], 'nothing runs in the live primary')
    const run = h.calls.find(argv => argv[0] === 'run' && argv[1] === '-d')
    assert.ok(run)
    assertSandboxRuleArgv(run, 'lab')
    assert.deepEqual(flagValues(run, '--mount'), [
      `type=volume,source=${cloneName},target=/app/data,volume-subpath=kovo-clone`,
    ])
    assert.ok(!run.some(arg => arg.includes(VOLUME)), 'the live volume is never mounted')
    for (const [key, value] of Object.entries(env))
      assert.ok(run.includes(`${key}=${value}`), 'env verbatim')
    // Its host-side reads see the file the forked app writes.
    const own = { ...LIVE_SQLITE, container: outcome.fork.containerName }
    assert.deepEqual(databasesOf(outcome.fork).connections, [own])
    await outcome.fork.dispose()
    const removed = h.calls.findIndex(
      argv => argv[0] === 'volume' && argv[1] === 'rm' && argv.includes(cloneName),
    )
    assert.deepEqual(h.engine.removedVolumes, [scratch, cloneName])
    const reaped = h.calls.findIndex(
      argv =>
        argv[0] === 'container' && argv[1] === 'rm' && argv.includes(outcome.fork.containerName),
    )
    assert.ok(
      reaped >= 0 && reaped < removed,
      'the container is reaped before its volume is removed',
    )
    await h.router.disposeRun(labRunIds.of('run-fork-a'))
    assert.deepEqual(
      h.engine.removedVolumes,
      [scratch, cloneName, s0Volume],
      'S_0 goes with the run',
    )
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
    template: templateOf(env, []),
  })
  const outcome = await h.router
    .portFor(labRunIds.of('run-fork-a'))
    .fork(AbortSignal.timeout(4_000), FRESH_STATE)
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
  await h.router.disposeRun(labRunIds.of('run-fork-a'))
  for (const name of [outcome.fork.containerName, clone1, clone2])
    assert.ok(
      h.calls.some(argv => argv[0] === 'container' && argv[1] === 'rm' && argv.includes(name!)),
      `${name} is reaped`,
    )
  assert.deepEqual(h.engine.removedNetworks, [forkNet])
  assert.deepEqual([...h.engine.removedVolumes].sort(), [...h.engine.volumes].sort())
})

test('bootedLabForks forks a server DB beside SQLite in the rootfs of its primary, and leaves neither out', async t => {
  const own: DbConnection = { engine: 'sqlite', container: PRIMARY.id, file: '/srv/captcha.sq3' }
  const env = { DATABASE_URL: 'postgres://app:pw@db:5432/appdb' }
  for (const changed of ['', 'C /srv\nC /srv/captcha.sq3\n']) {
    const h = await routerHarness(t, {
      discovery: { kind: 'discovered', conns: [APP, own] },
      template: templateOf(env, []),
      changed,
    })
    const outcome = await h.router
      .portFor(labRunIds.of('run-fork-a'))
      .fork(AbortSignal.timeout(4_000), FRESH_STATE)
    assert.equal(outcome.kind, 'forked', JSON.stringify(outcome))
    if (outcome.kind !== 'forked') return
    const { fork } = outcome
    assert.equal(fork.backend, 'hybrid_sql_opaque')
    const [clone = []] = h.engine.clones
    assert.deepEqual(databasesOf(fork), {
      ...databasesOf(fork),
      connections: [
        { ...APP, container: clone[clone.indexOf('--name') + 1] },
        { ...own, container: fork.containerName },
      ],
      gaps: [],
    })
    const run = h.calls.find(argv => argv.includes(fork.containerName)) ?? []
    assertSandboxRuleArgv(run, 'lab')
    assert.ok(run.includes(`DATABASE_URL=${env.DATABASE_URL}`))
    const commits = h.calls.filter(argv => argv[0] === 'commit')
    const [image] = commits.map(argv => argv.at(-1) ?? '')
    assert.equal(commits.length, changed === '' ? 0 : 1)
    assert.ok(run.includes(image ?? 'kovo-lab-img-app-aabbccdd00:local'), 'the frozen rootfs')
    await h.router.disposeRun(labRunIds.of('run-fork-a'))
    if (image !== undefined)
      assert.ok(h.calls.some(argv => argv.join(' ') === `image rm --force ${image}`))
    assert.deepEqual([...h.engine.removedVolumes].sort(), [...h.engine.volumes].sort())
  }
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
      template: templateOf(env, []),
      mysql: flavor,
    })
    const outcome = await h.router
      .portFor(labRunIds.of('run-fork-a'))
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
    await h.router.disposeRun(labRunIds.of('run-fork-a'))
    assert.ok(
      h.calls.some(argv => argv[0] === 'container' && argv[1] === 'rm' && argv.includes(name)),
    )
    assert.deepEqual([...h.engine.removedVolumes].sort(), [...h.engine.volumes].sort())
  }
})

test('bootedLabForks refuses a multi-DB fork whose primary mounts a PostgreSQL socket dir, and a sibling discovery gap', async t => {
  const refused = await routerHarness(t, {
    discovery: { kind: 'discovered', conns: [APP, REPORTS] },
    template: templateOf({ DATABASE_URL: 'postgres://app:pw@db/appdb' }, [
      '--mount',
      'type=volume,source=kovo-lab-pgsock-0011,target=/run/postgresql',
    ]),
  })
  assert.deepEqual(
    await refused.router
      .portFor(labRunIds.of('run-fork-a'))
      .fork(AbortSignal.timeout(4_000), FRESH_STATE),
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
    template: templateOf({ DATABASE_URL: 'postgres://app:pw@db/appdb' }, []),
  })
  assert.deepEqual(
    bareRefusal(
      await gap.router
        .portFor(labRunIds.of('run-fork-a'))
        .fork(AbortSignal.timeout(4_000), FRESH_STATE),
    ),
    {
      kind: 'unavailable',
      reason: 'db_sibling_discovery_gap',
    },
  )
  assert.deepEqual(gap.engine.dumps, [], 'no server is dumped either')
  await refused.router.disposeRun(labRunIds.of('run-fork-a'))
  assert.deepEqual(refused.engine.removedVolumes, refused.engine.volumes, 'the run S_0 is removed')
  await gap.router.disposeRun(labRunIds.of('run-fork-a'))
})
