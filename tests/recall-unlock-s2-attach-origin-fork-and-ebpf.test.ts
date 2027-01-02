/**
 * RECALL-UNLOCK S2 (hermetic, < 5s, fake engine): `kovo.fork()` and host eBPF sensors on an ATTACHED target
 * (`--local-lab --origin <url>`), where the run booted no lab stack.
 *
 * - `AttachLabForks` reads the fork template from the running primary (the container publishing the origin's
 *   port), forks SQLite (a per-fork clone of the primary's named volume, however deep the file sits in it) and
 *   Postgres (attached DB container, every reached sibling DB atomically; each server frozen whole into `S_0` and
 *   cloned onto the fork's own `--internal` bridge behind the run's one `fork.sock` proxy) universes, and
 *   launches each fork hardened: `--cap-drop ALL`, `no-new-privileges`, non-root numeric user, the compose network or
 *   its own bridge (never `host`), no published port, no `docker.sock`, admitted by
 *   `assertSandboxRuleArgv`. A live compose sibling (pooler, worker, cache) is NEVER dual-homed onto a Postgres fork's
 *   bridge: the fork gets its own frozen copy or is refused (`s0_freeze_refused`: the scripted engine freezes none);
 *   another Kovo run's container is `fork_peers_unattested`; a discovery gap refuses too.
 * - MySQL / MariaDB attached servers fork like Postgres (`cloned_server`, never `engine_unforkable`); teardown reaps the container
 *   through `ContainerSupervisor`, drops the DB fork and universe, and clears the write-ahead record.
 * - A SQLite file is frozen where it is, with the primary paused: its volume is copied, or the changed rootfs committed.
 *   Nothing ever runs in the live primary, and every env value rides verbatim.
 * - `LabRunner.forkPortFor(runId, attach scope)` rides the attach router (never `template_retargeting` for a resolvable
 *   origin); `bindExternalServices` binds the eBPF sensors to the attached origin's container id.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { ContainerSupervisor, LabRunner } from '../src/server/lab-runner.ts'
import { recordOriginBootFacts } from '../src/server/boundary/transport/origin-recovery-probe.ts'
import type { DbConnection } from '../src/server/runtime/lab/db-plant.ts'
import { labRunAttachScope } from '../src/server/runtime/lab/lab-fork-adapter-attach.ts'
import { NO_CLONE_HOST, testRunSensorJournal } from './helpers/lab-run-sensor-journal.ts'
import type { LabForkLiveDbDiscovery } from '../src/server/runtime/lab/lab-fork-universe-discovery.ts'
import { forkSqlOf } from '../src/server/runtime/lab/lab-fork-launch-pipeline.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { fromTest, listenDisposable } from './helpers/disposable.ts'
import { mysqlForkEngine } from './helpers/mysql-fork-server-engine.ts'
import type { MysqlForkFlavor } from './helpers/mysql-fork-server-engine.ts'
import { loopbackApp, withForkIngress } from './helpers/fork-ingress-engine.ts'
import { flagValues, pgForkEngine } from './helpers/pg-fork-server-engine.ts'
import type { PgForkEngineHost } from './helpers/pg-fork-server-engine.ts'
import { S0Ledger } from '../src/server/runtime/lab/lab-s0-forkability.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { bareRefusal } from './helpers/bare-refusal.ts'
import { hostAttachForks, FRESH_STATE, databasesOf } from './helpers/fork-db-ports.ts'
import { readLabRunRecord } from './helpers/lab-run-record.ts'
import { unwatchedForks } from './helpers/fork-sensor-watch.ts'

const ORIGIN = 'http://127.0.0.1:18080'
const PRIMARY_ID = 'a'.repeat(64)
const DB_ID = 'b'.repeat(64)
const LIVE_PG: DbConnection = {
  engine: 'postgres',
  container: DB_ID,
  user: 'app',
  database: 'appdb',
  auth: { kind: 'container_local' },
}
const LIVE_SQLITE: DbConnection = { engine: 'sqlite', container: PRIMARY_ID, file: '/data/app.db' }

interface PrimaryShape {
  readonly env: readonly string[]
  readonly user: string
  readonly mounts: readonly Record<string, unknown>[]
  readonly networks: readonly string[]
  readonly tmpfs?: Readonly<Record<string, string>>
}

async function healthServer(t: TestContext): Promise<number> {
  return (await listenDisposable(t, (_req, res) => res.end('ok'))).port
}

interface EngineOptions {
  /** What `docker diff` says the primary's rootfs changed (default: nothing). */
  readonly changed?: string
  readonly failRun?: boolean
  /** Other members of the stack network (a compose sibling the primary dials). */
  readonly peers?: readonly PgForkEngineHost[]
  /** The attached servers answer as this MySQL-family flavor (default: PostgreSQL). */
  readonly mysql?: MysqlForkFlavor
}

/** Every attached Postgres server container on the stack's network: its `db` / `db2` / `db3` services. */
const PG_SERVER_ALIASES: Readonly<Record<string, string>> = {
  [DB_ID]: 'db',
  ['e'.repeat(64)]: 'db2',
  ['f'.repeat(64)]: 'db3',
}

/** A fake engine serving the attach resolver, the primary inspect, `run`, the fork's port inspect and `rm`. */
function fakeEngine(
  t: TestContext,
  primary: PrimaryShape,
  forkHostPort: number,
  opts: EngineOptions = {},
) {
  const calls: string[][] = []
  const servers = {
    network: primary.networks.length === 1 ? primary.networks[0]! : 'app-a_backend',
    servers: Object.entries(PG_SERVER_ALIASES).map(([container, alias]) => ({
      container,
      aliases: [alias],
    })),
    peers: opts.peers ?? [],
  }
  const mysql =
    opts.mysql === undefined ? null : mysqlForkEngine({ ...servers, flavor: opts.mysql })
  const pg = mysql ?? pgForkEngine(servers)
  const engineCli: DockerRunner = async args => {
    calls.push([...args])
    if (
      args[0] === 'run' &&
      opts.failRun &&
      flagValues(args, '--name')[0]?.startsWith('kovo-lab-fork-')
    )
      throw new Error('engine: run failed')
    const answered = pg.answer(args)
    if (answered !== undefined) return answered
    const [verb] = args
    if (verb === 'diff') return opts.changed ?? ''
    if (verb === 'commit') return `sha256:${'e'.repeat(64)}\n`
    if (verb === 'ps') return `${PRIMARY_ID}\n${DB_ID}\n`
    // Every other network of the primary (`servers.network` is answered above) holds only the primary itself.
    if (verb === 'network' && args[1] === 'inspect')
      return JSON.stringify({ [PRIMARY_ID]: { Name: 'app-a-web-1' } })
    if (verb === 'inspect' && args[4]?.startsWith('[{{json .ID}}')) {
      const ports = { '3000/tcp': [{ HostIp: '127.0.0.1', HostPort: '18080' }] }
      const labels = { 'com.docker.compose.project': 'app-a' }
      return [
        JSON.stringify([PRIMARY_ID, ports, labels]),
        JSON.stringify([DB_ID, { '5432/tcp': null }, labels]),
      ].join('\n')
    }
    if (verb === 'inspect' && args[4] === '{{json .}}') {
      return JSON.stringify({
        Id: PRIMARY_ID,
        Name: '/app-a-web-1',
        State: { Status: 'running', Running: true },
        Image: `sha256:${'c'.repeat(64)}`,
        Config: {
          Env: primary.env,
          Cmd: ['node', 'server.js'],
          Entrypoint: ['docker-entrypoint.sh'],
          User: primary.user,
          WorkingDir: '/srv/app',
        },
        HostConfig: {
          ...{ NetworkMode: primary.networks[0] ?? 'none', Tmpfs: primary.tmpfs ?? {} },
        },
        Mounts: primary.mounts,
        NetworkSettings: {
          Ports: { '3000/tcp': [{ HostIp: '127.0.0.1', HostPort: '18080' }] },
          Networks: Object.fromEntries(primary.networks.map(n => [n, {}])),
        },
      })
    }
    if (verb === 'inspect' && args[4] === '{{json .NetworkSettings.Networks}}')
      return JSON.stringify({ 'app-a_backend': {} })
    if (verb === 'exec' && args.at(-1) === '-u') return '0\n'
    if (verb === 'exec' && args.at(-1) === '-g') return '0\n'
    if (verb === 'run') return `${'d'.repeat(64)}\n`
    return ''
  }
  const ingress = withForkIngress(fromTest(t), engineCli, loopbackApp(forkHostPort))
  return { calls, docker: ingress.docker, ingress, pg, mysql }
}

/** The attach router on the scripted engine edge. */
function harness(
  t: TestContext,
  engine: ReturnType<typeof fakeEngine>,
  live: DbConnection | readonly DbConnection[] | LabForkLiveDbDiscovery,
) {
  const stateDir = mkdtempSync(join(tmpdir(), 'ks2-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const supervisor = new ContainerSupervisor({
    docker: engine.docker,
    stateDir,
    ownerPid: process.pid,
  })
  const router = hostAttachForks({
    watchForkSensors: unwatchedForks,
    s0: new S0Ledger(),
    docker: engine.docker,
    exec: {
      run: (argv, signal) => engine.docker([...argv], signal),
      listSqliteFiles: noSqliteSearch,
      readSession: HERMETIC_READS,
    },
    discover: async () =>
      Array.isArray(live)
        ? { kind: 'discovered', conns: live }
        : 'kind' in live
          ? live
          : { kind: 'discovered', conns: [live as DbConnection] },
    supervisor,
    healthTimeoutMs: 3_000,
    fsSentinelFor: () => undefined,
    relayImage: { kind: 'lab_proxy_default' },
    env: {},
  })
  return { router, stateDir, engine }
}

const proxyNameOf = (engine: ReturnType<typeof fakeEngine>): string => {
  const [proxy] = engine.ingress.proxies
  assert.ok(proxy && engine.ingress.proxies.length === 1, 'one proxy serves every fork of the run')
  return proxy[proxy.indexOf('--name') + 1] ?? ''
}

/** No fork outlives its dispose or failed launch: all the run still holds is its next fork's proxy and `S_0` volume. */
function assertRecordHoldsIngressOnly(
  h: ReturnType<typeof harness>,
  engine: ReturnType<typeof fakeEngine>,
  runId: string,
  s0Volumes: readonly string[] = [],
): void {
  const record = readLabRunRecord(h.stateDir, runId)
  assert.deepEqual(record?.containerNames, [proxyNameOf(engine)])
  assert.deepEqual(record?.forkNetworks, [...engine.ingress.holders])
  assert.deepEqual(record?.volumes, s0Volumes)
}

/** Nothing but the read of its user ever runs in the live primary. */
function assertPrimaryUntouched({ engine }: ReturnType<typeof harness>): void {
  const inside = engine.calls.filter(a => a[0] === 'exec' && a.includes(PRIMARY_ID))
  assert.deepEqual(
    [...new Set(inside.map(a => a[2]))].filter(command => command !== 'id'),
    [],
  )
}

/** Every fork, any engine, runs only on its own `kovo-lab-forknet-*` bridge and publishes nothing. */
function assertHardened(run: readonly string[]): void {
  assertSandboxRuleArgv(run, 'lab')
  const at = (flag: string): string | undefined => run[run.indexOf(flag) + 1]
  assert.equal(at('--cap-drop'), 'ALL')
  assert.equal(at('--security-opt'), 'no-new-privileges:true')
  assert.ok(!run.includes('--publish'), 'an isolated fork publishes nothing itself')
  assert.match(at('--network') ?? '', /^kovo-lab-forknet-[0-9a-f]+$/, 'only its own bridge')
  assert.ok(!run.includes('--add-host'))
  assert.ok(!run.some(a => a.includes('docker.sock')), 'no docker.sock mount')
  assert.ok(!run.includes('--network=host'))
  assert.ok(run.includes('dev.kovo.role=fork'))
  assert.ok(!run.some(a => a.startsWith('com.docker.compose')), 'no compose labels')
}

/** A real host checkout dir (admission scans every host bind of the primary for live sockets). */
function checkoutDir(t: TestContext): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'ks2-checkout-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  writeFileSync(join(dir, 'server.js'), '')
  return dir
}

test('attach fork (Postgres): hardened fork behind the run fork.sock against the forked DB, torn down via supervisor', async t => {
  const engine = fakeEngine(
    t,
    {
      env: ['DATABASE_URL=postgres://app:pw@db:5432/appdb', 'NODE_ENV=production'],
      user: 'node',
      mounts: [{ Type: 'bind', Source: checkoutDir(t), Destination: '/srv/app', RW: true }],
      networks: ['app-a_frontend', 'app-a_backend'],
    },
    await healthServer(t),
  )
  const h = harness(t, engine, LIVE_PG)
  const port = h.router.portFor('run-attach-pg', ORIGIN)
  const s0 = await port.forkability(AbortSignal.timeout(4_000))
  assert.ok(s0.kind === 'attested' && s0.value.kind === 'forkable', JSON.stringify(s0))
  assert.equal(
    s0.trialContainerSpawns,
    3,
    'the server volume init, then the app bind: its copy and its digest',
  )
  const outcome = await port.fork(AbortSignal.timeout(4_000), FRESH_STATE)
  assert.equal(outcome.kind, 'forked', JSON.stringify(outcome))
  if (outcome.kind !== 'forked') return
  const { fork } = outcome
  assert.match(fork.origin, /^http:\/\/127\.0\.0\.1:\d+$/)
  const run = forkRunOf(engine.calls)
  assert.ok(run)
  assertHardened(run)
  // A root primary (`id -u` = 0) forks as an unprivileged user, ONLY on its own `--internal` bridges.
  assert.equal(run[run.indexOf('--user') + 1], '65532:65532', 'who owns the copy of its checkout')
  // One bridge for each network of the primary: it is created on the first, and joins the other before it starts.
  assert.equal(engine.pg.networks.length, 2)
  const [forkNet = ''] = flagValues(run, '--network')
  assert.ok(engine.pg.networks.includes(forkNet))
  const backendNet = engine.pg.networks.find(network => network !== forkNet) ?? ''
  const commands = engine.calls.map(argv => argv.join(' '))
  const joinedAt = commands.indexOf(`network connect ${backendNet} ${fork.containerName}`)
  assert.ok(engine.calls.indexOf(run) < joinedAt)
  assert.ok(joinedAt < commands.indexOf(`start ${fork.containerName}`))
  // The env rides verbatim: `db` resolves on the bridge to the fork's own clone of the live server.
  assert.ok(run.includes('DATABASE_URL=postgres://app:pw@db:5432/appdb'))
  const [clone] = engine.pg.clones
  assert.ok(clone && engine.pg.clones.length === 1)
  assertSandboxRuleArgv(clone, 'lab')
  assert.deepEqual(flagValues(clone, '--network'), [backendNet], 'only where the live server is')
  assert.ok(flagValues(clone, '--network-alias').includes('db'), 'the clone answers the live alias')
  const cloneName = clone[clone.indexOf('--name') + 1]!
  assert.deepEqual(databasesOf(fork).connections, [{ ...LIVE_PG, container: cloneName }])
  // The run's one proxy starts on its own holder bridge, never on the operator's network, then joins the fork's.
  const [proxy] = engine.ingress.proxies
  assert.ok(proxy && engine.ingress.proxies.length === 1)
  assert.deepEqual(flagValues(proxy, '--network'), [...engine.ingress.holders])
  assert.ok(!proxy.includes('--publish'))
  const proxyName = proxy[proxy.indexOf('--name') + 1]!
  assert.deepEqual(engine.pg.connects, [
    ['network', 'connect', backendNet, fork.containerName],
    ['network', 'connect', forkNet, proxyName],
  ])
  assert.deepEqual(engine.ingress.routed(), [`FORK ${fork.forkId} -> 10.89.0.10:3000`])
  assert.deepEqual(run.slice(-3), [`sha256:${'c'.repeat(64)}`, 'node', 'server.js'])
  const named = readLabRunRecord(h.stateDir, 'run-attach-pg')?.containerNames ?? []
  for (const name of [fork.containerName, cloneName, proxyName])
    assert.ok(named.includes(name), `${name} is named write-ahead`)
  assert.equal(
    readLabRunRecord(h.stateDir, 'run-attach-pg')?.networkName,
    '',
    'the operator network is never owned',
  )

  await h.router.disposeRun('run-attach-pg')
  for (const name of [fork.containerName, cloneName, proxyName])
    assert.ok(
      engine.calls.some(a => a[0] === 'container' && a[1] === 'rm' && a.includes(name)),
      `${name} is reaped through ContainerSupervisor`,
    )
  assert.deepEqual([...engine.pg.removedNetworks].sort(), [forkNet, backendNet].sort())
  assert.equal(engine.ingress.holders.size, 0, 'the proxy goes with the run')
  assert.deepEqual([...engine.pg.removedVolumes].sort(), [...engine.pg.volumes].sort())
  assert.equal(readLabRunRecord(h.stateDir, 'run-attach-pg'), null)
  // No template database was ever minted on the live server (post-merge P0 pmr-d8a840a8da5e).
  assert.equal(fork.backend, 'cloned_server')
  assertPrimaryUntouched(h)
})

test('attach fork (Postgres) fails closed on a primary sharing a socket dir or mount source with the live server', async t => {
  const socketDir = '/var/run/postgresql'
  for (const [reason, mount] of [
    [
      'live_mount_shared',
      { Type: 'volume', Name: 'app-a_pgsock', Destination: socketDir, RW: true },
    ],
    // The engine attests no compose service on the live server: refused, but proves nothing standing.
    [
      'fork_mounts_unattested',
      { Type: 'volume', Name: `${DB_ID}-data`, Destination: '/srv/pg', RW: false },
    ],
  ] as const) {
    const env = ['DATABASE_URL=postgres://app:pw@db:5432/appdb']
    const engine = fakeEngine(t, { env, user: 'node', mounts: [mount], networks: ['n'] }, 1)
    const h = harness(t, engine, LIVE_PG)
    assert.deepEqual(
      bareRefusal(
        await h.router.portFor('run-sock', ORIGIN).fork(AbortSignal.timeout(2_000), FRESH_STATE),
      ),
      {
        kind: 'unavailable',
        reason,
      },
    )
    assert.equal(forkRunOf(engine.calls), undefined, 'nothing launched')
    assert.deepEqual(engine.pg.networks, [], 'no fork bridge')
    await h.router.disposeRun('run-sock')
    assert.deepEqual(engine.pg.removedVolumes, engine.pg.volumes, 'the run S_0 is removed')
    assertPrimaryUntouched(h)
    assert.equal(readLabRunRecord(h.stateDir, 'run-sock'), null)
  }
})

test('attach fork (Postgres) never bridges a live compose sibling: one S_0 cannot freeze refuses the fork', async t => {
  const env = ['DATABASE_URL=postgres://app:pw@pool:6432/appdb', 'CACHE_URL=redis://cache:6379']
  // Each one could forward a fork's application-layer writes into a live server: none ever joins the fork bridge.
  for (const peer of [
    { container: 'app-a-pgbouncer-1', aliases: ['pool'] },
    { container: 'app-a-worker-1', aliases: ['worker'] },
    { container: 'app-a-cache-1', aliases: ['cache'] },
  ]) {
    const shape = { env, user: 'node', mounts: [], networks: ['n'] }
    const engine = fakeEngine(t, shape, await healthServer(t), { peers: [peer] })
    const h = harness(t, engine, LIVE_PG)
    assert.deepEqual(
      bareRefusal(
        await h.router.portFor('run-peer', ORIGIN).fork(AbortSignal.timeout(4_000), FRESH_STATE),
      ),
      { kind: 'unavailable', reason: 's0_freeze_refused' },
      peer.container,
    )
    assert.equal(forkRunOf(engine.calls), undefined, `${peer.container}: nothing launched`)
    assert.deepEqual(engine.pg.networks, [], `${peer.container}: no fork bridge`)
    assert.ok(
      !engine.calls.some(a => a[0] === 'network' && a[1] === 'connect'),
      `${peer.container}: never connected to any network`,
    )
    await h.router.disposeRun('run-peer')
    assertPrimaryUntouched(h)
  }
})

test("attach fork (Postgres) refuses a stack whose network holds another Kovo run's container", async t => {
  const env = ['DATABASE_URL=postgres://app:pw@db:5432/appdb']
  const labels = { 'dev.kovo.lab': '1', 'dev.kovo.run': 'run-x' }
  const peers = [{ container: 'kovo-lab-ext-ffff', aliases: ['kovo-ext'], labels }]
  const engine = fakeEngine(t, { env, user: 'node', mounts: [], networks: ['n'] }, 1, { peers })
  const h = harness(t, engine, LIVE_PG)
  assert.deepEqual(
    bareRefusal(
      await h.router.portFor('run-peer', ORIGIN).fork(AbortSignal.timeout(2_000), FRESH_STATE),
    ),
    {
      kind: 'unavailable',
      reason: 'fork_peers_unattested',
    },
  )
  assert.equal(forkRunOf(engine.calls), undefined, 'nothing launched')
  assert.deepEqual(engine.pg.networks, [], 'no fork bridge')
  await h.router.disposeRun('run-peer')
  assert.deepEqual(engine.pg.removedVolumes, engine.pg.volumes, 'the run S_0 is removed')
  assertPrimaryUntouched(h)
})

test("attach fork probes the attached origin's recorded health path, not the root", async t => {
  // The attached stack answered its own lab health check on `/readyz`; its root is a 5xx while it warms up.
  recordOriginBootFacts(ORIGIN, { healthPath: '/readyz', observedColdBootMs: 1 })
  const probed: string[] = []
  const { port } = await listenDisposable(t, (req, res) => {
    probed.push(req.url ?? '')
    res.statusCode = req.url === '/readyz' ? 200 : 503
    res.end()
  })
  const engine = fakeEngine(
    t,
    {
      env: ['DATABASE_URL=postgres://app:pw@db:5432/appdb'],
      user: 'node',
      mounts: [],
      networks: ['n'],
    },
    port,
  )
  const h = harness(t, engine, LIVE_PG)
  const outcome = await h.router
    .portFor('run-health-path', ORIGIN)
    .fork(AbortSignal.timeout(4_000), FRESH_STATE)
  assert.equal(outcome.kind, 'forked', JSON.stringify(outcome))
  assert.deepEqual(probed, ['/readyz'])
  await h.router.disposeRun('run-health-path')
})

const REPORTS_PG: DbConnection = { ...LIVE_PG, database: 'reports' }
const SIBLING_ENV = [
  'DATABASE_URL=postgres://app:pw@db:5432/appdb',
  'REPORTS_URL=postgres://app:pw@db:5432/reports',
]

test('attach fork (Postgres sibling cluster): every sibling forks atomically onto one server clone, env verbatim', async t => {
  const engine = fakeEngine(
    t,
    {
      env: SIBLING_ENV,
      user: 'node',
      mounts: [],
      networks: ['app-a_frontend', 'app-a_backend'],
    },
    await healthServer(t),
  )
  const h = harness(t, engine, [LIVE_PG, REPORTS_PG])
  const outcome = await h.router
    .portFor('run-attach-multi', ORIGIN)
    .fork(AbortSignal.timeout(4_000), FRESH_STATE)
  assert.equal(outcome.kind, 'forked', JSON.stringify(outcome))
  if (outcome.kind !== 'forked') return
  const cloneName = engine.pg.clones[0]?.[engine.pg.clones[0].indexOf('--name') + 1]
  assert.equal(engine.pg.clones.length, 1, 'one clone for the one server holds both siblings')
  assert.equal(engine.pg.dumps.length, 1)
  assert.deepEqual(databasesOf(outcome.fork).connections, [
    { ...LIVE_PG, container: cloneName },
    { ...REPORTS_PG, container: cloneName },
  ])
  const run = forkRunOf(engine.calls)
  assert.ok(run)
  assertHardened(run)
  assert.equal(engine.ingress.proxies.length, 1)
  for (const entry of SIBLING_ENV) assert.ok(run.includes(entry), `${entry} rides verbatim`)
  await h.router.disposeRun('run-attach-multi')
  assert.deepEqual([...engine.pg.removedVolumes].sort(), [...engine.pg.volumes].sort())
  assertPrimaryUntouched(h)
})

test('attach fork (Postgres sibling cluster) fails closed: a sibling listing gap or a short fork tuple', async t => {
  const port = await healthServer(t)
  // A sibling listing gap, or a discovery gap (a refused `_FILE` secret: an undiscovered live second Postgres).
  for (const reason of ['db_sibling_discovery_gap', 'db_discovery_incomplete'] as const) {
    const gapped = fakeEngine(
      t,
      { env: SIBLING_ENV, user: 'node', mounts: [], networks: ['n'] },
      port,
    )
    const h1 = harness(t, gapped, { kind: 'gaps', reason, gaps: [`${DB_ID}: permission denied`] })
    assert.deepEqual(
      bareRefusal(
        await h1.router.portFor('run-gap', ORIGIN).fork(AbortSignal.timeout(2_000), FRESH_STATE),
      ),
      {
        kind: 'unavailable',
        reason,
      },
    )
    assert.ok(
      !gapped.calls.some(a => a[0] === 'run'),
      `${reason}: no fork launched, no server dumped`,
    )
    await h1.router.disposeRun('run-gap')
  }

  // A fork that has not one clone for each live server is never handed out: `forkSqlOf` throws. The isolation always
  // starts them all, so pin the guard itself.
  const clone = (container: string) => ({ live: LIVE_PG, container })
  const sqlWith = (...clones: ReturnType<typeof clone>[]) =>
    forkSqlOf(
      {
        ...{ runId: 'run-gap', forkId: 'fork-gap', containerName: 'kovo_fork' },
        s0: {
          ...{ servers: [{ spec: { live: LIVE_PG, liveId: 'live-pg' } }], siblings: [] },
          observers: [LIVE_PG, REPORTS_PG].map(live => ({
            ...{ kind: 'server', live, serverId: 'live-pg' },
          })),
          app: { id: 'live-app' },
        },
      } as unknown as Parameters<typeof forkSqlOf>[0],
      { clones, siblings: [] } as unknown as Parameters<typeof forkSqlOf>[1],
    )
  const misaligned = /runtime\.lab_fork\.universe_tuple_aligned/
  assert.throws(() => sqlWith(), misaligned)
  assert.throws(() => sqlWith(clone('kovo_fork_a'), clone('kovo_fork_b')), misaligned)
  assert.deepEqual(sqlWith(clone('kovo_fork_a')), {
    ...{ kind: 'sql', gaps: [] },
    connections: [LIVE_PG, REPORTS_PG].map(live => ({ ...live, container: 'kovo_fork_a' })),
  })
})

const forkRunOf = (calls: readonly string[][]): string[] | undefined =>
  calls.find(
    argv =>
      (argv[0] === 'run' || argv[0] === 'create') &&
      flagValues(argv, '--name')[0]?.startsWith('kovo-lab-fork-'),
  )
const mountsOf = (argv: readonly string[]): string[] =>
  argv.flatMap((a, i) => (argv[i - 1] === '--mount' ? [a] : []))
/** The volume a `--mount` value names. */
const sourceOf = (mount = ''): string => mount.split(',')[1]?.slice('source='.length) ?? ''
const helpersOf = (calls: readonly string[][], volume: string): string[][] =>
  calls.filter(a => a[0] === 'run' && mountsOf(a).some(m => m.includes(`source=${volume},`)))

test('attach fork (SQLite, named volume): the fork mounts its own clone at the live path', async t => {
  const engine = fakeEngine(
    t,
    {
      env: ['DATABASE_URL=file:/data/app.db'],
      user: '1000:1000',
      mounts: [{ Type: 'volume', Name: 'app-a_data', Destination: '/data', RW: true }],
      networks: ['app-a_default'],
    },
    await healthServer(t),
  )
  const h = harness(t, engine, LIVE_SQLITE)
  const outcome = await h.router
    .portFor('run-attach-sqlite', ORIGIN)
    .fork(AbortSignal.timeout(4_000), FRESH_STATE)
  assert.equal(outcome.kind, 'forked', JSON.stringify(outcome))
  const run = forkRunOf(engine.calls)
  assert.ok(run)
  assertHardened(run)
  assert.equal(run[run.indexOf('--user') + 1], '1000:1000')
  const [clone] = mountsOf(run)
  assert.match(
    clone ?? '',
    /^type=volume,source=kovo-lab-vol-runattachsql-fork-[0-9a-f]{8},target=\/data,volume-subpath=kovo-clone$/,
  )
  assert.ok(!run.some(a => a.includes('app-a_data')), 'the live data volume is never mounted')
  assert.ok(run.includes('DATABASE_URL=file:/data/app.db'), 'the env rides verbatim')
  assert.ok(
    !engine.calls.some(a => a[0] === 'exec' && a[2] === 'id'),
    'a numeric Config.User needs no id exec',
  )
  assertPrimaryUntouched(h)
  await h.router.disposeAll()
  assert.equal(readLabRunRecord(h.stateDir, 'run-attach-sqlite'), null)
})

test('attach fork (SQLite nested in a named volume, code-configured): whole volume clone, cloned volume reaped', async t => {
  const live: DbConnection = {
    engine: 'sqlite',
    container: PRIMARY_ID,
    file: '/var/lib/app/sub/app.db',
  }
  const checkout = checkoutDir(t)
  const engine = fakeEngine(
    t,
    {
      env: ['NODE_ENV=production'],
      user: '1000:1000',
      mounts: [
        { Type: 'volume', Name: 'app-a_state', Destination: '/var/lib/app', RW: true },
        { Type: 'bind', Source: checkout, Destination: '/srv/app', RW: false },
      ],
      networks: ['app-a_default'],
    },
    await healthServer(t),
  )
  const h = harness(t, engine, live)
  const outcome = await h.router
    .portFor('run-nested', ORIGIN)
    .fork(AbortSignal.timeout(4_000), FRESH_STATE)
  assert.equal(outcome.kind, 'forked', JSON.stringify(outcome))
  if (outcome.kind !== 'forked') return
  const creates = engine.calls.filter(a => a[0] === 'volume' && a[1] === 'create')
  const freeze = helpersOf(engine.calls, 'app-a_state')[0] ?? []
  const s0Volume = sourceOf(mountsOf(freeze)[1])
  const forkCopy = helpersOf(engine.calls, s0Volume).at(-1) ?? []
  const create = creates.find(a => a.at(-1) === sourceOf(mountsOf(forkCopy)[1]))
  assert.ok(create)
  const cloneName = create.at(-1)!
  assert.ok(create.includes('dev.kovo.role=fork') && create.includes('dev.kovo.run=run-nested'))
  assert.ok(
    readLabRunRecord(h.stateDir, 'run-nested')?.volumes.includes(cloneName),
    'the clone is named write-ahead',
  )
  // `S_0` copies the live volume read-only once, whole and under its own user (not the file's dir alone), and the fork
  // copies `S_0`. What SQLite looks at in between is a copy of its own.
  const [, digest, checked, ...copies] = helpersOf(engine.calls, s0Volume)
  assert.ok(digest && checked)
  const frozen = `type=volume,source=${s0Volume},volume-subpath=kovo-clone`
  assert.deepEqual(mountsOf(digest), [`${frozen},target=/kovo-s0,readonly`])
  // The file is copied out at its live path: the frozen volume is where the live one is, so a symlink leads the same way.
  assert.equal(
    mountsOf(checked)[0],
    `type=volume,source=${s0Volume},target=/var/lib/app,volume-subpath=kovo-clone,readonly`,
  )
  assert.deepEqual(checked.slice(-2), ['/var/lib/app/sub/app.db', '/kovo-check/kovo-sqlite/0.db'])
  assert.deepEqual(copies, [forkCopy])
  const launch = helpersOf(engine.calls, cloneName).filter(argv => argv !== forkCopy)
  assert.deepEqual(launch, [forkRunOf(engine.calls)], 'one helper fills the clone')
  for (const [helper, from, into] of [
    [freeze, 'type=volume,source=app-a_state', s0Volume],
    [forkCopy, frozen, cloneName],
  ] as const) {
    assertSandboxRuleArgv(helper, 'lab')
    assert.deepEqual(mountsOf(helper), [
      `${from},target=/kovo-baseline,readonly`,
      `type=volume,source=${into},target=/tmp`,
    ])
    assert.equal(helper[helper.indexOf('--network') + 1], 'none')
    assert.deepEqual(flagValues(helper, '--user'), ['1000:1000'])
    assert.deepEqual(helper.slice(-2), ['/kovo-baseline', '/tmp/kovo-clone'])
  }

  // The read-only checkout is copied too: the fork never mounts the live bind.
  const bindCopy = engine.calls.find(a =>
    mountsOf(a).includes(`type=bind,source=${checkout},target=/kovo-baseline,readonly`),
  )
  const intoOf = (copy: readonly string[] = []) => sourceOf(mountsOf(copy)[1])
  const s0Checkout = `type=volume,source=${intoOf(bindCopy)},volume-subpath=kovo-clone`
  const bindClone = intoOf(
    engine.calls.find(a => mountsOf(a).includes(`${s0Checkout},target=/kovo-baseline,readonly`)),
  )
  assert.ok(bindClone)
  const run = forkRunOf(engine.calls)
  assert.ok(run)
  assertHardened(run)
  assert.deepEqual(mountsOf(run), [
    `type=volume,source=${cloneName},target=/var/lib/app,volume-subpath=kovo-clone`,
    `type=volume,source=${bindClone},target=/srv/app,volume-subpath=kovo-clone,readonly`,
  ])
  assert.ok(!run.some(a => a.includes('app-a_state')), 'the live data volume is never mounted')
  assert.deepEqual(
    run.filter((_, i) => run[i - 1] === '--env'),
    ['NODE_ENV=production'],
    'zero env keys rewritten: the env rides verbatim',
  )
  // The host reads the file the forked app writes in its own clone, never a copy in the live container.
  assert.deepEqual(databasesOf(outcome.fork).connections, [
    { ...live, container: outcome.fork.containerName },
  ])

  await outcome.fork.dispose()
  const reap = engine.calls.findIndex(a => a[0] === 'container' && a[1] === 'rm')
  const drop = engine.calls.findIndex(
    a => a[0] === 'volume' && a[1] === 'rm' && a.includes(cloneName),
  )
  assert.ok(reap >= 0 && drop > reap, 'the container is reaped before its cloned volume is removed')
  assertRecordHoldsIngressOnly(h, engine, 'run-nested', [s0Volume, intoOf(bindCopy)])
  await h.router.disposeRun('run-nested')
  assert.equal(readLabRunRecord(h.stateDir, 'run-nested'), null, 'the record is cleared')
  assertPrimaryUntouched(h)
})

test('attach fork (SQLite named volume) fails closed: a more specific bind shadows the volume at the live dir', async t => {
  const engine = fakeEngine(
    t,
    {
      env: ['NODE_ENV=production'],
      user: '1000:1000',
      mounts: [
        { Type: 'volume', Name: 'app-a_data', Destination: '/data', RW: true },
        { ...SHARED_DATA_BIND, Destination: '/data/sub' },
      ],
      networks: ['app-a_default'],
    },
    await healthServer(t),
  )
  const h = harness(t, engine, { ...LIVE_SQLITE, file: '/data/sub/app.db' })
  assert.deepEqual(
    await h.router.portFor('run-shadow', ORIGIN).fork(AbortSignal.timeout(2_000), FRESH_STATE),
    {
      ...{ kind: 'unavailable', reason: 'fork_mounts_unattested' },
      detail: 'SQLite file /data/sub/app.db of app-a-web-1 is on a host path app-a-web-1 may write',
    },
  )
  assert.ok(
    !engine.calls.some(a => a[0] === 'volume' && a[1] === 'create'),
    'no clone of a volume the file is not on',
  )
  assert.ok(!engine.calls.some(a => a[0] === 'run'), 'never launched beside the live file')
})

test('attach fork (MySQL / MariaDB): each attached server forks onto its own clone, never engine_unforkable', async t => {
  const port = await healthServer(t)
  for (const flavor of ['mysql', 'mariadb'] as const) {
    const engine = fakeEngine(
      t,
      {
        env: ['DATABASE_URL=mysql://app:pw@db:3306/appdb'],
        user: '1000:1000',
        mounts: [],
        networks: ['app-a_default'],
      },
      port,
      { mysql: flavor },
    )
    const live: DbConnection = {
      ...LIVE_PG,
      engine: flavor,
      auth: { kind: 'password_env', password: 'app_pw' },
    }
    const h = harness(t, engine, live)
    const runId = `run-${flavor}`
    const outcome = await h.router
      .portFor(runId, ORIGIN)
      .fork(AbortSignal.timeout(4_000), FRESH_STATE)
    assert.equal(outcome.kind, 'forked', `${flavor}: ${JSON.stringify(outcome)}`)
    if (outcome.kind !== 'forked') return
    assert.equal(outcome.fork.backend, 'cloned_server')
    const run = forkRunOf(engine.calls)
    assert.ok(run)
    assertHardened(run)
    assert.ok(run.includes('DATABASE_URL=mysql://app:pw@db:3306/appdb'), 'the env rides verbatim')
    const clones = engine.mysql?.mysqlClones ?? []
    const [clone] = clones
    assert.ok(clone && clones.length === 1, `${flavor}: one server clone`)
    assertSandboxRuleArgv(clone, 'lab')
    assert.deepEqual(flagValues(clone, '--network'), flagValues(run, '--network'))
    assert.ok(
      flagValues(clone, '--network-alias').includes('db'),
      'the clone answers the live alias',
    )
    const cloneName = clone[clone.indexOf('--name') + 1]!
    assert.deepEqual(databasesOf(outcome.fork).connections, [{ ...live, container: cloneName }])
    assert.equal(engine.mysql?.mysqlDumps.length, 1, 'the live server is dumped once into S_0')
    await h.router.disposeRun(runId)
    assert.ok(
      engine.calls.some(a => a[0] === 'container' && a[1] === 'rm' && a.includes(cloneName)),
      'the clone is reaped through ContainerSupervisor',
    )
    assert.deepEqual([...engine.pg.removedVolumes].sort(), [...engine.pg.volumes].sort())
    assert.equal(readLabRunRecord(h.stateDir, runId), null)
    assertPrimaryUntouched(h)
  }
})

test('attach fork fails closed: root-owned SQLite and a primary docker.sock bind', async t => {
  const port = await healthServer(t)
  const pgShape = {
    env: ['DATABASE_URL=postgres://app:pw@db:5432/appdb'],
    user: '1000:1000',
    mounts: [],
    networks: ['app-a_default'],
  }

  const rootSqlite = fakeEngine(
    t,
    { ...pgShape, user: '', env: ['DATABASE_URL=file:/data/app.db'] },
    port,
  )
  const h2 = harness(t, rootSqlite, LIVE_SQLITE)
  assert.deepEqual(
    await h2.router.portFor('run-r', ORIGIN).fork(AbortSignal.timeout(2_000), FRESH_STATE),
    {
      kind: 'unavailable',
      reason: 'sqlite_root_owned',
    },
  )

  const sock = fakeEngine(
    t,
    {
      ...pgShape,
      env: ['DATABASE_URL=postgres://app:pw@db:5432/appdb'],
      mounts: [
        {
          Type: 'bind',
          Source: '/var/run/docker.sock',
          Destination: '/var/run/docker.sock',
          RW: true,
        },
      ],
    },
    port,
  )
  const h3 = harness(t, sock, LIVE_PG)
  assert.deepEqual(
    bareRefusal(
      await h3.router.portFor('run-s', ORIGIN).fork(AbortSignal.timeout(2_000), FRESH_STATE),
    ),
    {
      kind: 'unavailable',
      reason: 's0_freeze_refused',
    },
  )
  assert.equal(forkRunOf(sock.calls), undefined, 'a docker.sock bind is refused before docker run')
  assert.ok(
    !sock.calls.some(a => a[0] === 'run' && a.some(v => v.includes('docker.sock'))),
    'no helper ever mounts it',
  )
  assert.deepEqual(sock.pg.removedNetworks, sock.pg.networks, 'its bridge is reaped')
  assertPrimaryUntouched(h3)
  assert.deepEqual(sock.ingress.proxies, [], 'refused before the run needed a proxy')
  await h3.router.disposeRun('run-s')
  assert.equal(readLabRunRecord(h3.stateDir, 'run-s'), null, 'the run S_0 goes with the run')
})

test('LabRunner: attach scope rides the attach forks and binds eBPF sensors to the attached container', async t => {
  const stateDir = mkdtempSync(join(tmpdir(), 'ks2r-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const engine = fakeEngine(
    t,
    { env: [], user: '1000:1000', mounts: [], networks: ['app-a_default'] },
    1,
  )
  const runner = new LabRunner({ listSqliteFiles: noSqliteSearch, docker: engine.docker, stateDir })
  t.after(() => runner.stopAll())
  assert.deepEqual(labRunAttachScope(false, ORIGIN), { kind: 'attach_origin', origin: ORIGIN })
  assert.deepEqual(labRunAttachScope(true, ORIGIN), { kind: 'lab' })
  assert.deepEqual(labRunAttachScope(false, 'https://app.example.test'), { kind: 'no_lab' })

  assert.deepEqual(
    bareRefusal(
      await runner
        .forkPortFor('run-a', { kind: 'lab' })
        .fork(AbortSignal.timeout(2_000), FRESH_STATE),
    ),
    {
      kind: 'unavailable',
      reason: 'template_retargeting',
    },
  )
  // A remote target's binding is the run's own: standing, whatever the engine answers.
  assert.deepEqual(
    await runner
      .forkPortFor('run-a', { kind: 'no_lab' })
      .fork(AbortSignal.timeout(2_000), FRESH_STATE),
    { kind: 'unavailable', reason: 'run_has_no_lab' },
  )
  // The fake engine answers no compose DB listing: the attach path reached the live `attach_origin` DB discovery
  // (resolver + primary inspect ran), never the booted-lab `template_retargeting` refusal.
  await assert.rejects(
    runner
      .forkPortFor('run-a', labRunAttachScope(false, ORIGIN))
      .fork(AbortSignal.timeout(2_000), FRESH_STATE),
    /lab db discovery/,
  )
  assert.ok(
    engine.calls.some(a => a[0] === 'inspect' && a[4] === '{{json .}}' && a[5] === PRIMARY_ID),
  )
  await runner.disposeAttachForks('run-a')

  const endpoint = { socketPath: '/nonexistent.sock', loopback: null }
  await runner.bindExternalServices(
    'run-a',
    {
      host: NO_CLONE_HOST,
      endpoints: { oidc: endpoint, smtp: endpoint, http: endpoint },
      canonical: [],
      planeCaptures: {} as never,
      sensorJournal: testRunSensorJournal(),
      close: async () => undefined,
    },
    labRunAttachScope(false, ORIGIN),
    new AbortController().signal,
  )
  // The run's sensors (`lab-runner-sensors.ts`) map exactly the attached origin's publishing container.
  const pidReads = engine.calls.filter(a => a[0] === 'inspect' && a[4] === '{{.State.Pid}}')
  if (process.platform === 'linux')
    assert.deepEqual(pidReads.map(a => a[5]).slice(0, 1), [PRIMARY_ID])
  await runner.releaseExternalServices('run-a')
})

const ROOTFS_SQLITE: PrimaryShape = {
  env: ['DATABASE_URL=file:/data/app.db'],
  user: '1000:1000',
  mounts: [],
  networks: ['app-a_default'],
}
const SHARED_DATA_BIND = {
  Type: 'bind',
  Source: '/srv/checkout/data',
  Destination: '/data',
  RW: true,
}

test('attach fork (SQLite, rootfs primary): every fork runs the one committed rootfs, env verbatim', async t => {
  const port = await healthServer(t)
  for (const env of [ROOTFS_SQLITE.env, ['NODE_ENV=production']]) {
    const engine = fakeEngine(t, { ...ROOTFS_SQLITE, env }, port, { changed: 'C /data/app.db\n' })
    const h = harness(t, engine, LIVE_SQLITE)
    const lab = h.router.portFor('run-rootfs', ORIGIN)
    const outcome = await lab.fork(AbortSignal.timeout(4_000), FRESH_STATE)
    assert.equal(outcome.kind, 'forked', JSON.stringify(outcome))
    if (outcome.kind !== 'forked') return
    const commits = engine.calls.filter(a => a[0] === 'commit')
    const image = commits[0]?.at(-1) ?? ''
    assert.deepEqual(commits, [['commit', '--pause=false', PRIMARY_ID, image]])
    const run = forkRunOf(engine.calls)
    assert.ok(run)
    assertHardened(run)
    assert.ok(run.includes(image) && !run.includes(`sha256:${'c'.repeat(64)}`))
    assert.deepEqual(mountsOf(run), [], 'nothing is laid over the live path')
    assert.deepEqual(flagValues(run, '--env'), env)
    assert.deepEqual(databasesOf(outcome.fork).connections, [
      { ...LIVE_SQLITE, container: outcome.fork.containerName },
    ])
    await outcome.fork.dispose()
    const dropped = (): boolean =>
      engine.calls.some(a => a.join(' ') === `image rm --force ${image}`)
    assert.equal(dropped(), false, 'S_0 stays for the next fork')
    await h.router.disposeRun('run-rootfs')
    assert.ok(dropped())
    assert.equal(readLabRunRecord(h.stateDir, 'run-rootfs'), null)
    assertPrimaryUntouched(h)
  }
})

test('attach fork (SQLite): a failed launch leaves only S_0, and the run takes that with it', async t => {
  const engine = fakeEngine(t, ROOTFS_SQLITE, await healthServer(t), {
    ...{ changed: 'C /data/app.db\n', failRun: true },
  })
  const h = harness(t, engine, LIVE_SQLITE)
  await assert.rejects(
    h.router.portFor('run-f', ORIGIN).fork(AbortSignal.timeout(4_000), FRESH_STATE),
    /run failed/,
  )
  assertRecordHoldsIngressOnly(h, engine, 'run-f')
  await h.router.disposeRun('run-f')
  assert.equal(readLabRunRecord(h.stateDir, 'run-f'), null)
})

test('attach fork (SQLite) fails closed: in memory, in a database server, or on a host path the app may write', async t => {
  const port = await healthServer(t)
  const cases: readonly (readonly [string, Partial<PrimaryShape>, DbConnection?])[] = [
    ['sqlite_tmpfs_unshareable', { tmpfs: { '/data': '' } }],
    ['fork_peers_unattested', {}, { ...LIVE_SQLITE, container: DB_ID }],
    ['fork_mounts_unattested', { mounts: [SHARED_DATA_BIND] }],
    // It covers where database servers keep their sockets too.
    [
      'live_mount_shared',
      { mounts: [{ ...SHARED_DATA_BIND, Source: '/srv/checkout', Destination: '/' }] },
    ],
    [
      'fork_mounts_unattested',
      {
        mounts: [
          { ...SHARED_DATA_BIND, Source: '/srv/checkout/app.db', Destination: '/data/app.db' },
        ],
      },
    ],
  ]
  for (const [reason, shape, live = LIVE_SQLITE] of cases) {
    const engine = fakeEngine(t, { ...ROOTFS_SQLITE, ...shape }, port)
    const h = harness(t, engine, live)
    const outcome = await h.router
      .portFor('run-refused', ORIGIN)
      .fork(AbortSignal.timeout(2_000), FRESH_STATE)
    const what = JSON.stringify([shape, outcome])
    assert.deepEqual(bareRefusal(outcome), { kind: 'unavailable', reason }, what)
    assert.ok(!engine.calls.some(a => a[0] === 'run' || a[0] === 'commit'), 'nothing is copied')
    await h.router.disposeRun('run-refused')
    assertPrimaryUntouched(h)
  }
  // What the app only reads, it reads in a copy.
  const dir = checkoutDir(t)
  const readOnly = { ...SHARED_DATA_BIND, Source: dir, RW: false }
  const engine = fakeEngine(t, { ...ROOTFS_SQLITE, mounts: [readOnly] }, port)
  const h = harness(t, engine, LIVE_SQLITE)
  const outcome = await h.router
    .portFor('run-read', ORIGIN)
    .fork(AbortSignal.timeout(4_000), FRESH_STATE)
  assert.equal(outcome.kind, 'forked', JSON.stringify(outcome))
  assert.ok(!forkRunOf(engine.calls)?.some(a => a.includes(dir)))
  await h.router.disposeRun('run-read')
})

const PG_SHAPE: PrimaryShape = {
  env: ['DATABASE_URL=postgres://app:pw@db:5432/appdb'],
  user: '1000:1000',
  mounts: [],
  networks: ['app-a_default'],
}
const OTHER_PG: DbConnection = { ...LIVE_PG, container: 'e'.repeat(64), database: 'analytics' }

test('attach fork (multi-DB Postgres): each server forks onto its own clone; SQLite beside them is one more database', async t => {
  const port = await healthServer(t)
  const one = fakeEngine(t, PG_SHAPE, port)
  const h1 = harness(t, one, [OTHER_PG, LIVE_PG])
  const forked = await h1.router
    .portFor('run-m1', ORIGIN)
    .fork(AbortSignal.timeout(4_000), FRESH_STATE)
  assert.equal(forked.kind, 'forked', JSON.stringify(forked))
  if (forked.kind !== 'forked') return
  const run = forkRunOf(one.calls)
  assert.ok(run?.includes('DATABASE_URL=postgres://app:pw@db:5432/appdb'), 'env verbatim')
  const aliases = one.pg.clones.map(argv => flagValues(argv, '--network-alias'))
  assert.ok(aliases[0]?.includes('db2') && !aliases[0].includes('db'), 'clone 1 answers db2 only')
  assert.ok(aliases[1]?.includes('db') && !aliases[1].includes('db2'), 'clone 2 answers db only')
  const [c1, c2] = one.pg.clones.map(argv => argv[argv.indexOf('--name') + 1])
  assert.deepEqual(databasesOf(forked.fork).connections, [
    { ...OTHER_PG, container: c1 },
    { ...LIVE_PG, container: c2 },
  ])
  await h1.router.disposeRun('run-m1')

  // Two servers sharing one database name: each server's own clone holds its own copy.
  const twin: DbConnection = { ...LIVE_PG, container: 'f'.repeat(64) }
  const both = fakeEngine(t, PG_SHAPE, port)
  const h2 = harness(t, both, [LIVE_PG, twin])
  const forked2 = await h2.router
    .portFor('run-m2', ORIGIN)
    .fork(AbortSignal.timeout(4_000), FRESH_STATE)
  assert.equal(forked2.kind, 'forked', JSON.stringify(forked2))
  assert.equal(both.pg.clones.length, 2)
  assert.deepEqual(
    both.pg.dumps.map(argv => argv[argv.indexOf('pg_dumpall') - 1]),
    [DB_ID, twin.container],
  )
  await h2.router.disposeRun('run-m2')
  // A SQLite DB among several is reachable without any env value: refused where a process of the host may write it too.
  const data = { Type: 'bind', Source: checkoutDir(t), Destination: '/data', RW: true }
  const mixed = fakeEngine(t, { ...PG_SHAPE, mounts: [data] }, port)
  const h4 = harness(t, mixed, [LIVE_PG, LIVE_SQLITE])
  assert.deepEqual(
    bareRefusal(
      await h4.router.portFor('run-m4', ORIGIN).fork(AbortSignal.timeout(2_000), FRESH_STATE),
    ),
    {
      kind: 'unavailable',
      reason: 'fork_mounts_unattested',
    },
  )
  assert.ok(!mixed.calls.some(a => a[0] === 'run'), 'it never launches')
  await h4.router.disposeRun('run-m4')

  const volume = { Type: 'volume', Name: 'app-a_data', Destination: '/data', RW: true }
  const beside = fakeEngine(t, { ...PG_SHAPE, mounts: [volume] }, port)
  const h5 = harness(t, beside, [LIVE_PG, LIVE_SQLITE])
  const forked3 = await h5.router
    .portFor('run-m5', ORIGIN)
    .fork(AbortSignal.timeout(4_000), FRESH_STATE)
  assert.ok(forked3.kind === 'forked', JSON.stringify(forked3))
  const { connections, gaps } = databasesOf(forked3.fork)
  const [clone] = beside.pg.clones.map(argv => argv[argv.indexOf('--name') + 1])
  assert.deepEqual(connections, [
    { ...LIVE_PG, container: clone },
    { ...LIVE_SQLITE, container: forked3.fork.containerName },
  ])
  assert.deepEqual(gaps, [], 'none is left out')
  await h5.router.disposeRun('run-m5')
})
