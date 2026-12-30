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
 * - A SQLite `S_0` and its snapshot's removal are the scripted engine's own `sqlite3` / `rm` execs, read back by
 *   `labUniverseLedger`.
 * - `LabRunner.forkPortFor(runId, attach scope)` rides the attach router (never `template_retargeting` for a resolvable
 *   origin); `bindExternalServices` binds the eBPF sensors to the attached origin's container id.
 */
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  realpathSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, posix } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { ContainerSupervisor, LabRunner, readLabRunRecord } from '../src/server/lab-runner.ts'
import { recordOriginBootFacts } from '../src/server/boundary/transport/origin-recovery-probe.ts'
import type { DbConnection } from '../src/server/runtime/lab/db-plant.ts'
import { labRunAttachScope } from '../src/server/runtime/lab/lab-fork-adapter-attach.ts'
import { NO_CLONE_HOST, testRunSensorJournal } from './helpers/lab-run-sensor-journal.ts'
import {
  forkDbPairs,
  type LabForkLiveDbDiscovery,
} from '../src/server/runtime/lab/lab-fork-universe-discovery.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { fromTest, listenDisposable } from './helpers/disposable.ts'
import { labUniverseLedger } from './helpers/lab-universe-ledger.ts'
import { mysqlForkEngine } from './helpers/mysql-fork-server-engine.ts'
import type { MysqlForkFlavor } from './helpers/mysql-fork-server-engine.ts'
import { loopbackApp, withForkIngress } from './helpers/fork-ingress-engine.ts'
import { flagValues, pgForkEngine } from './helpers/pg-fork-server-engine.ts'
import type { PgForkEngineHost } from './helpers/pg-fork-server-engine.ts'
import { S0Ledger } from '../src/server/runtime/lab/lab-s0-forkability.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'
import { bareRefusal } from './helpers/bare-refusal.ts'
import { hostAttachForks, FRESH_STATE, databasesOf } from './helpers/fork-db-ports.ts'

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
}

async function healthServer(t: TestContext): Promise<number> {
  return (await listenDisposable(t, (_req, res) => res.end('ok'))).port
}

/** A whole 2-page SQLite database image (header page size x in-header page count === byte length). */
function sqliteImage(): Buffer {
  const bytes = Buffer.alloc(1024, 0x5a)
  bytes.write('SQLite format 3\0', 0, 'latin1')
  bytes.writeUInt16BE(512, 16)
  bytes.writeUInt32BE(7, 24)
  bytes.writeUInt32BE(2, 28)
  bytes.writeUInt32BE(7, 92)
  return bytes
}

interface EngineOptions {
  /** The bytes `exec <primary> base64 -- <file>` streams (wrapped at 76 columns like coreutils). */
  readonly snapshot?: Buffer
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
    if (args[0] === 'run' && opts.failRun && args.includes('dev.kovo.role=fork'))
      throw new Error('engine: run failed')
    const answered = pg.answer(args)
    if (answered !== undefined) return answered
    const [verb] = args
    if (verb === 'exec' && args[2] === 'base64') {
      const b64 = (opts.snapshot ?? Buffer.alloc(0)).toString('base64')
      return `${b64.match(/.{1,76}/g)?.join('\n') ?? ''}\n`
    }
    if (verb === 'ps') return `${PRIMARY_ID}\n${DB_ID}\n`
    // Every other network of the primary (`servers.network` is answered above) holds only the primary itself.
    if (verb === 'network' && args[1] === 'inspect')
      return JSON.stringify({ [PRIMARY_ID]: { Name: 'app-a-web-1' } })
    if (verb === 'inspect' && args[4]?.startsWith('[{{json .Id}}')) {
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

/**
 * The attach router on the scripted engine edge: its SQLite `S_0` and that snapshot's removal are the engine's own
 * `sqlite3` / `rm` execs (`labUniverseLedger`).
 */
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
    watchForkSensors: async () => async () => undefined,
    s0: new S0Ledger(),
    docker: engine.docker,
    exec: { run: (argv, signal) => engine.docker([...argv], signal), readSession: HERMETIC_READS },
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
  const ledger = () => labUniverseLedger(engine.calls)
  return { router, stateDir, ledger }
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

/** A Postgres run's ONE `S_0` is its frozen servers: no SQLite snapshot is ever written. */
function assertPoolUntouched(h: ReturnType<typeof harness>): void {
  assert.deepEqual(h.ledger(), { frozenFrom: [], frozen: [], dropped: [] })
}

/** The run's one `S_0` snapshot left the live dir again. */
function assertUniverseReleased(h: ReturnType<typeof harness>): void {
  const { frozen, dropped } = h.ledger()
  assert.equal(frozen.length, 1, 'the run froze one S_0')
  assert.deepEqual(dropped, frozen, 'the snapshot never stays beside the live file')
}

/** The run's `S_0` snapshot: a host-minted file beside the live one in `dir`, whose name every fork's own copy keeps. */
function sqliteS0Of(
  h: ReturnType<typeof harness>,
  dir: string,
): { readonly file: string; readonly name: string } {
  const [file = ''] = h.ledger().frozen
  assert.equal(posix.dirname(file), dir, 'S_0 is snapshotted beside the live file')
  const name = posix.basename(file)
  assert.match(name, /^kovo-s0-[0-9a-f]{16}\.sqlite$/)
  return { file, name }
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
  assertPoolUntouched(h)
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
    assertPoolUntouched(h)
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
    assertPoolUntouched(h)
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
  assertPoolUntouched(h)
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
  assertPoolUntouched(h)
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
    assert.deepEqual(h1.ledger().frozen, [], `${reason}: no universe starts over an unattested set`)
    assert.ok(
      !gapped.calls.some(a => a[0] === 'run'),
      `${reason}: no fork launched, no server dumped`,
    )
    await h1.router.disposeRun('run-gap')
  }

  // A fork tuple that does not pair index-for-index with the live tuple is never launched: the router's pairing
  // (`forkDbPairs`) throws. The real pool always mints a full tuple, so pin the guard itself.
  const fork = (database: string): DbConnection => ({ ...LIVE_PG, database })
  const misaligned = /runtime\.lab_fork\.universe_tuple_aligned/
  assert.throws(() => forkDbPairs([LIVE_PG, REPORTS_PG], [fork('kovo_fork_a')]), misaligned)
  assert.throws(
    () => forkDbPairs([LIVE_PG], [fork('kovo_fork_a'), fork('kovo_fork_b')]),
    misaligned,
  )
  assert.deepEqual(forkDbPairs([LIVE_PG, REPORTS_PG], [fork('kovo_fork_a'), fork('kovo_fork_b')]), [
    { live: LIVE_PG, fork: fork('kovo_fork_a') },
    { live: REPORTS_PG, fork: fork('kovo_fork_b') },
  ])
})

const forkRunOf = (calls: readonly string[][]): string[] | undefined =>
  calls.find(argv => (argv[0] === 'run' && argv[1] === '--detach') || argv[0] === 'create')
const mountsOf = (argv: readonly string[]): string[] =>
  argv.flatMap((a, i) => (argv[i - 1] === '--mount' ? [a] : []))
const helpersOf = (calls: readonly string[][], volume: string): string[][] =>
  calls.filter(a => a[0] === 'run' && mountsOf(a).some(m => m.includes(`source=${volume},`)))

test('attach fork (SQLite, named volume): the fork mounts its own clone with S_0 over the live file', async t => {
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
    /^type=volume,source=kovo-lab-vol-runattachsql-fork-[0-9a-f]{8},target=\/data$/,
  )
  assert.ok(!run.some(a => a.includes('app-a_data')), 'the live data volume is never mounted')
  assert.ok(run.includes('DATABASE_URL=file:/data/app.db'), 'the env rides verbatim')
  assert.ok(
    !engine.calls.some(a => a[0] === 'exec' && a[2] === 'id'),
    'a numeric Config.User needs no id exec',
  )
  await h.router.disposeAll()
  assert.equal(readLabRunRecord(h.stateDir, 'run-attach-sqlite'), null)
})

test('attach fork (SQLite nested in a named volume, code-configured): exact volume clone, cloned volume reaped', async t => {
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
  const s0 = sqliteS0Of(h, '/var/lib/app/sub')
  const creates = engine.calls.filter(a => a[0] === 'volume' && a[1] === 'create')
  const volumeOf = (service: string) => creates.find(a => a.at(-1)?.includes(`-${service}-`))
  const s0Volume = volumeOf('sqlites0')?.at(-1) ?? ''
  const create = volumeOf('fork')
  assert.ok(create)
  const cloneName = create.at(-1)!
  assert.ok(create.includes('dev.kovo.role=fork') && create.includes('dev.kovo.run=run-nested'))
  assert.ok(
    readLabRunRecord(h.stateDir, 'run-nested')?.volumes.includes(cloneName),
    'the clone is named write-ahead',
  )
  // `S_0` copies the live volume read-only once, rooted at the volume target (not the file's own dir), and the fork
  // copies `S_0` whole.
  const [freeze, digest, forkCopy] = helpersOf(engine.calls, s0Volume)
  const [cp, ...launch] = helpersOf(engine.calls, cloneName)
  assert.ok(freeze && digest && cp)
  assertSandboxRuleArgv(digest, 'lab')
  assert.deepEqual(mountsOf(digest), [`type=volume,source=${s0Volume},target=/kovo-s0,readonly`])
  assert.equal(forkCopy, cp)
  assert.deepEqual(launch, [forkRunOf(engine.calls)], 'one helper fills the clone')
  for (const [helper, from, into] of [
    [freeze, 'app-a_state', s0Volume],
    [cp, s0Volume, cloneName],
  ] as const) {
    assertSandboxRuleArgv(helper, 'lab')
    assert.deepEqual(mountsOf(helper), [
      `type=volume,source=${from},target=/kovo-baseline,readonly`,
      `type=volume,source=${into},target=/var/lib/app`,
    ])
    assert.equal(helper[helper.indexOf('--network') + 1], 'none')
  }
  assert.deepEqual(freeze.slice(-4), ['/kovo-baseline/.', '/var/lib/app/', live.file, s0.file])
  assert.deepEqual(cp.slice(-2), ['/kovo-baseline/.', '/var/lib/app/'])

  // The read-only checkout is copied too: the fork never mounts the live bind.
  const bindCopy = engine.calls.find(a =>
    mountsOf(a).includes(`type=bind,source=${checkout},target=/kovo-baseline,readonly`),
  )
  const intoOf = (copy: readonly string[] = []) =>
    mountsOf(copy)[1]?.split(',')[1]?.slice('source='.length) ?? ''
  const s0Checkout = `type=volume,source=${intoOf(bindCopy)},volume-subpath=kovo-clone`
  const bindClone = intoOf(
    engine.calls.find(a => mountsOf(a).includes(`${s0Checkout},target=/kovo-baseline,readonly`)),
  )
  assert.ok(bindClone)
  const run = forkRunOf(engine.calls)
  assert.ok(run)
  assertHardened(run)
  assert.deepEqual(mountsOf(run), [
    `type=volume,source=${cloneName},target=/var/lib/app`,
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
  assertRecordHoldsIngressOnly(h, engine, 'run-nested', [intoOf(bindCopy), s0Volume])
  await h.router.disposeRun('run-nested')
  assert.equal(readLabRunRecord(h.stateDir, 'run-nested'), null, 'the record is cleared')
  assertUniverseReleased(h)
})

test('attach fork (SQLite named volume) fails closed: a more specific bind shadows the volume at the live dir', async t => {
  const engine = fakeEngine(
    t,
    {
      env: ['NODE_ENV=production'],
      user: '1000:1000',
      mounts: [
        { Type: 'volume', Name: 'app-a_data', Destination: '/', RW: true },
        SHARED_DATA_BIND,
      ],
      networks: ['app-a_default'],
    },
    await healthServer(t),
    { snapshot: sqliteImage() },
  )
  const h = harness(t, engine, LIVE_SQLITE)
  assert.deepEqual(
    await h.router.portFor('run-shadow', ORIGIN).fork(AbortSignal.timeout(2_000), FRESH_STATE),
    {
      kind: 'unavailable',
      reason: 'db_env_unrewritable',
    },
  )
  assert.ok(!engine.calls.some(a => a[0] === 'volume'), 'no clone of a volume the file is not on')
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
    assertPoolUntouched(h)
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
  assertPoolUntouched(h3)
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
  const runner = new LabRunner({ docker: engine.docker, stateDir })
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

const TMPFS_SQLITE: PrimaryShape = {
  env: ['DATABASE_URL=file:/data/app.db'],
  user: '1000:1000',
  mounts: [],
  networks: ['app-a_default'],
}
/** The supervisor's private SQLite staging root (`<stateDir>/attach-sqlite-forks/<forkId>`). */
const stagingRootOf = (stateDir: string): string => join(stateDir, 'attach-sqlite-forks')
const stagedDirOf = (stateDir: string, forkId: string): string =>
  join(stagingRootOf(stateDir), forkId)
/** Every fork staging dir still on disk. */
const stagedDirs = (stateDir: string): string[] =>
  existsSync(stagingRootOf(stateDir)) ? readdirSync(stagingRootOf(stateDir)) : []

test('attach fork (SQLite, tmpfs/rootfs primary): exec base64 stream into a private 0o700 state dir, bind-mounted', async t => {
  const engine = fakeEngine(t, TMPFS_SQLITE, await healthServer(t), { snapshot: sqliteImage() })
  const h = harness(t, engine, LIVE_SQLITE)
  const outcome = await h.router
    .portFor('run-stage', ORIGIN)
    .fork(AbortSignal.timeout(4_000), FRESH_STATE)
  assert.equal(outcome.kind, 'forked', JSON.stringify(outcome))
  if (outcome.kind !== 'forked') return
  const s0 = sqliteS0Of(h, '/data')
  const stagedFile = `/kovo-sqlite-fork/${s0.name}`
  const stream = engine.calls.find(a => a[0] === 'exec' && a[2] === 'base64')
  assert.deepEqual(stream, ['exec', PRIMARY_ID, 'base64', '--', s0.file])
  assertSandboxRuleArgv(stream, 'lab')
  assert.ok(!engine.calls.some(a => a[0] === 'cp'), 'never docker cp')

  const dir = stagedDirOf(h.stateDir, outcome.fork.forkId)
  assert.equal(statSync(join(dir, '..')).mode & 0o777, 0o700, 'private staging parent')
  assert.ok(dir.startsWith(h.stateDir), 'staged under the supervisor state dir')
  assert.deepEqual(readFileSync(join(dir, s0.name)), sqliteImage())

  const run = engine.calls.find(a => a[0] === 'run')
  assert.ok(run)
  assertHardened(run)
  assert.ok(run.includes(`type=bind,source=${dir},target=/kovo-sqlite-fork`))
  assert.ok(run.includes(`DATABASE_URL=file:${stagedFile}`))
  assert.ok(!run.includes('DATABASE_URL=file:/data/app.db'), 'the live file is never named')
  assert.deepEqual(databasesOf(outcome.fork).connections, [
    { engine: 'sqlite', container: outcome.fork.containerName, file: stagedFile },
  ])

  await outcome.fork.dispose()
  assert.ok(!existsSync(dir), 'dispose() removes the staged snapshot')
  assert.deepEqual(stagedDirs(h.stateDir), [s0.name], 'S_0 stays for the next fork')
  await h.router.disposeRun('run-stage')
  assertUniverseReleased(h)
})

test('attach fork (SQLite staged): disposeRun and a failed launch remove the staging dir', async t => {
  const port = await healthServer(t)
  const ok = fakeEngine(t, TMPFS_SQLITE, port, { snapshot: sqliteImage() })
  const h1 = harness(t, ok, LIVE_SQLITE)
  const forked = await h1.router
    .portFor('run-d', ORIGIN)
    .fork(AbortSignal.timeout(4_000), FRESH_STATE)
  assert.equal(forked.kind, 'forked')
  if (forked.kind !== 'forked') return
  const { name } = sqliteS0Of(h1, '/data')
  const dirs = [forked.fork.forkId, name].sort()
  assert.deepEqual(stagedDirs(h1.stateDir).sort(), dirs, 'the mounted dir and the S_0 file')
  await h1.router.disposeRun('run-d')
  assert.deepEqual(stagedDirs(h1.stateDir), [], 'disposeRun removes the staged snapshot')

  const failing = fakeEngine(t, TMPFS_SQLITE, port, { snapshot: sqliteImage(), failRun: true })
  const h2 = harness(t, failing, LIVE_SQLITE)
  await assert.rejects(
    h2.router.portFor('run-f', ORIGIN).fork(AbortSignal.timeout(4_000), FRESH_STATE),
    /run failed/,
  )
  assert.ok(
    failing.calls.some(a => a[0] === 'exec' && a[2] === 'base64'),
    'staged before run',
  )
  const kept = [sqliteS0Of(h2, '/data').name]
  assert.deepEqual(stagedDirs(h2.stateDir), kept, 'a failed launch removes its staged copy')
  assertRecordHoldsIngressOnly(h2, failing, 'run-f')
  await h2.router.disposeRun('run-f')
  assert.equal(readLabRunRecord(h2.stateDir, 'run-f'), null)
})

test('attach fork: SQLite of a sidecar forks beside the server DB, as a standing gap when the primary may dial it', async t => {
  const shape = { env: ['DATABASE_URL=postgres://app:pw@db:5432/appdb'], user: 'node', mounts: [] }
  const appPort = await healthServer(t)
  const sidecar = '5'.repeat(64)
  const conns: DbConnection[] = [
    LIVE_PG,
    { engine: 'sqlite', container: sidecar, file: '/state/s.db' },
  ]
  const unobserved = {
    ...{ permanence: 'standing', reason: 'sibling_private_sqlite_unobserved' },
    detail: `sqlite@${sidecar.slice(0, 12)}: /state/s.db`,
  }
  for (const [mode, kind, gaps] of [
    ['bridge', 'forked', []],
    ['app-a_backend', 'forked', [unobserved]],
    [`container:${PRIMARY_ID}`, 'unavailable', []],
  ] as const) {
    const base = fakeEngine(t, { ...shape, networks: ['app-a_backend'] }, appPort)
    const docker: typeof base.docker = async (args, signal, role) => {
      if (args[0] !== 'inspect' || args[4] !== '{{json .}}') return base.docker(args, signal, role)
      if (args.at(-1) === sidecar)
        return JSON.stringify({
          Id: sidecar,
          Name: '/sidecar-a',
          HostConfig: { NetworkMode: mode },
          NetworkSettings: { Networks: mode.startsWith('container:') ? {} : { [mode]: {} } },
        })
      const doc = JSON.parse(await base.docker(args, signal, role))
      return JSON.stringify({ ...doc, HostConfig: { NetworkMode: 'app-a_backend' } })
    }
    const h = harness(t, { ...base, docker }, conns)
    const run = h.router.portFor('run-attach-sidecar', ORIGIN)
    const outcome = await run.fork(AbortSignal.timeout(4_000), FRESH_STATE)
    assert.equal(outcome.kind, kind, JSON.stringify(outcome))
    if (outcome.kind === 'forked') assert.deepEqual(databasesOf(outcome.fork).gaps, gaps, mode)
    assert.equal(base.pg.clones.length, kind === 'forked' ? 1 : 0)
    await h.router.disposeRun('run-attach-sidecar')
  }
})

test('attach fork (SQLite staged) fails closed: truncated stream, foreign container, unrewritable env', async t => {
  const port = await healthServer(t)
  const truncated = fakeEngine(t, TMPFS_SQLITE, port, { snapshot: sqliteImage().subarray(0, 600) })
  const h1 = harness(t, truncated, LIVE_SQLITE)
  await assert.rejects(
    h1.router.portFor('run-t', ORIGIN).fork(AbortSignal.timeout(2_000), FRESH_STATE),
    /truncated/,
  )
  assert.ok(!truncated.calls.some(a => a[0] === 'run'), 'a truncated snapshot never launches')
  assert.deepEqual(stagedDirs(h1.stateDir), [])

  // A SQLite file inside another container is never streamed: still `sqlite_tmpfs_unshareable`.
  const foreignLive: DbConnection = { ...LIVE_SQLITE, container: DB_ID }
  const foreign = fakeEngine(t, TMPFS_SQLITE, port, { snapshot: sqliteImage() })
  const h2 = harness(t, foreign, foreignLive)
  assert.deepEqual(
    await h2.router.portFor('run-x', ORIGIN).fork(AbortSignal.timeout(2_000), FRESH_STATE),
    {
      kind: 'unavailable',
      reason: 'sqlite_tmpfs_unshareable',
    },
  )
  assert.ok(!foreign.calls.some(a => a[0] === 'exec' && a[2] === 'base64'))

  // No env value names the live file AND a primary mount shares its dir: `db_env_unrewritable` before any stream.
  const unnamed = fakeEngine(
    t,
    { ...TMPFS_SQLITE, env: ['NODE_ENV=production'], mounts: [SHARED_DATA_BIND] },
    port,
    { snapshot: sqliteImage() },
  )
  const h3 = harness(t, unnamed, LIVE_SQLITE)
  assert.deepEqual(
    await h3.router.portFor('run-n', ORIGIN).fork(AbortSignal.timeout(2_000), FRESH_STATE),
    {
      kind: 'unavailable',
      reason: 'db_env_unrewritable',
    },
  )
  assert.ok(!unnamed.calls.some(a => a[0] === 'exec' && a[2] === 'base64'))
  assert.deepEqual(stagedDirs(h3.stateDir), [])
})

const SHARED_DATA_BIND = {
  Type: 'bind',
  Source: '/srv/checkout/data',
  Destination: '/data',
  RW: true,
}
const CODE_CONFIGURED_SQLITE: PrimaryShape = { ...TMPFS_SQLITE, env: ['NODE_ENV=production'] }

test('attach fork (SQLite, code-configured path): the staged file is bind-mounted at the exact live path', async t => {
  const engine = fakeEngine(t, CODE_CONFIGURED_SQLITE, await healthServer(t), {
    snapshot: sqliteImage(),
  })
  const h = harness(t, engine, LIVE_SQLITE)
  const outcome = await h.router
    .portFor('run-exact', ORIGIN)
    .fork(AbortSignal.timeout(4_000), FRESH_STATE)
  assert.equal(outcome.kind, 'forked', JSON.stringify(outcome))
  if (outcome.kind !== 'forked') return
  const run = engine.calls.find(a => a[0] === 'run')
  assert.ok(run)
  assertHardened(run)
  const s0 = sqliteS0Of(h, '/data')
  const hostFile = join(stagedDirOf(h.stateDir, outcome.fork.forkId), s0.name)
  assert.equal(statSync(hostFile).mode & 0o777, 0o666)
  assert.deepEqual(readFileSync(hostFile), sqliteImage())
  const mounts = run.flatMap((a, i) => (run[i - 1] === '--mount' ? [a] : []))
  assert.deepEqual(mounts, [`type=bind,source=${hostFile},target=${LIVE_SQLITE.file}`])
  assert.ok(run.includes('NODE_ENV=production'), 'the env rides verbatim')
  assert.deepEqual(databasesOf(outcome.fork).connections, [
    { engine: 'sqlite', container: outcome.fork.containerName, file: LIVE_SQLITE.file },
  ])
  await outcome.fork.dispose()
  assert.deepEqual(stagedDirs(h.stateDir), [s0.name], 'dispose() removes the staged file')
  await h.router.disposeRun('run-exact')
})

test('attach fork (SQLite, code-configured path) fails closed when any primary mount covers the live dir', async t => {
  const port = await healthServer(t)
  for (const mount of [
    SHARED_DATA_BIND,
    { ...SHARED_DATA_BIND, RW: false },
    { Type: 'bind', Source: '/srv/checkout', Destination: '/', RW: true },
    { Type: 'bind', Source: '/srv/checkout/app.db', Destination: '/data/app.db', RW: true },
  ]) {
    const engine = fakeEngine(t, { ...CODE_CONFIGURED_SQLITE, mounts: [mount] }, port, {
      snapshot: sqliteImage(),
    })
    const h = harness(t, engine, LIVE_SQLITE)
    assert.deepEqual(
      await h.router.portFor('run-shared', ORIGIN).fork(AbortSignal.timeout(2_000), FRESH_STATE),
      { kind: 'unavailable', reason: 'db_env_unrewritable' },
      JSON.stringify(mount),
    )
    assert.ok(!engine.calls.some(a => a[0] === 'run'), 'never launched beside the live file')
    assert.deepEqual(stagedDirs(h.stateDir), [])
    assert.deepEqual(h.ledger().frozen, [], 'a target no fork can be planned for is never frozen')
    await h.router.disposeRun('run-shared')
  }
})

const PG_SHAPE: PrimaryShape = {
  env: ['DATABASE_URL=postgres://app:pw@db:5432/appdb'],
  user: '1000:1000',
  mounts: [],
  networks: ['app-a_default'],
}
const OTHER_PG: DbConnection = { ...LIVE_PG, container: 'e'.repeat(64), database: 'analytics' }

test('attach fork (multi-DB Postgres): each server forks onto its own clone; a mixed stack stays ambiguous', async t => {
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
      reason: 'db_discovery_incomplete', // the server's container is no attested compose service
    },
  )
  assert.ok(!mixed.calls.some(a => a[0] === 'run'), 'an ambiguous stack never launches')
})
