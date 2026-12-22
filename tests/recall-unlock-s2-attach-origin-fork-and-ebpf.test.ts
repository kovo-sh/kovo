/**
 * RECALL-UNLOCK S2 (hermetic, < 5s, fake engine): `kovo.fork()` and host eBPF sensors on an ATTACHED target
 * (`--local-lab --origin <url>`), where the run booted no lab stack.
 *
 * - `LabAttachForkRouter` reads the fork template from the running primary (the container publishing the origin's
 *   port), forks SQLite (a per-fork clone of the primary's named volume, however deep the file sits in it) and
 *   Postgres (attached DB container, every reached sibling DB atomically; each server frozen whole into `S_0` and
 *   cloned onto the fork's own `--internal` bridge behind a one-way loopback-published ingress relay) universes, and
 *   launches each fork hardened: `--cap-drop ALL`, `no-new-privileges`, non-root numeric user, the compose network or
 *   its own bridge (never `host`), `--publish 127.0.0.1:0:<port>`, no `docker.sock`, admitted by
 *   `assertSandboxRuleArgv`.
 * - An unforkable engine is `engine_unforkable` (the engine never runs a container); teardown reaps the container
 *   through `ContainerSupervisor`, drops the DB fork and universe, and clears the write-ahead record.
 * - `LabRunner.forkPortFor(runId, attach scope)` rides the attach router (never `no_lab_target` for a resolvable
 *   origin); `bindExternalServices` binds the eBPF sensors to the attached origin's container id.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { ContainerSupervisor, LabRunner, readLabRunRecord } from '../src/server/lab-runner.ts'
import { recordOriginBootFacts } from '../src/server/boundary/transport/origin-recovery-probe.ts'
import type { DbConnection } from '../src/server/runtime/lab/db-plant.ts'
import {
  LabAttachForkRouter,
  labRunAttachScope,
} from '../src/server/runtime/lab/lab-attach-fork.ts'
import type { LabRunSensorContainers } from '../src/server/runtime/lab/lab-run-ext-services.ts'
import type { LabForkLiveDbDiscovery } from '../src/server/runtime/lab/lab-fork-universe-discovery.ts'
import type {
  LabUniverseForkHandle,
  LabUniverseMembers,
  LabUniversePort,
} from '../src/server/runtime/lab/lab-runner-types.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { flagValues, pgForkEngine } from './helpers/pg-fork-server-engine.ts'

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
const FORK_PG: DbConnection = { ...LIVE_PG, database: 'kovo_fork_00112233aabbccdd' }
const LIVE_SQLITE: DbConnection = { engine: 'sqlite', container: PRIMARY_ID, file: '/data/app.db' }
const FORK_SQLITE: DbConnection = {
  ...LIVE_SQLITE,
  file: '/data/kovo-fork-00112233aabbccdd.sqlite',
}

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
}

/** Every attached Postgres server container on the stack's network: its `db` / `db2` / `db3` services. */
const PG_SERVER_ALIASES: Readonly<Record<string, string>> = {
  [DB_ID]: 'db',
  ['e'.repeat(64)]: 'db2',
  ['f'.repeat(64)]: 'db3',
}

/** A fake engine serving the attach resolver, the primary inspect, `run`, the fork's port inspect and `rm`. */
function fakeEngine(primary: PrimaryShape, forkHostPort: number, opts: EngineOptions = {}) {
  const calls: string[][] = []
  const pg = pgForkEngine({
    network: primary.networks.length === 1 ? primary.networks[0]! : 'app-a_backend',
    servers: Object.entries(PG_SERVER_ALIASES).map(([container, alias]) => ({
      container,
      aliases: [alias],
    })),
  })
  const docker: DockerRunner = async args => {
    calls.push([...args])
    const answered = pg.answer(args)
    if (answered !== undefined) return answered
    const [verb] = args
    if (verb === 'exec' && args[2] === 'base64') {
      const b64 = (opts.snapshot ?? Buffer.alloc(0)).toString('base64')
      return `${b64.match(/.{1,76}/g)?.join('\n') ?? ''}\n`
    }
    if (verb === 'run' && opts.failRun) throw new Error('engine: run failed')
    if (verb === 'ps') return `${PRIMARY_ID}\n${DB_ID}\n`
    if (verb === 'inspect' && args[2]?.startsWith('[{{json .Id}}')) {
      const ports = { '3000/tcp': [{ HostIp: '127.0.0.1', HostPort: '18080' }] }
      const labels = { 'com.docker.compose.project': 'app-a' }
      return [
        JSON.stringify([PRIMARY_ID, ports, labels]),
        JSON.stringify([DB_ID, { '5432/tcp': null }, labels]),
      ].join('\n')
    }
    if (verb === 'inspect' && args[2] === '{{json .}}') {
      return JSON.stringify({
        Id: PRIMARY_ID,
        Name: '/app-a-web-1',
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
    if (verb === 'inspect' && args[2] === '{{json .NetworkSettings.Ports}}')
      return JSON.stringify({
        '3000/tcp': [{ HostIp: '127.0.0.1', HostPort: String(forkHostPort) }],
      })
    if (verb === 'inspect' && args[2] === '{{json .NetworkSettings.Networks}}')
      return JSON.stringify({ 'app-a_backend': {} })
    if (verb === 'exec' && args.at(-1) === '-u') return '0\n'
    if (verb === 'exec' && args.at(-1) === '-g') return '0\n'
    if (verb === 'run') return `${'d'.repeat(64)}\n`
    return ''
  }
  return { calls, docker, pg }
}

function fakeUniverse(
  fork: DbConnection | LabUniverseMembers,
  start: 'warm' | 'engine_unforkable' = 'warm',
): {
  port: Pick<LabUniversePort, 'start' | 'checkout' | 'disposeRun'>
  drops: string[]
  disposedRuns: string[]
  started: (readonly DbConnection[])[]
} {
  const drops: string[] = []
  const disposedRuns: string[] = []
  const started: (readonly DbConnection[])[] = []
  const connections: LabUniverseMembers = 'engine' in fork ? [fork] : fork
  const backend = connections[0].engine === 'sqlite' ? 'sqlite_tmpfs' : 'postgres_template'
  const handle: LabUniverseForkHandle = {
    forkId: 'fork-00112233aabbccdd',
    backend,
    connections,
    dispose: async () => {
      drops.push(handle.forkId)
    },
  }
  return {
    drops,
    disposedRuns,
    started,
    port: {
      start: async (_runId, live) => {
        started.push(live)
        return start === 'warm'
          ? { kind: 'warm', backend, standby: 1 }
          : { kind: 'unsupported', reason: 'engine_unforkable' }
      },
      checkout: () => ({ kind: 'forked', handle, checkoutMs: 0, backend }),
      disposeRun: async runId => {
        disposedRuns.push(runId)
      },
    },
  }
}

function harness(
  t: TestContext,
  engine: ReturnType<typeof fakeEngine>,
  live: DbConnection | readonly DbConnection[] | LabForkLiveDbDiscovery,
  universe: ReturnType<typeof fakeUniverse>,
) {
  const stateDir = mkdtempSync(join(tmpdir(), 'ks2-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const supervisor = new ContainerSupervisor({
    docker: engine.docker,
    stateDir,
    ownerPid: process.pid,
  })
  const router = new LabAttachForkRouter({
    exec: { run: (argv, signal) => engine.docker([...argv], signal) },
    discover: async () =>
      Array.isArray(live)
        ? { kind: 'discovered', conns: live }
        : 'kind' in live
          ? live
          : { kind: 'discovered', conns: [live as DbConnection] },
    supervisor,
    universe: universe.port,
    healthTimeoutMs: 3_000,
    relayImage: { kind: 'lab_proxy_default' },
  })
  return { router, stateDir }
}

/** `published`: the fork publishes its own loopback port; `isolated`: only its bridge (its relay publishes). */
function assertHardened(
  run: readonly string[],
  ingress: 'published' | 'isolated' = 'published',
): void {
  assertSandboxRuleArgv(run, 'lab')
  const at = (flag: string): string | undefined => run[run.indexOf(flag) + 1]
  assert.equal(at('--cap-drop'), 'ALL')
  assert.equal(at('--security-opt'), 'no-new-privileges:true')
  if (ingress === 'published') assert.match(at('--publish') ?? '', /^127\.0\.0\.1:0:3000$/)
  else assert.ok(!run.includes('--publish'), 'an isolated fork publishes nothing itself')
  assert.ok(!run.includes('--add-host'))
  assert.notEqual(at('--network'), 'host')
  assert.ok(!run.some(a => a.includes('docker.sock')), 'no docker.sock mount')
  assert.ok(!run.includes('--network=host'))
  assert.ok(run.includes('dev.kovo.role=fork'))
  assert.ok(!run.some(a => a.startsWith('com.docker.compose')), 'no compose labels')
}

test('attach fork (Postgres): hardened loopback-published fork against the forked DB, torn down via supervisor', async t => {
  const engine = fakeEngine(
    {
      env: ['DATABASE_URL=postgres://app:pw@db:5432/appdb', 'NODE_ENV=production'],
      user: 'node',
      mounts: [{ Type: 'bind', Source: '/srv/checkout/app-a', Destination: '/srv/app', RW: true }],
      networks: ['app-a_frontend', 'app-a_backend'],
    },
    await healthServer(t),
  )
  const universe = fakeUniverse(FORK_PG)
  const h = harness(t, engine, LIVE_PG, universe)
  const outcome = await h.router.portFor('run-attach-pg', ORIGIN).fork(AbortSignal.timeout(4_000))
  assert.equal(outcome.kind, 'forked', JSON.stringify(outcome))
  if (outcome.kind !== 'forked') return
  const { fork } = outcome
  assert.match(fork.origin, /^http:\/\/127\.0\.0\.1:\d+$/)
  const run = forkRunOf(engine.calls)
  assert.ok(run)
  assertHardened(run, 'isolated')
  // A root primary (`id -u` = 0) forks as the unprivileged lab user, ONLY on its own `--internal` bridge.
  assert.equal(run[run.indexOf('--user') + 1], '65534:65534')
  const [forkNet] = engine.pg.networks
  assert.ok(forkNet && engine.pg.networks.length === 1)
  assert.deepEqual(flagValues(run, '--network'), [forkNet])
  // The env rides verbatim: `db` resolves on the bridge to the fork's own clone of the live server.
  assert.ok(run.includes('DATABASE_URL=postgres://app:pw@db:5432/appdb'))
  const [clone] = engine.pg.clones
  assert.ok(clone && engine.pg.clones.length === 1)
  assertSandboxRuleArgv(clone, 'lab')
  assert.deepEqual(flagValues(clone, '--network'), [forkNet])
  assert.ok(flagValues(clone, '--network-alias').includes('db'), 'the clone answers the live alias')
  const cloneName = clone[clone.indexOf('--name') + 1]!
  assert.deepEqual(fork.connections, [{ ...LIVE_PG, container: cloneName }])
  // The relay joins the stack network (the one shared with the DB), publishes the loopback port, then the bridge.
  const [relay] = engine.pg.relays
  assert.ok(relay && engine.pg.relays.length === 1)
  assertSandboxRuleArgv(relay, 'relay')
  assert.deepEqual(flagValues(relay, '--network'), ['app-a_backend'])
  assert.deepEqual(flagValues(relay, '--publish'), ['127.0.0.1:0:3000'])
  const relayName = relay[relay.indexOf('--name') + 1]!
  assert.deepEqual(engine.pg.connects, [['network', 'connect', forkNet, relayName]])
  assert.deepEqual(run.slice(-3), [`sha256:${'c'.repeat(64)}`, 'node', 'server.js'])
  const named = readLabRunRecord(h.stateDir, 'run-attach-pg')?.containerNames ?? []
  for (const name of [fork.containerName, cloneName, relayName])
    assert.ok(named.includes(name), `${name} is named write-ahead`)
  assert.equal(
    readLabRunRecord(h.stateDir, 'run-attach-pg')?.networkName,
    '',
    'the operator network is never owned',
  )

  await h.router.disposeRun('run-attach-pg')
  for (const name of [fork.containerName, cloneName, relayName])
    assert.ok(
      engine.calls.some(a => a[0] === 'container' && a[1] === 'rm' && a.includes(name)),
      `${name} is reaped through ContainerSupervisor`,
    )
  assert.deepEqual(engine.pg.removedNetworks, [forkNet])
  assert.deepEqual([...engine.pg.removedVolumes].sort(), [...engine.pg.volumes].sort())
  assert.equal(readLabRunRecord(h.stateDir, 'run-attach-pg'), null)
  assert.deepEqual(universe.drops, ['fork-00112233aabbccdd'])
  assert.deepEqual(universe.disposedRuns, ['run-attach-pg'])
})

test('attach fork (Postgres) fails closed on a primary sharing a socket dir or mount source with the live server', async t => {
  for (const mount of [
    { Type: 'volume', Name: 'app-a_pgsock', Destination: '/var/run/postgresql', RW: true },
    { Type: 'volume', Name: `${DB_ID}-data`, Destination: '/srv/pg', RW: false },
  ]) {
    const env = ['DATABASE_URL=postgres://app:pw@db:5432/appdb']
    const engine = fakeEngine({ env, user: 'node', mounts: [mount], networks: ['n'] }, 1)
    const universe = fakeUniverse(FORK_PG)
    const h = harness(t, engine, LIVE_PG, universe)
    assert.deepEqual(await h.router.portFor('run-sock', ORIGIN).fork(AbortSignal.timeout(2_000)), {
      kind: 'unavailable',
      reason: 'db_env_unrewritable',
    })
    assert.equal(forkRunOf(engine.calls), undefined, 'nothing launched')
    assert.deepEqual(engine.pg.networks, [], 'no fork bridge')
    assert.deepEqual(universe.drops, ['fork-00112233aabbccdd'])
    await h.router.disposeRun('run-sock')
    assert.deepEqual(engine.pg.removedVolumes, engine.pg.volumes, 'the run S_0 is removed')
    assert.equal(readLabRunRecord(h.stateDir, 'run-sock'), null)
  }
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
    {
      env: ['DATABASE_URL=postgres://app:pw@db:5432/appdb'],
      user: 'node',
      mounts: [],
      networks: ['n'],
    },
    port,
  )
  const universe = fakeUniverse(FORK_PG)
  const h = harness(t, engine, LIVE_PG, universe)
  const outcome = await h.router.portFor('run-health-path', ORIGIN).fork(AbortSignal.timeout(4_000))
  assert.equal(outcome.kind, 'forked', JSON.stringify(outcome))
  assert.deepEqual(probed, ['/readyz'])
  await h.router.disposeRun('run-health-path')
})

const REPORTS_PG: DbConnection = { ...LIVE_PG, database: 'reports' }
const FORK_REPORTS: DbConnection = { ...LIVE_PG, database: 'kovo_fork_reports_00112233' }
const SIBLING_ENV = [
  'DATABASE_URL=postgres://app:pw@db:5432/appdb',
  'REPORTS_URL=postgres://app:pw@db:5432/reports',
]

test('attach fork (Postgres sibling cluster): every sibling forks atomically onto one server clone, env verbatim', async t => {
  const engine = fakeEngine(
    {
      env: SIBLING_ENV,
      user: 'node',
      mounts: [],
      networks: ['app-a_frontend', 'app-a_backend'],
    },
    await healthServer(t),
  )
  const universe = fakeUniverse([FORK_PG, FORK_REPORTS])
  const h = harness(t, engine, [LIVE_PG, REPORTS_PG], universe)
  const outcome = await h.router
    .portFor('run-attach-multi', ORIGIN)
    .fork(AbortSignal.timeout(4_000))
  assert.equal(outcome.kind, 'forked', JSON.stringify(outcome))
  if (outcome.kind !== 'forked') return
  assert.deepEqual(universe.started, [[LIVE_PG, REPORTS_PG]], 'one universe over the whole tuple')
  const cloneName = engine.pg.clones[0]?.[engine.pg.clones[0].indexOf('--name') + 1]
  assert.equal(engine.pg.clones.length, 1, 'one clone for the one server holds both siblings')
  assert.equal(engine.pg.dumps.length, 1)
  assert.deepEqual(outcome.fork.connections, [
    { ...LIVE_PG, container: cloneName },
    { ...REPORTS_PG, container: cloneName },
  ])
  const run = forkRunOf(engine.calls)
  assert.ok(run)
  assertHardened(run, 'isolated')
  // The relay sits on the one network the primary shares with the (single) DB server.
  assert.deepEqual(flagValues(engine.pg.relays[0] ?? [], '--network'), ['app-a_backend'])
  for (const entry of SIBLING_ENV) assert.ok(run.includes(entry), `${entry} rides verbatim`)
  await h.router.disposeRun('run-attach-multi')
  assert.deepEqual(universe.drops, ['fork-00112233aabbccdd'])
})

test('attach fork (Postgres sibling cluster) fails closed: a sibling listing gap or a short fork tuple', async t => {
  const port = await healthServer(t)
  const gapped = fakeEngine({ env: SIBLING_ENV, user: 'node', mounts: [], networks: ['n'] }, port)
  const u1 = fakeUniverse([FORK_PG, FORK_REPORTS])
  const h1 = harness(t, gapped, { kind: 'gaps', gaps: [`${DB_ID}: permission denied`] }, u1)
  assert.deepEqual(await h1.router.portFor('run-gap', ORIGIN).fork(AbortSignal.timeout(2_000)), {
    kind: 'unavailable',
    reason: 'db_sibling_discovery_gap',
  })
  assert.deepEqual(u1.started, [], 'no universe starts over an unattested DB set')
  assert.ok(!gapped.calls.some(a => a[0] === 'run'), 'no fork launched, no server dumped')

  // A fork tuple that does not pair index-for-index with the live tuple is never launched.
  const short = fakeEngine({ env: SIBLING_ENV, user: 'node', mounts: [], networks: ['n'] }, port)
  const u2 = fakeUniverse(FORK_PG)
  const h2 = harness(t, short, [LIVE_PG, REPORTS_PG], u2)
  assert.deepEqual(await h2.router.portFor('run-short', ORIGIN).fork(AbortSignal.timeout(2_000)), {
    kind: 'unavailable',
    reason: 'db_env_unrewritable',
  })
  assert.equal(forkRunOf(short.calls), undefined, 'no fork launched')
  assert.deepEqual(short.pg.networks, [], 'no fork bridge')
  assert.deepEqual(u2.drops, ['fork-00112233aabbccdd'], 'the DB fork is dropped')
  await h1.router.disposeRun('run-gap')
  await h2.router.disposeRun('run-short')
})

const forkRunOf = (calls: readonly string[][]): string[] | undefined =>
  calls.find(argv => argv[0] === 'run' && argv[1] === '--detach')
const mountsOf = (argv: readonly string[]): string[] =>
  argv.flatMap((a, i) => (argv[i - 1] === '--mount' ? [a] : []))
const helperOf = (calls: readonly string[][], entrypoint: string): string[] | undefined =>
  calls.find(a => a[0] === 'run' && a[a.indexOf('--entrypoint') + 1] === entrypoint)

test('attach fork (SQLite, named volume): the fork mounts its own clone with S_0 over the live file', async t => {
  const engine = fakeEngine(
    {
      env: ['DATABASE_URL=file:/data/app.db'],
      user: '1000:1000',
      mounts: [{ Type: 'volume', Name: 'app-a_data', Destination: '/data', RW: true }],
      networks: ['app-a_default'],
    },
    await healthServer(t),
  )
  const universe = fakeUniverse(FORK_SQLITE)
  const h = harness(t, engine, LIVE_SQLITE, universe)
  const outcome = await h.router
    .portFor('run-attach-sqlite', ORIGIN)
    .fork(AbortSignal.timeout(4_000))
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
  assert.ok(!engine.calls.some(a => a[0] === 'exec'), 'a numeric Config.User needs no exec')
  await h.router.disposeAll()
  assert.equal(readLabRunRecord(h.stateDir, 'run-attach-sqlite'), null)
})

test('attach fork (SQLite nested in a named volume, code-configured): exact volume clone, cloned volume reaped', async t => {
  const live: DbConnection = {
    engine: 'sqlite',
    container: PRIMARY_ID,
    file: '/var/lib/app/sub/app.db',
  }
  const fork: DbConnection = { ...live, file: '/var/lib/app/sub/kovo-fork-00112233aabbccdd.sqlite' }
  const engine = fakeEngine(
    {
      env: ['NODE_ENV=production'],
      user: '1000:1000',
      mounts: [
        { Type: 'volume', Name: 'app-a_state', Destination: '/var/lib/app', RW: true },
        { Type: 'bind', Source: '/srv/checkout/app-a', Destination: '/srv/app', RW: false },
      ],
      networks: ['app-a_default'],
    },
    await healthServer(t),
  )
  const universe = fakeUniverse(fork)
  const h = harness(t, engine, live, universe)
  const outcome = await h.router.portFor('run-nested', ORIGIN).fork(AbortSignal.timeout(4_000))
  assert.equal(outcome.kind, 'forked', JSON.stringify(outcome))
  if (outcome.kind !== 'forked') return
  const create = engine.calls.find(a => a[0] === 'volume' && a[1] === 'create')
  assert.ok(create)
  const cloneName = create.at(-1)!
  assert.ok(create.includes('dev.kovo.role=fork') && create.includes('dev.kovo.run=run-nested'))
  assert.ok(
    readLabRunRecord(h.stateDir, 'run-nested')?.volumes.includes(cloneName),
    'the clone is named write-ahead',
  )
  // The clone copies the live volume read-only, rooted at the volume target (not the file's own dir).
  const cp = helperOf(engine.calls, 'cp')
  assert.ok(cp)
  assertSandboxRuleArgv(cp, 'lab')
  assert.deepEqual(mountsOf(cp), [
    'type=volume,source=app-a_state,target=/kovo-baseline,readonly',
    `type=volume,source=${cloneName},target=/var/lib/app`,
  ])
  assert.equal(cp[cp.indexOf('--network') + 1], 'none')
  const rm = helperOf(engine.calls, 'rm')
  const mv = helperOf(engine.calls, 'mv')
  assert.deepEqual(rm?.slice(-4), [
    '--',
    `${live.file}-wal`,
    `${live.file}-shm`,
    `${live.file}-journal`,
  ])
  assert.deepEqual(mv?.slice(-3), ['--', fork.file, live.file])
  assert.ok(mountsOf(mv ?? []).every(m => m.startsWith(`type=volume,source=${cloneName},`)))

  const run = forkRunOf(engine.calls)
  assert.ok(run)
  assertHardened(run)
  assert.deepEqual(mountsOf(run), [
    `type=volume,source=${cloneName},target=/var/lib/app`,
    'type=bind,source=/srv/checkout/app-a,target=/srv/app,readonly',
  ])
  assert.ok(!run.some(a => a.includes('app-a_state')), 'the live data volume is never mounted')
  assert.deepEqual(
    run.filter((_, i) => run[i - 1] === '--env'),
    ['NODE_ENV=production'],
    'zero env keys rewritten: the env rides verbatim',
  )
  assert.deepEqual(outcome.fork.connections, [fork])

  await outcome.fork.dispose()
  const reap = engine.calls.findIndex(a => a[0] === 'container' && a[1] === 'rm')
  const drop = engine.calls.findIndex(
    a => a[0] === 'volume' && a[1] === 'rm' && a.includes(cloneName),
  )
  assert.ok(reap >= 0 && drop > reap, 'the container is reaped before its cloned volume is removed')
  assert.equal(readLabRunRecord(h.stateDir, 'run-nested'), null, 'the record is cleared')
  assert.deepEqual(universe.drops, ['fork-00112233aabbccdd'])
  await h.router.disposeRun('run-nested')
})

test('attach fork (SQLite named volume) fails closed: a more specific bind shadows the volume at the live dir', async t => {
  const engine = fakeEngine(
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
  const universe = fakeUniverse(FORK_SQLITE)
  const h = harness(t, engine, LIVE_SQLITE, universe)
  assert.deepEqual(await h.router.portFor('run-shadow', ORIGIN).fork(AbortSignal.timeout(2_000)), {
    kind: 'unavailable',
    reason: 'db_env_unrewritable',
  })
  assert.ok(!engine.calls.some(a => a[0] === 'volume'), 'no clone of a volume the file is not on')
  assert.ok(!engine.calls.some(a => a[0] === 'run'), 'never launched beside the live file')
})

test('attach fork fails closed: engine_unforkable, root-owned SQLite, and a primary docker.sock bind', async t => {
  const port = await healthServer(t)
  const pgShape = {
    env: ['DATABASE_URL=mysql://app:pw@db:3306/appdb'],
    user: '1000:1000',
    mounts: [],
    networks: ['app-a_default'],
  }
  const mysql: DbConnection = { ...LIVE_PG, engine: 'mysql' }
  const unforkable = fakeEngine(pgShape, port)
  const h1 = harness(t, unforkable, mysql, fakeUniverse(FORK_PG, 'engine_unforkable'))
  assert.deepEqual(await h1.router.portFor('run-u', ORIGIN).fork(AbortSignal.timeout(2_000)), {
    kind: 'unavailable',
    reason: 'engine_unforkable',
  })
  assert.ok(!unforkable.calls.some(a => a[0] === 'run'), 'no container for an unforkable engine')

  const rootSqlite = fakeEngine(
    { ...pgShape, user: '', env: ['DATABASE_URL=file:/data/app.db'] },
    port,
  )
  const h2 = harness(t, rootSqlite, LIVE_SQLITE, fakeUniverse(FORK_SQLITE))
  assert.deepEqual(await h2.router.portFor('run-r', ORIGIN).fork(AbortSignal.timeout(2_000)), {
    kind: 'unavailable',
    reason: 'sqlite_root_owned',
  })

  const sock = fakeEngine(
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
  const universe = fakeUniverse(FORK_PG)
  const h3 = harness(t, sock, LIVE_PG, universe)
  await assert.rejects(
    h3.router.portFor('run-s', ORIGIN).fork(AbortSignal.timeout(2_000)),
    /docker\.sock|bind/i,
  )
  assert.equal(forkRunOf(sock.calls), undefined, 'a docker.sock bind is refused before docker run')
  for (const clone of sock.pg.clones) {
    const name = clone[clone.indexOf('--name') + 1]!
    assert.ok(
      sock.calls.some(a => a[0] === 'container' && a[1] === 'rm' && a.includes(name)),
      'a started server clone is reaped with the failed launch',
    )
  }
  assert.deepEqual(sock.pg.removedNetworks, sock.pg.networks, 'its bridge is removed too')
  assert.deepEqual(universe.drops, ['fork-00112233aabbccdd'], 'the DB fork is dropped')
  assert.deepEqual(readLabRunRecord(h3.stateDir, 'run-s')?.containerNames, [])
  await h3.router.disposeRun('run-s')
  assert.equal(readLabRunRecord(h3.stateDir, 'run-s'), null, 'the run S_0 goes with the run')
})

test('sandbox rule admits only an ephemeral loopback --publish on run', () => {
  const base = [
    'run',
    '--detach',
    '--cap-drop',
    'ALL',
    '--security-opt',
    'no-new-privileges',
    '--user',
    '1000:1000',
  ]
  const run = (publish: string): string[] => [
    ...base,
    '--network',
    'n',
    '--publish',
    publish,
    'img',
  ]
  assertSandboxRuleArgv(run('127.0.0.1:0:3000'), 'lab')
  assertSandboxRuleArgv(run('127.0.0.1:0:3000/tcp'), 'lab')
  for (const bad of [
    '0.0.0.0:0:3000',
    '127.0.0.1:8080:3000',
    '3000',
    ':0:3000',
    '127.0.0.1:0:3000-3001',
    '127.0.0.1:0:3000/udp',
  ])
    assert.throws(() => assertSandboxRuleArgv(run(bad), 'lab'), /publish/, bad)
})

test('LabRunner: attach scope rides the attach fork router and binds eBPF sensors to the attached container', async t => {
  const stateDir = mkdtempSync(join(tmpdir(), 'ks2r-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const engine = fakeEngine(
    { env: [], user: '1000:1000', mounts: [], networks: ['app-a_default'] },
    1,
  )
  const runner = new LabRunner({ docker: engine.docker, stateDir })
  t.after(() => runner.stopAll())
  assert.deepEqual(labRunAttachScope(false, ORIGIN), { kind: 'attach_origin', origin: ORIGIN })
  assert.deepEqual(labRunAttachScope(true, ORIGIN), { kind: 'lab' })
  assert.deepEqual(labRunAttachScope(false, 'https://app.example.test'), { kind: 'lab' })

  assert.deepEqual(
    await runner.forkPortFor('run-a', { kind: 'lab' }).fork(AbortSignal.timeout(2_000)),
    {
      kind: 'unavailable',
      reason: 'no_lab_target',
    },
  )
  // The fake engine answers no compose DB listing: the attach path reached the live `attach_origin` DB discovery
  // (resolver + primary inspect ran), never the booted-lab `no_lab_target` refusal.
  await assert.rejects(
    runner.forkPortFor('run-a', labRunAttachScope(false, ORIGIN)).fork(AbortSignal.timeout(2_000)),
    /lab db discovery/,
  )
  assert.ok(
    engine.calls.some(a => a[0] === 'inspect' && a[2] === '{{json .}}' && a[3] === PRIMARY_ID),
  )
  await runner.disposeAttachForks('run-a')

  let sensed: LabRunSensorContainers | undefined
  const endpoint = { socketPath: '/nonexistent.sock', loopback: null }
  await runner.bindExternalServices(
    'run-a',
    {
      endpoints: { oidc: endpoint, smtp: endpoint, http: endpoint },
      canonical: [],
      planeCaptures: {} as never,
      attachSensors: async targets => {
        sensed = targets
      },
      close: async () => undefined,
    },
    labRunAttachScope(false, ORIGIN),
  )
  assert.deepEqual(sensed?.containers, [PRIMARY_ID])
})

const TMPFS_SQLITE: PrimaryShape = {
  env: ['DATABASE_URL=file:/data/app.db'],
  user: '1000:1000',
  mounts: [],
  networks: ['app-a_default'],
}
const STAGED_FILE = '/kovo-sqlite-fork/kovo-fork-00112233aabbccdd.sqlite'

const stagedDirOf = (stateDir: string): string =>
  join(stateDir, 'attach-sqlite-forks', 'fork-00112233aabbccdd')

test('attach fork (SQLite, tmpfs/rootfs primary): exec base64 stream into a private 0o700 state dir, bind-mounted', async t => {
  const engine = fakeEngine(TMPFS_SQLITE, await healthServer(t), { snapshot: sqliteImage() })
  const universe = fakeUniverse(FORK_SQLITE)
  const h = harness(t, engine, LIVE_SQLITE, universe)
  const outcome = await h.router.portFor('run-stage', ORIGIN).fork(AbortSignal.timeout(4_000))
  assert.equal(outcome.kind, 'forked', JSON.stringify(outcome))
  if (outcome.kind !== 'forked') return
  const stream = engine.calls.find(a => a[0] === 'exec' && a[2] === 'base64')
  assert.deepEqual(stream, ['exec', PRIMARY_ID, 'base64', '--', FORK_SQLITE.file])
  assertSandboxRuleArgv(stream, 'lab')
  assert.ok(!engine.calls.some(a => a[0] === 'cp'), 'never docker cp')

  const dir = stagedDirOf(h.stateDir)
  assert.equal(statSync(join(dir, '..')).mode & 0o777, 0o700, 'private staging parent')
  assert.ok(dir.startsWith(h.stateDir), 'staged under the supervisor state dir')
  assert.deepEqual(readFileSync(join(dir, 'kovo-fork-00112233aabbccdd.sqlite')), sqliteImage())

  const run = engine.calls.find(a => a[0] === 'run')
  assert.ok(run)
  assertHardened(run)
  assert.ok(run.includes(`type=bind,source=${dir},target=/kovo-sqlite-fork`))
  assert.ok(run.includes(`DATABASE_URL=file:${STAGED_FILE}`))
  assert.ok(!run.includes('DATABASE_URL=file:/data/app.db'), 'the live file is never named')
  assert.deepEqual(outcome.fork.connections, [
    { engine: 'sqlite', container: outcome.fork.containerName, file: STAGED_FILE },
  ])

  await outcome.fork.dispose()
  assert.ok(!existsSync(dir), 'dispose() removes the staged snapshot')
  assert.deepEqual(universe.drops, ['fork-00112233aabbccdd'])
  await h.router.disposeRun('run-stage')
})

test('attach fork (SQLite staged): disposeRun and a failed launch remove the staging dir', async t => {
  const port = await healthServer(t)
  const ok = fakeEngine(TMPFS_SQLITE, port, { snapshot: sqliteImage() })
  const h1 = harness(t, ok, LIVE_SQLITE, fakeUniverse(FORK_SQLITE))
  const forked = await h1.router.portFor('run-d', ORIGIN).fork(AbortSignal.timeout(4_000))
  assert.equal(forked.kind, 'forked')
  assert.ok(existsSync(stagedDirOf(h1.stateDir)))
  await h1.router.disposeRun('run-d')
  assert.ok(!existsSync(stagedDirOf(h1.stateDir)), 'disposeRun removes the staged snapshot')

  const failing = fakeEngine(TMPFS_SQLITE, port, { snapshot: sqliteImage(), failRun: true })
  const universe = fakeUniverse(FORK_SQLITE)
  const h2 = harness(t, failing, LIVE_SQLITE, universe)
  await assert.rejects(
    h2.router.portFor('run-f', ORIGIN).fork(AbortSignal.timeout(4_000)),
    /run failed/,
  )
  assert.ok(
    failing.calls.some(a => a[0] === 'exec' && a[2] === 'base64'),
    'staged before run',
  )
  assert.ok(!existsSync(stagedDirOf(h2.stateDir)), 'a failed launch removes the staged snapshot')
  assert.deepEqual(universe.drops, ['fork-00112233aabbccdd'])
  assert.equal(readLabRunRecord(h2.stateDir, 'run-f'), null)
})

test('attach fork (SQLite staged) fails closed: truncated stream, foreign container, unrewritable env', async t => {
  const port = await healthServer(t)
  const truncated = fakeEngine(TMPFS_SQLITE, port, { snapshot: sqliteImage().subarray(0, 600) })
  const h1 = harness(t, truncated, LIVE_SQLITE, fakeUniverse(FORK_SQLITE))
  await assert.rejects(
    h1.router.portFor('run-t', ORIGIN).fork(AbortSignal.timeout(2_000)),
    /truncated/,
  )
  assert.ok(!truncated.calls.some(a => a[0] === 'run'), 'a truncated snapshot never launches')
  assert.ok(!existsSync(stagedDirOf(h1.stateDir)))

  // A SQLite file inside another container is never streamed: still `sqlite_tmpfs_unshareable`.
  const foreignLive: DbConnection = { ...LIVE_SQLITE, container: DB_ID }
  const foreign = fakeEngine(TMPFS_SQLITE, port, { snapshot: sqliteImage() })
  const h2 = harness(t, foreign, foreignLive, fakeUniverse({ ...FORK_SQLITE, container: DB_ID }))
  assert.deepEqual(await h2.router.portFor('run-x', ORIGIN).fork(AbortSignal.timeout(2_000)), {
    kind: 'unavailable',
    reason: 'sqlite_tmpfs_unshareable',
  })
  assert.ok(!foreign.calls.some(a => a[0] === 'exec' && a[2] === 'base64'))

  // No env value names the live file AND a primary mount shares its dir: `db_env_unrewritable` before any stream.
  const unnamed = fakeEngine(
    { ...TMPFS_SQLITE, env: ['NODE_ENV=production'], mounts: [SHARED_DATA_BIND] },
    port,
    { snapshot: sqliteImage() },
  )
  const h3 = harness(t, unnamed, LIVE_SQLITE, fakeUniverse(FORK_SQLITE))
  assert.deepEqual(await h3.router.portFor('run-n', ORIGIN).fork(AbortSignal.timeout(2_000)), {
    kind: 'unavailable',
    reason: 'db_env_unrewritable',
  })
  assert.ok(!unnamed.calls.some(a => a[0] === 'exec' && a[2] === 'base64'))
  assert.ok(!existsSync(stagedDirOf(h3.stateDir)))
})

const SHARED_DATA_BIND = {
  Type: 'bind',
  Source: '/srv/checkout/data',
  Destination: '/data',
  RW: true,
}
const CODE_CONFIGURED_SQLITE: PrimaryShape = { ...TMPFS_SQLITE, env: ['NODE_ENV=production'] }

test('attach fork (SQLite, code-configured path): the staged file is bind-mounted at the exact live path', async t => {
  const engine = fakeEngine(CODE_CONFIGURED_SQLITE, await healthServer(t), {
    snapshot: sqliteImage(),
  })
  const universe = fakeUniverse(FORK_SQLITE)
  const h = harness(t, engine, LIVE_SQLITE, universe)
  const outcome = await h.router.portFor('run-exact', ORIGIN).fork(AbortSignal.timeout(4_000))
  assert.equal(outcome.kind, 'forked', JSON.stringify(outcome))
  if (outcome.kind !== 'forked') return
  const run = engine.calls.find(a => a[0] === 'run')
  assert.ok(run)
  assertHardened(run)
  const hostFile = join(stagedDirOf(h.stateDir), 'kovo-fork-00112233aabbccdd.sqlite')
  assert.equal(statSync(hostFile).mode & 0o777, 0o666)
  assert.deepEqual(readFileSync(hostFile), sqliteImage())
  const mounts = run.flatMap((a, i) => (run[i - 1] === '--mount' ? [a] : []))
  assert.deepEqual(mounts, [`type=bind,source=${hostFile},target=${LIVE_SQLITE.file}`])
  assert.ok(run.includes('NODE_ENV=production'), 'the env rides verbatim')
  assert.deepEqual(outcome.fork.connections, [
    { engine: 'sqlite', container: outcome.fork.containerName, file: LIVE_SQLITE.file },
  ])
  await outcome.fork.dispose()
  assert.ok(!existsSync(stagedDirOf(h.stateDir)), 'dispose() removes the staged file')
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
    const engine = fakeEngine({ ...CODE_CONFIGURED_SQLITE, mounts: [mount] }, port, {
      snapshot: sqliteImage(),
    })
    const universe = fakeUniverse(FORK_SQLITE)
    const h = harness(t, engine, LIVE_SQLITE, universe)
    assert.deepEqual(
      await h.router.portFor('run-shared', ORIGIN).fork(AbortSignal.timeout(2_000)),
      { kind: 'unavailable', reason: 'db_env_unrewritable' },
      JSON.stringify(mount),
    )
    assert.ok(!engine.calls.some(a => a[0] === 'run'), 'never launched beside the live file')
    assert.ok(!existsSync(stagedDirOf(h.stateDir)))
    assert.deepEqual(universe.drops, ['fork-00112233aabbccdd'], 'the DB fork is dropped')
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
  const forkAnalytics: DbConnection = { ...OTHER_PG, database: 'kovo_fork_analytics_0011' }
  const one = fakeEngine(PG_SHAPE, port)
  const h1 = harness(t, one, [OTHER_PG, LIVE_PG], fakeUniverse([forkAnalytics, FORK_PG]))
  const forked = await h1.router.portFor('run-m1', ORIGIN).fork(AbortSignal.timeout(4_000))
  assert.equal(forked.kind, 'forked', JSON.stringify(forked))
  if (forked.kind !== 'forked') return
  const run = forkRunOf(one.calls)
  assert.ok(run?.includes('DATABASE_URL=postgres://app:pw@db:5432/appdb'), 'env verbatim')
  const aliases = one.pg.clones.map(argv => flagValues(argv, '--network-alias'))
  assert.ok(aliases[0]?.includes('db2') && !aliases[0].includes('db'), 'clone 1 answers db2 only')
  assert.ok(aliases[1]?.includes('db') && !aliases[1].includes('db2'), 'clone 2 answers db only')
  const [c1, c2] = one.pg.clones.map(argv => argv[argv.indexOf('--name') + 1])
  assert.deepEqual(forked.fork.connections, [
    { ...OTHER_PG, container: c1 },
    { ...LIVE_PG, container: c2 },
  ])
  await h1.router.disposeRun('run-m1')

  // Two servers sharing one database name: each server's own clone holds its own copy.
  const twin: DbConnection = { ...LIVE_PG, container: 'f'.repeat(64) }
  const forkTwin: DbConnection = { ...twin, database: 'kovo_fork_twin_0011' }
  const both = fakeEngine(PG_SHAPE, port)
  const h2 = harness(t, both, [LIVE_PG, twin], fakeUniverse([FORK_PG, forkTwin]))
  const forked2 = await h2.router.portFor('run-m2', ORIGIN).fork(AbortSignal.timeout(4_000))
  assert.equal(forked2.kind, 'forked', JSON.stringify(forked2))
  assert.equal(both.pg.clones.length, 2)
  assert.deepEqual(
    both.pg.dumps.map(argv => argv[argv.indexOf('pg_dumpall') - 1]),
    [DB_ID, twin.container],
  )
  await h2.router.disposeRun('run-m2')
  // A SQLite DB among several is reachable without any env value: ambiguous.
  const mixed = fakeEngine(PG_SHAPE, port)
  const h4 = harness(t, mixed, [LIVE_PG, LIVE_SQLITE], fakeUniverse(FORK_PG))
  assert.deepEqual(await h4.router.portFor('run-m4', ORIGIN).fork(AbortSignal.timeout(2_000)), {
    kind: 'unavailable',
    reason: 'db_connections_ambiguous',
  })
  assert.ok(!mixed.calls.some(a => a[0] === 'run'), 'an ambiguous stack never launches')
})
