/**
 * KOVO-NEXT-P5B-WIRE: live fork-universe routing and ext plane-capture plumbing (hermetic, < 5s, no Docker).
 *
 * - The REAL trusted proxy script (`LAB_PROXY_SCRIPT`, spawned on a scratch proxy dir) serves `fork.sock`: a host fork
 *   forwarder's `FORK <id>\n` preamble reaches only the host-written `fork-<id>.target` upstream (preamble stripped),
 *   an id with no target file is refused, and the live `target` file is never written.
 * - `rewriteForkDbEnv` keeps postgres env verbatim (one `{ liveDb -> forkDb }` wire-proxy map per live server),
 *   redirects named-volume sqlite env to the fork and fails closed (`db_env_unrewritable`, `sqlite_tmpfs_unshareable`)
 *   when redirection cannot be guaranteed.
 * - The fork primary argv passes `assertSandboxRuleArgv` (non-root, `--cap-drop ALL`, `no-new-privileges`,
 *   `--read-only`, no live alias, no published port, `dev.kovo.role=fork`, RFC1918 `--add-host` pins only).
 * - `LabForkRouter` launches a fork end to end over a scripted engine + stub `fork.sock`: a hardened per-fork wire proxy
 *   sidecar answers every name of the live server AND its `kovo-db-tap` front (`--add-host <alias>:<proxyIp>`), the env
 *   rides verbatim, teardown reaps fork + proxy, and an env carrying a live server / tap IPv4 is refused without any
 *   `docker run` (the DB fork dropped).
 * - `LabRunner.extPlaneCapturesFor` serves the bound binding's planes and is `unbound` before bind / after stop.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { connect } from 'node:net'
import type { Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { LAB_PROXY_SCRIPT } from '../src/server/lab-proxy.ts'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import {
  ContainerSupervisor,
  LabRunner,
  readLabRunRecord,
  writeLabRunRecord,
} from '../src/server/lab-runner.ts'
import {
  LabForkRouter,
  buildLabForkRunArgs,
  labForkTemplateOf,
  rewriteForkDbEnv,
} from '../src/server/runtime/lab/lab-fork-router.ts'
import type { LabForkTemplate } from '../src/server/runtime/lab/lab-fork-router.ts'
import type { LabContainerRunArgsInput } from '../src/server/runtime/lab/lab-proxy-container-args.ts'
import {
  LAB_FORK_SOCKET_FILE,
  createForkLoopbackForwarder,
  writeLabForkTarget,
} from '../src/server/runtime/lab/lab-proxy-relay.ts'
import type { LabExtPlaneCapturePort } from '../src/server/runtime/lab/lab-run-ext-services.ts'
import { LabRunWireSensors } from '../src/server/runtime/lab/lab-run-wire-sensors.ts'
import type {
  LabUniverseForkHandle,
  LabUniversePort,
} from '../src/server/runtime/lab/lab-runner-types.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { listenDisposableStream } from '../src/server/runtime/disposable-handles.ts'
import type { DisposableStreamListener } from '../src/server/runtime/disposable-handles.ts'
import { fromTest, spawnDisposable } from './helpers/disposable.ts'
import { pgWireEngine } from './helpers/pg-wire-proxy-engine.ts'

const LIVE_PG = {
  engine: 'postgres',
  container: 'kovo-lab-db-0011aabbcc',
  user: 'app',
  database: 'appdb',
  auth: { kind: 'container_local' },
} as const
const FORK_PG = { ...LIVE_PG, database: 'kovo_fork_00112233aabbccdd' } as const
const PRIMARY = { name: 'kovo-lab-app-aabbccdd00', id: 'a'.repeat(64) }

function scratchDir(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** A raw stream listener torn down after the test (TCP on loopback, or a Unix socket path). */
function listen(
  t: TestContext,
  onConnection: (socket: Socket) => void,
  at: { socketPath: string } | { host: '127.0.0.1' },
): Promise<DisposableStreamListener> {
  return listenDisposableStream(fromTest(t), onConnection, at)
}

function exchange(port: number, payload: string): Promise<string> {
  return new Promise(resolve => {
    let reply = ''
    const socket: Socket = connect({ host: '127.0.0.1', port }, () => socket.write(payload))
    socket.on('data', chunk => (reply += chunk.toString('utf8')))
    socket.on('error', () => resolve(reply))
    socket.on('close', () => resolve(reply))
  })
}

function runArgsInput(
  env: Record<string, string>,
  extra: Partial<LabContainerRunArgsInput> = {},
): LabContainerRunArgsInput {
  return {
    containerName: PRIMARY.name,
    networkName: 'kovo-lab-runfork-0011aabb',
    runId: 'run-fork-a',
    serviceName: 'app',
    imageName: 'kovo-lab-img-app-aabbccdd00:local',
    cmd: ['node', '/app/server.js'],
    internalPort: 8080,
    mountArgs: [],
    env,
    extraEnv: {},
    memoryLimit: '512m',
    cpus: '1.0',
    pidsLimit: 128,
    user: '10001:10001',
    readOnly: true,
    writableTmpfs: [],
    networkAliases: ['app', 'web'],
    extraLabels: { 'dev.kovo.owner-pid': '4242' },
    resolver: { kind: 'engine_internal', reason: 'sinkhole_not_bound' },
    networkIdentity: { kind: 'service_aliases' },
    ...extra,
  }
}

test('the real proxy fork.sock routes a FORK preamble only to its host-written fork target', async t => {
  const dir = scratchDir(t, 'kfp-')
  const received: string[] = []
  const upstream = await listen(
    t,
    socket => {
      socket.once('data', chunk => {
        received.push(chunk.toString('utf8'))
        socket.end('HTTP/1.0 200 OK\r\n\r\nfork-ok')
      })
    },
    { host: '127.0.0.1' },
  )
  const upstreamPort =
    upstream.kind === 'tcp' ? upstream.port : assert.fail('tcp listener expected')
  const script = LAB_PROXY_SCRIPT.replace(
    "const dir='/kovo-proxy'",
    `const dir=${JSON.stringify(dir)}`,
  )
  assert.notEqual(script, LAB_PROXY_SCRIPT)
  spawnDisposable(t, process.execPath, ['-e', script], {
    stdio: 'ignore',
    env: { PATH: process.env.PATH ?? '' },
  })
  for (let i = 0; i < 200 && !existsSync(join(dir, LAB_FORK_SOCKET_FILE)); i++)
    await new Promise(r => setTimeout(r, 10))

  writeLabForkTarget(dir, 'kovo_fork_aa11', '127.0.0.1', upstreamPort)
  assert.equal(
    readFileSync(join(dir, 'fork-kovo_fork_aa11.target'), 'utf8'),
    `127.0.0.1:${upstreamPort}\n`,
  )
  const routed = await createForkLoopbackForwarder(dir, 'kovo_fork_aa11')
  t.after(() => new Promise<void>(resolve => routed.server.close(() => resolve())))
  assert.match(await exchange(routed.port, 'GET /health HTTP/1.0\r\n\r\n'), /fork-ok$/)
  assert.deepEqual(received, ['GET /health HTTP/1.0\r\n\r\n'])

  const unknown = await createForkLoopbackForwarder(dir, 'kovo_fork_bb22')
  t.after(() => new Promise<void>(resolve => unknown.server.close(() => resolve())))
  assert.equal(await exchange(unknown.port, 'GET /health HTTP/1.0\r\n\r\n'), '')
  assert.equal(received.length, 1, 'an id without a target file reaches no upstream')
  assert.equal(existsSync(join(dir, 'target')), false, 'the live proxy target is never written')
  assert.throws(
    () => writeLabForkTarget(dir, '../target', '127.0.0.1', upstreamPort),
    /Unsafe lab fork id/,
  )
})

test('rewriteForkDbEnv keeps postgres env verbatim and maps each live server DB to its fork', () => {
  const base = {
    pairs: [{ live: LIVE_PG, fork: FORK_PG }],
    primaryData: { kind: 'none' },
    primaryContainer: PRIMARY,
  } as const
  const rewritten = rewriteForkDbEnv({
    ...base,
    env: {
      DATABASE_URL: 'postgres://app:pw@db:5432/appdb?sslmode=disable',
      PGDATABASE: 'appdb',
      APP_NAME: 'shop',
    },
    extraEnv: {},
  })
  assert.equal(rewritten.kind, 'pg_wire_proxy')
  if (rewritten.kind !== 'pg_wire_proxy') return
  assert.deepEqual(rewritten.env, {
    DATABASE_URL: 'postgres://app:pw@db:5432/appdb?sslmode=disable',
    PGDATABASE: 'appdb',
    APP_NAME: 'shop',
  })
  assert.deepEqual(
    rewritten.servers.map(s => [s.live.container, Object.fromEntries(s.dbMap)]),
    [[LIVE_PG.container, { appdb: FORK_PG.database }]],
  )
  // A fork database that is not on its live server cannot be routed by that server's proxy: refused.
  const offServer = rewriteForkDbEnv({
    ...base,
    pairs: [{ live: LIVE_PG, fork: { ...FORK_PG, container: 'kovo-lab-db-ffeeddccbb' } }],
    env: { DATABASE_URL: 'postgres://app:pw@db:5432/appdb' },
    extraEnv: {},
  })
  assert.deepEqual(offServer, { kind: 'refused', reason: 'db_env_unrewritable' })
})

test('rewriteForkDbEnv redirects named-volume sqlite in the primary and refuses tmpfs / foreign-container sqlite', () => {
  const live = { engine: 'sqlite', container: PRIMARY.id, file: '/app/data/app.db' } as const
  const fork = { ...live, file: '/app/data/kovo-fork-00112233aabbccdd.sqlite' } as const
  const volume = {
    kind: 'volume',
    volumeName: 'kovo-lab-data-runforka-app-aa11',
    volumeNonce: 'aa11',
    dataDir: '/app/data',
    baselineVolume: null,
    user: '10001:10001',
  } as const
  const env = { DATABASE_URL: 'sqlite:/app/data/app.db' }
  const ok = rewriteForkDbEnv({
    env,
    extraEnv: {},
    pairs: [{ live, fork }],
    primaryData: volume,
    primaryContainer: PRIMARY,
  })
  assert.equal(ok.kind, 'rewritten')
  if (ok.kind === 'rewritten') assert.equal(ok.env.DATABASE_URL, `sqlite:${fork.file}`)

  const tmpfs = rewriteForkDbEnv({
    env,
    extraEnv: {},
    pairs: [{ live, fork }],
    primaryData: { kind: 'tmpfs', dataDir: '/app/data' },
    primaryContainer: PRIMARY,
  })
  assert.deepEqual(tmpfs, { kind: 'refused', reason: 'sqlite_tmpfs_unshareable' })
  const foreign = rewriteForkDbEnv({
    env,
    extraEnv: {},
    pairs: [{ live: { ...live, container: 'b'.repeat(64) }, fork }],
    primaryData: volume,
    primaryContainer: PRIMARY,
  })
  assert.deepEqual(foreign, { kind: 'refused', reason: 'sqlite_tmpfs_unshareable' })
  const unnamed = rewriteForkDbEnv({
    env: { DATABASE_URL: 'sqlite:/app/data/other.db' },
    extraEnv: {},
    pairs: [{ live, fork }],
    primaryData: volume,
    primaryContainer: PRIMARY,
  })
  assert.deepEqual(unnamed, { kind: 'refused', reason: 'db_env_unrewritable' })
})

test('the fork primary argv is SANDBOX-RULE compliant, unaliased and labelled role=fork', () => {
  const rewrite = rewriteForkDbEnv({
    env: { DATABASE_URL: 'postgres://app:pw@db:5432/appdb' },
    extraEnv: {},
    pairs: [{ live: LIVE_PG, fork: FORK_PG }],
    primaryData: { kind: 'none' },
    primaryContainer: PRIMARY,
  })
  assert.equal(rewrite.kind, 'pg_wire_proxy')
  if (rewrite.kind !== 'pg_wire_proxy') return
  const addHosts = ['db:172.18.0.200', `${LIVE_PG.container}:172.18.0.200`]
  const argv = buildLabForkRunArgs(
    { runArgs: runArgsInput({ DATABASE_URL: 'x' }) },
    'kovo-lab-fork-001122aabbcc',
    { ...rewrite, mountArgs: [], addHosts },
  )
  assertSandboxRuleArgv(argv, 'lab')
  const sep = argv.indexOf('--')
  const flags = argv.slice(0, sep)
  assert.deepEqual(argv.slice(0, 2), ['run', '-d'])
  assert.ok(flags.includes('--read-only'))
  assert.equal(flags[flags.indexOf('--cap-drop') + 1], 'ALL')
  assert.equal(flags[flags.indexOf('--security-opt') + 1], 'no-new-privileges')
  assert.equal(flags[flags.indexOf('--user') + 1], '10001:10001')
  assert.equal(flags[flags.indexOf('--name') + 1], 'kovo-lab-fork-001122aabbcc')
  assert.ok(flags.includes('dev.kovo.role=fork'))
  assert.ok(!flags.includes('--network-alias'), 'a fork answers no live service alias')
  assert.ok(!flags.some(f => f === '-p' || f === '--publish' || f === '-P'), 'no published port')
  assert.ok(flags.includes('DATABASE_URL=postgres://app:pw@db:5432/appdb'), 'env rides verbatim')
  assert.deepEqual(
    flags.flatMap((f, at) => (f === '--add-host' ? [flags[at + 1]] : [])),
    addHosts,
  )
  // A pin to a public address is never admitted (SANDBOX-RULE): the proxy always sits on the lab bridge.
  const outside = buildLabForkRunArgs(
    { runArgs: runArgsInput({ DATABASE_URL: 'x' }) },
    'kovo-lab-fork-001122aabbcc',
    { ...rewrite, mountArgs: [], addHosts: ['db:8.8.8.8'] },
  )
  assert.throws(() => assertSandboxRuleArgv(outside, 'lab'))
})

/** The live server answers only its container name; its `kovo-db-tap` front answers the service alias `db`. */
const LIVE_IP = '172.18.0.2'
const TAP = { container: 'kovo-lab-dbtap-0123456789ab', ip: '172.18.0.3', aliases: ['db'] }

function fakeUniverse(): { port: Pick<LabUniversePort, 'start' | 'checkout'>; drops: string[] } {
  const drops: string[] = []
  const handle: LabUniverseForkHandle = {
    forkId: FORK_PG.database,
    backend: 'postgres_template',
    connections: [FORK_PG],
    dispose: async () => {
      drops.push(FORK_PG.database)
    },
  }
  return {
    drops,
    port: {
      start: async () => ({ kind: 'warm', backend: 'postgres_template', standby: 1 }),
      checkout: () => ({ kind: 'forked', handle, checkoutMs: 0, backend: 'postgres_template' }),
    },
  }
}

async function routerHarness(t: TestContext, env: Record<string, string>) {
  const stateDir = scratchDir(t, 'kfs-')
  const proxyDir = scratchDir(t, 'kfd-')
  const calls: string[][] = []
  const engine = pgWireEngine({
    network: 'kovo-lab-runfork-0011aabb',
    servers: [{ container: LIVE_PG.container, ip: LIVE_IP, aliases: [] }],
    fronts: [TAP],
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
  // Stub `fork.sock` (the real script is proven above): records each preamble + the target it resolves, answers 200.
  const preambles: string[] = []
  const onFork = (socket: Socket): void => {
    socket.once('data', chunk => {
      const line = chunk.toString('utf8').split('\n')[0] ?? ''
      const id = line.replace(/^FORK /, '')
      preambles.push(
        `${line} -> ${readFileSync(join(proxyDir, `fork-${id}.target`), 'utf8').trim()}`,
      )
      socket.end('HTTP/1.0 200 OK\r\n\r\n')
    })
  }
  await listen(t, onFork, { socketPath: join(proxyDir, LAB_FORK_SOCKET_FILE) })
  const universe = fakeUniverse()
  const template: LabForkTemplate = {
    runArgs: runArgsInput(env),
    primaryContainer: PRIMARY,
    primaryData: { kind: 'none' },
    proxyDir,
    internalPort: 3000,
    healthPath: '/health',
    healthTimeoutMs: 3_000,
  }
  const router = new LabForkRouter({
    docker,
    exec: {
      run: async argv => {
        calls.push([...argv])
        return engine.answer(argv) ?? assert.fail(argv.join(' '))
      },
    },
    discover: async () => ({ kind: 'discovered', conns: [LIVE_PG] }),
    volumes: { clone: () => assert.fail('a postgres fork never clones the primary volume') },
    supervisor,
    universe: universe.port,
    templateFor: runId => (runId === 'run-fork-a' ? template : undefined),
    dbFronts: runId => names =>
      runId === 'run-fork-a' && names.includes(LIVE_PG.container) ? [TAP.container] : [],
    pgProxyImage: { kind: 'lab_proxy_default' },
  })
  return { router, calls, preambles, universe, engine, stateDir, proxyDir }
}

test('LabForkRouter launches an isolated fork behind fork.sock and tears every piece down', async t => {
  const h = await routerHarness(t, { DATABASE_URL: 'postgres://app:pw@db:5432/appdb' })
  assert.deepEqual(await h.router.portFor('run-other').fork(AbortSignal.timeout(2_000)), {
    kind: 'unavailable',
    reason: 'no_lab_target',
  })
  const outcome = await h.router.portFor('run-fork-a').fork(AbortSignal.timeout(4_000))
  assert.equal(outcome.kind, 'forked')
  if (outcome.kind !== 'forked') return
  const { fork } = outcome
  assert.match(fork.containerName, /^kovo-lab-fork-[0-9a-f]{12}$/)
  assert.match(fork.origin, /^http:\/\/127\.0\.0\.1:\d+$/)
  assert.deepEqual(fork.connections, [FORK_PG])
  // One hardened proxy sidecar in front of the live server, routing its DB to the fork.
  assert.equal(h.engine.proxyRuns.length, 1)
  const [proxyRun] = h.engine.proxyRuns
  assert.ok(proxyRun)
  assertSandboxRuleArgv(proxyRun, 'relay')
  const proxyName = proxyRun[proxyRun.indexOf('--name') + 1]!
  assert.deepEqual(JSON.parse(proxyRun.at(-1)!), {
    listenPort: 5432,
    upstreamHost: LIVE_IP,
    upstreamPort: 5432,
    dbMap: { appdb: FORK_PG.database },
  })
  const run = h.calls.find(argv => argv[0] === 'run' && argv.includes('dev.kovo.role=fork'))
  assert.ok(run)
  assertSandboxRuleArgv(run, 'lab')
  assert.ok(run.includes('DATABASE_URL=postgres://app:pw@db:5432/appdb'), 'env rides verbatim')
  const pins = run.flatMap((f, at) => (f === '--add-host' ? [run[at + 1]] : []))
  const proxyIp = h.engine.proxyIp(0)
  for (const alias of ['db', LIVE_PG.container, TAP.container])
    assert.ok(pins.includes(`${alias}:${proxyIp}`), `${alias} is pinned to the proxy`)
  assert.ok(pins.every(pin => pin?.endsWith(`:${proxyIp}`)))
  assert.ok(
    h.calls.indexOf(proxyRun) < h.calls.indexOf(run),
    'the proxy listens before the fork starts',
  )
  assert.deepEqual(h.preambles, [`FORK ${FORK_PG.database} -> ${fork.containerName}:3000`])
  const named = readLabRunRecord(h.stateDir, 'run-fork-a')?.containerNames ?? []
  assert.ok(named.includes(fork.containerName) && named.includes(proxyName))

  await h.router.disposeRun('run-fork-a')
  assert.equal(existsSync(join(h.proxyDir, `fork-${FORK_PG.database}.target`)), false)
  for (const name of [fork.containerName, proxyName])
    assert.ok(
      h.calls.some(argv => argv[0] === 'container' && argv[1] === 'rm' && argv.includes(name)),
      `${name} is reaped`,
    )
  assert.deepEqual(readLabRunRecord(h.stateDir, 'run-fork-a')?.containerNames, [PRIMARY.name])
  assert.deepEqual(h.universe.drops, [FORK_PG.database])
  await fork.dispose() // idempotent
  assert.deepEqual(h.universe.drops, [FORK_PG.database])
})

test('LabForkRouter refuses an env carrying a live server or tap IPv4 without any docker run and drops the DB fork', async t => {
  const envs: Record<string, string>[] = [
    { DATABASE_URL: `postgres://app:pw@${LIVE_IP}:5432/appdb` },
    { DB_HOST: TAP.ip },
  ]
  for (const env of envs) {
    const h = await routerHarness(t, env)
    assert.deepEqual(await h.router.portFor('run-fork-a').fork(AbortSignal.timeout(2_000)), {
      kind: 'unavailable',
      reason: 'db_env_unrewritable',
    })
    assert.deepEqual(
      h.calls.filter(argv => argv[0] !== 'inspect' && !argv.includes('--command=SHOW port')),
      [],
      'only read-only endpoint inspection ran',
    )
    assert.deepEqual(h.universe.drops, [FORK_PG.database])
  }
})

test('LabRunWireSensors.frontsOf names a started tap only for the DB container it dials', async t => {
  const sensorDir = scratchDir(t, 'kfw-')
  const docker: DockerRunner = async () => ''
  const sensors = new LabRunWireSensors(async () => undefined)
  t.after(() => sensors.releaseAll())
  const common = {
    runId: 'run-tap',
    ownerLabels: { 'dev.kovo.owner-pid': '4242' },
    signal: AbortSignal.timeout(5_000),
    onContainerNamed: () => undefined,
  }
  await sensors.arm(docker, {
    ...common,
    networkName: 'kovo-lab-runtap-0011aabb',
    subnet: '10.220.0.0/28',
    sensorDir,
    image: 'node:24-bookworm-slim',
    user: '10001:10001',
    emit: () => undefined,
  })
  const plan = sensors.launchPlanFor('run-tap', { kind: 'postgres', isPrimary: false })
  assert.equal(plan.tap.kind, 'tapped')
  if (plan.tap.kind !== 'tapped') return
  await sensors.startTap(docker, {
    ...common,
    plan: plan.tap,
    service: 'db',
    aliases: ['db'],
    port: 5432,
    upstreamContainer: LIVE_PG.container,
  })
  const fronts = sensors.frontsOf('run-tap', ['db', LIVE_PG.container])
  assert.equal(fronts.length, 1)
  assert.match(fronts[0] ?? '', /^kovo-lab-dbtap-[0-9a-f]{12}$/)
  assert.deepEqual(sensors.frontsOf('run-tap', ['kovo-lab-db2-0011aabbcc']), [])
  assert.deepEqual(sensors.frontsOf('run-other', [LIVE_PG.container]), [])
  await sensors.release('run-tap')
  assert.deepEqual(sensors.frontsOf('run-tap', [LIVE_PG.container]), [], 'released with the run')
})

test('labForkTemplateOf is undefined until the primary launched and the proxy is live', () => {
  const base = { primaryData: { kind: 'none' }, healthTimeoutMs: 1_000 } as const
  const target = { internalPort: 3000, healthPath: '/health' }
  assert.equal(
    labForkTemplateOf({ ...base, launch: { kind: 'none' }, target, proxyDir: '/p' }),
    undefined,
  )
  const launch = { kind: 'launched', runArgs: runArgsInput({}), container: PRIMARY } as const
  assert.equal(labForkTemplateOf({ ...base, launch, target: undefined, proxyDir: '/p' }), undefined)
  assert.equal(labForkTemplateOf({ ...base, launch, target, proxyDir: '/p' })?.internalPort, 3000)
})

function fakePlaneCaptures(): LabExtPlaneCapturePort {
  return {
    smtp: {
      list: () => [],
      get: () => assert.fail('no mail'),
      extractLinks: () => [],
      telemetry: () => assert.fail(),
    },
    http: {
      exchanges: () => [],
      exchange: () => assert.fail('no exchange'),
      telemetry: () => assert.fail(),
    },
    sensors: {
      envelope: () => assert.fail(),
      status: () => assert.fail(),
      telemetry: () => assert.fail(),
      watchSecret: () => assert.fail(),
    },
  }
}

test('LabRunner.extPlaneCapturesFor serves the bound planes and is unbound before bind and after stop', async t => {
  const runner = new LabRunner({
    docker: async () => '',
    stateDir: join(scratchDir(t, 'kfx-'), 'state'),
  })
  t.after(() => runner.stopAll())
  assert.deepEqual(runner.extPlaneCapturesFor('run-ext-planes'), {
    kind: 'unbound',
    reason: 'no_ext_services_bound',
  })
  const planeCaptures = fakePlaneCaptures()
  let closes = 0
  const endpoint = { socketPath: '/nonexistent.sock', loopback: null }
  await runner.bindExternalServices(
    'run-ext-planes',
    {
      endpoints: { oidc: endpoint, smtp: endpoint, http: endpoint },
      canonical: [],
      planeCaptures,
      attachSensors: async () => undefined,
      close: async () => {
        closes += 1
      },
    },
    { kind: 'lab' },
  )
  const bound = runner.extPlaneCapturesFor('run-ext-planes')
  assert.equal(bound.kind, 'bound')
  if (bound.kind === 'bound') assert.equal(bound.port, planeCaptures)
  await runner.stopLabTarget('run-ext-planes')
  assert.equal(closes, 1)
  assert.equal(runner.extPlaneCapturesFor('run-ext-planes').kind, 'unbound')
  assert.deepEqual(
    await runner.forkPortFor('run-ext-planes', { kind: 'lab' }).fork(AbortSignal.timeout(1_000)),
    {
      kind: 'unavailable',
      reason: 'no_lab_target',
    },
  )
})
