/**
 * KOVO-NEXT-P5B-WIRE: live fork-universe routing and ext plane-capture plumbing (hermetic, < 5s, no Docker).
 *
 * - The REAL trusted proxy script (`LAB_PROXY_SCRIPT`, spawned on a scratch proxy dir) serves `fork.sock`: a host fork
 *   forwarder's `FORK <id>\n` preamble reaches only the host-written `fork-<id>.target` upstream (preamble stripped),
 *   an id with no target file is refused, and the live `target` file is never written.
 * - `rewriteForkDbEnv` keeps postgres env verbatim (`cloned_server`), redirects named-volume sqlite env to the fork
 *   and fails closed (`db_env_unrewritable`, `sqlite_tmpfs_unshareable`) when redirection cannot be guaranteed.
 * - The fork primary argv passes `assertSandboxRuleArgv` (non-root, `--cap-drop ALL`, `no-new-privileges`,
 *   `--read-only`, no live alias, no published port, `dev.kovo.role=fork`, no `--add-host`); an isolated fork joins
 *   only its own bridge on the engine resolver.
 * - `bootedLabForks` launches a fork end to end over a scripted engine + stub `fork.sock` (post-merge P0s
 *   pmr-d8a840a8da5e / pmr-b34233a91d63): the live server is frozen ONCE (`pg_dumpall` -> `S_0` volume, the warm DB
 *   pool never started, so no template database is minted on the live server), the fork runs ONLY on its own
 *   `--internal` bridge where a hardened clone answers every name of the live server AND its `kovo-db-tap` front,
 *   `fork-<id>.target` names the fork's bridge address, the env rides verbatim, teardown reaps fork + clone +
 *   bridge + volumes, and a primary sharing a PostgreSQL socket dir / mount source is refused without any fork launch.
 * - A booted, sinkhole-armed Postgres lab forks (`systemic-112eff63a3`): the fork bridge gets its own hardened
 *   `kovo-net-sinkhole` (the fork names it with `--dns`, its witnesses ride the run's sink), the run's `kovo-egress`
 *   proxy, `kovo-ext` pipe and a compose sidecar are dual-homed onto it under their live aliases and detached before
 *   the bridge is removed, and the live server / its tap never join it. A peer the bridge can never carry (another
 *   run's container, an uninspectable member, a partial live-server front) or an un-re-armable sinkhole still refuses.
 * - `LabRunner.extPlaneCapturesFor` serves the bound binding's planes and is `unbound` before bind / after stop.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { createServer as createHttpsServer } from 'node:https'
import { connect } from 'node:net'
import type { AddressInfo, Socket } from 'node:net'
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
import { buildLabForkRunArgs } from '../src/server/runtime/lab/lab-fork-adapter-booted.ts'
import { rewriteForkDbEnv } from '../src/server/runtime/lab/lab-fork-db-env.ts'
import type { LabForkTemplate } from '../src/server/runtime/lab/lab-fork-adapter-booted.ts'
import type { LabContainerRunArgsInput } from '../src/server/runtime/lab/lab-proxy-container-args.ts'
import {
  LAB_FORK_SOCKET_FILE,
  createForkLoopbackForwarder,
  writeLabForkTarget,
} from '../src/server/runtime/lab/lab-proxy-relay.ts'
import type { LabExtHostPlaneCaptures } from '../src/server/runtime/lab/lab-run-ext-services.ts'
import { LabRunWireSensors } from '../src/server/runtime/lab/lab-run-wire-sensors.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { listenDisposableStream } from '../src/server/runtime/disposable-handles.ts'
import type { DisposableStreamListener } from '../src/server/runtime/disposable-handles.ts'
import { trustedLoopbackCert } from './helpers/loopback-tls-cert.ts'
import { fromTest, spawnDisposable } from './helpers/disposable.ts'
import { LAB_PROXY_IMAGE_DEFAULT } from '../src/server/lab-proxy.ts'
import type { ForkPgResolverPlan } from '../src/server/runtime/lab/lab-fork-pg-bridge.ts'
import {
  CANNED_OK,
  loopbackApp,
  serveForkSocket,
  withForkIngress,
} from './helpers/fork-ingress-engine.ts'
import { flagValues, idOf, pgForkEngine } from './helpers/pg-fork-server-engine.ts'
import type { PgForkEngineHost } from './helpers/pg-fork-server-engine.ts'
import {
  labForkTemplateOf,
  newLabLaunchProfile,
} from '../src/server/runtime/lab/lab-launch-profile.ts'
import { S0Ledger } from '../src/server/runtime/lab/lab-s0-forkability.ts'
import { NO_CLONE_HOST, testRunSensorJournal } from './helpers/lab-run-sensor-journal.ts'
import { ROOTFUL_DOCKER_PLAN } from './helpers/relay-portability-plans.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'
import { bareRefusal } from './helpers/bare-refusal.ts'
import { hostBootedForks, FRESH_STATE, databasesOf } from './helpers/fork-db-ports.ts'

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
  const routed = await createForkLoopbackForwarder(dir, 'kovo_fork_aa11', '127.0.0.1', t.signal)
  t.after(() => new Promise<void>(resolve => routed.server.close(() => resolve())))
  assert.match(await exchange(routed.port, 'GET /health HTTP/1.0\r\n\r\n'), /fork-ok$/)
  assert.deepEqual(received, ['GET /health HTTP/1.0\r\n\r\n'])

  const unknown = await createForkLoopbackForwarder(dir, 'kovo_fork_bb22', '127.0.0.1', t.signal)
  t.after(() => new Promise<void>(resolve => unknown.server.close(() => resolve())))
  assert.equal(await exchange(unknown.port, 'GET /health HTTP/1.0\r\n\r\n'), '')
  assert.equal(received.length, 1, 'an id without a target file reaches no upstream')
  assert.equal(existsSync(join(dir, 'target')), false, 'the live proxy target is never written')
  assert.throws(
    () => writeLabForkTarget(dir, '../target', '127.0.0.1', upstreamPort),
    /Unsafe lab fork id/,
  )
})

test('rewriteForkDbEnv keeps postgres env verbatim (the fork is isolated, never routed by env)', () => {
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
  assert.deepEqual(rewritten, {
    kind: 'cloned_server',
    env: {
      DATABASE_URL: 'postgres://app:pw@db:5432/appdb?sslmode=disable',
      PGDATABASE: 'appdb',
      APP_NAME: 'shop',
    },
    extraEnv: {},
  })
  // A Postgres member whose fork is not Postgres cannot be isolated by a server clone: refused.
  const mixed = rewriteForkDbEnv({
    ...base,
    pairs: [{ live: LIVE_PG, fork: { engine: 'sqlite', container: PRIMARY.id, file: '/a.db' } }],
    env: { DATABASE_URL: 'postgres://app:pw@db:5432/appdb' },
    extraEnv: {},
  })
  assert.deepEqual(mixed, { kind: 'refused', reason: 'db_env_unrewritable' })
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
  assert.equal(rewrite.kind, 'cloned_server')
  if (rewrite.kind !== 'cloned_server') return
  const network = 'kovo-lab-forknet-001122aabbcc'
  const input = {
    containerName: 'kovo-lab-fork-001122aabbcc',
    rewrite,
    isolation: {
      network,
      resolver: { kind: 'engine_internal', reason: 'sinkhole_not_bound' },
    },
    volume: { kind: 'live_mounts' },
  } as const
  const argv = buildLabForkRunArgs(
    { runArgs: runArgsInput({ DATABASE_URL: 'x' }) },
    { ...input, ownMounts: [], addedMounts: [], droppedMounts: [] },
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
  assert.ok(
    !flags.includes('--add-host'),
    'no /etc/hosts pin: the fork bridge holds no live server',
  )
  // Isolated: only the fork's own bridge, on the engine resolver (no sinkhole sits on that bridge).
  assert.deepEqual(flagValues(flags, '--network'), [network])
  assert.ok(!flags.includes('--dns'))
  // No live source is ever shared: a mount without a clone of the fork's own refuses the launch.
  const liveMounts = ['--mount', 'type=volume,source=uploads,target=/data', '--tmpfs', '/run:rw']
  const own = ['type=volume,source=kovo-lab-fork-clone,target=/db']
  const template = { runArgs: runArgsInput({ DATABASE_URL: 'x' }, { mountArgs: liveMounts }) }
  const clone = {
    live: { kind: 'volume', name: 'uploads', target: '/data', readOnly: false },
    value: 'type=volume,source=kovo-lab-fork-uploads,target=/data',
  } as const
  const mountInput = { ...input, addedMounts: own, droppedMounts: [] }
  assert.throws(
    () => buildLabForkRunArgs(template, { ...mountInput, ownMounts: [] }),
    /volume uploads at \/data has no per-fork clone/,
  )
  const mounted = buildLabForkRunArgs(template, { ...mountInput, ownMounts: [clone] })
  assert.deepEqual(flagValues(mounted, '--mount'), [...own, clone.value])
  assert.ok(flagValues(mounted, '--tmpfs').includes('/run:rw'), 'a tmpfs owns no shared source')
  const without = { ...mountInput, ownMounts: [], droppedMounts: [clone.live] }
  assert.deepEqual(flagValues(buildLabForkRunArgs(template, without), '--mount'), own)
  // A bridge-IPv4 pin is never admitted any more (SANDBOX-RULE): `--add-host` is loopback-only.
  assert.throws(() =>
    assertSandboxRuleArgv(
      [...argv.slice(0, 2), '--add-host', 'db:172.18.0.200', ...argv.slice(2)],
      'lab',
    ),
  )
})

/** The live server answers only its container name; its `kovo-db-tap` front answers the service alias `db`. */
const RUN_PROXY = 'kovo-lab-proxy-0011aabbcc'
const TAP: PgForkEngineHost = {
  ...{ container: 'kovo-lab-dbtap-0123456789ab', aliases: ['db'] },
  labels: { 'dev.kovo.lab': '1', 'dev.kovo.run': 'run-fork-a', 'dev.kovo.role': 'db-tap' },
}

async function routerHarness(
  t: TestContext,
  env: Record<string, string>,
  mountArgs: readonly string[] = [],
  peers: readonly PgForkEngineHost[] = [],
  resolver: LabContainerRunArgsInput['resolver'] = {
    kind: 'engine_internal',
    reason: 'sinkhole_not_bound',
  },
  opts: {
    readonly forkResolver?: ForkPgResolverPlan
    readonly uninspectable?: string[]
    /** A TLS-serving primary: its live origin, and the loopback port its fork's own TLS server listens on. */
    readonly tls?: { readonly liveOrigin: string; readonly port: number }
  } = {},
) {
  const stateDir = scratchDir(t, 'kfs-')
  const proxyDir = scratchDir(t, 'kfd-')
  const calls: string[][] = []
  const engine = pgForkEngine({
    network: 'kovo-lab-runfork-0011aabb',
    servers: [{ container: LIVE_PG.container, aliases: [] }],
    primary: { ...PRIMARY, mountArgs },
    fronts: [TAP],
    peers,
    uninspectable: opts.uninspectable ?? [],
  })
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
  // Stub `fork.sock` (the real script is proven above): records each preamble + the target it resolves, answers 200.
  const ingress = await serveForkSocket(
    fromTest(t),
    proxyDir,
    opts.tls ? loopbackApp(opts.tls.port) : CANNED_OK,
  )
  const template: LabForkTemplate = {
    runArgs: { ...runArgsInput(env), mountArgs: [...mountArgs], resolver },
    primaryContainer: PRIMARY,
    primaryData: { kind: 'none' },
    proxyContainer: RUN_PROXY,
    proxyDir,
    liveOrigin: opts.tls?.liveOrigin ?? 'http://127.0.0.1:18080',
    internalPort: 3000,
    healthPath: '/health',
    healthTimeoutMs: 3_000,
  }
  const router = hostBootedForks({
    watchForkSensors: async () => async () => undefined,
    s0: new S0Ledger(),
    docker,
    exec: {
      run: async argv => {
        calls.push([...argv])
        return engine.answer(argv) ?? assert.fail(argv.join(' '))
      },
      readSession: HERMETIC_READS,
    },
    discover: async () => ({ kind: 'discovered', conns: [LIVE_PG] }),
    supervisor,
    templateFor: runId => (runId === 'run-fork-a' ? template : undefined),
    dbFronts: runId => names =>
      runId === 'run-fork-a' && names.includes(LIVE_PG.container) ? [TAP.container] : [],
    relayImage: { kind: 'lab_proxy_default' },
    forkResolverFor: () => opts.forkResolver ?? { kind: 'engine_internal' },
    fsSentinelFor: () => undefined,
  })
  t.after(() => router.disposeAll())
  return { router, calls, preambles: ingress.routed, engine, stateDir, proxyDir }
}

test('a fork of an https primary is probed over TLS and keeps the live scheme and host', async t => {
  const app = createHttpsServer(trustedLoopbackCert(t, 'DNS:localhost'), (_q, res) => res.end('ok'))
  await new Promise<void>(resolve => app.listen(0, '127.0.0.1', resolve))
  t.after(() => {
    app.closeAllConnections()
    app.close()
  })
  const { port } = app.address() as AddressInfo
  const tls = { liveOrigin: 'https://localhost:9443', port }
  const env = { DATABASE_URL: 'postgres://app:pw@db:5432/appdb' }
  const h = await routerHarness(t, env, [], [], undefined, { tls })
  const outcome = await h.router.portFor('run-fork-a').fork(AbortSignal.timeout(4_000), FRESH_STATE)
  assert.equal(outcome.kind, 'forked')
  if (outcome.kind === 'forked') assert.match(outcome.fork.origin, /^https:\/\/localhost:\d+$/)
})

test('bootedLabForks launches an isolated fork behind fork.sock and tears every piece down', async t => {
  const h = await routerHarness(t, { DATABASE_URL: 'postgres://app:pw@db:5432/appdb' })
  assert.deepEqual(
    bareRefusal(await h.router.portFor('run-other').fork(AbortSignal.timeout(2_000), FRESH_STATE)),
    {
      kind: 'unavailable',
      reason: 'template_retargeting',
    },
  )
  const outcome = await h.router.portFor('run-fork-a').fork(AbortSignal.timeout(4_000), FRESH_STATE)
  assert.equal(outcome.kind, 'forked')
  if (outcome.kind !== 'forked') return
  const { fork } = outcome
  assert.match(fork.containerName, /^kovo-lab-fork-[0-9a-f]{12}$/)
  assert.match(fork.origin, /^http:\/\/127\.0\.0\.1:\d+$/)
  // The live server was frozen once (`pg_dumpall` through its own client) into a labelled `S_0` volume.
  assert.equal(h.engine.dumps.length, 1)
  // A superuser identity dumps its role password hashes: the clone authenticates exactly like the live server.
  assert.ok(!h.engine.dumps[0]?.includes('--no-role-passwords'))
  const [s0Init] = h.engine.s0Inits
  assert.ok(s0Init && h.engine.s0Inits.length === 1)
  assertSandboxRuleArgv(s0Init, 'lab')
  assert.deepEqual(flagValues(s0Init, '--network'), ['none'])
  // ONE fork bridge (`--internal`, run-labelled) holds the clone, the fork and (its second leg) the run's proxy.
  const [forkNet] = h.engine.networks
  assert.ok(forkNet && h.engine.networks.length === 1)
  assert.match(forkNet, /^kovo-lab-forknet-[0-9a-f]{12}$/)
  const netCreate = h.calls.find(argv => argv[0] === 'network' && argv[1] === 'create')
  assert.ok(netCreate?.includes('--internal') && netCreate.includes('dev.kovo.run=run-fork-a'))
  const [clone] = h.engine.clones
  assert.ok(clone && h.engine.clones.length === 1)
  assertSandboxRuleArgv(clone, 'lab')
  assert.deepEqual(
    flagValues(clone, '--network'),
    [forkNet],
    'the clone is only on the fork bridge',
  )
  for (const alias of ['db', LIVE_PG.container, TAP.container])
    assert.ok(flagValues(clone, '--network-alias').includes(alias), `the clone answers ${alias}`)
  assert.ok(clone.includes('--read-only') && clone.includes('ALL'))
  const cloneName = clone[clone.indexOf('--name') + 1]!
  assert.deepEqual(databasesOf(fork).connections, [{ ...LIVE_PG, container: cloneName }])
  // The fork runs ONLY on its bridge with the env verbatim; nothing pins a live name.
  const run = h.calls.find(argv => argv[0] === 'run' && argv.includes('dev.kovo.role=fork'))
  assert.ok(run)
  assertSandboxRuleArgv(run, 'lab')
  assert.deepEqual(flagValues(run, '--network'), [forkNet])
  assert.ok(run.includes('DATABASE_URL=postgres://app:pw@db:5432/appdb'), 'env rides verbatim')
  assert.ok(!run.includes('--add-host') && !run.includes('--dns'))
  assert.equal(fork.backend, 'cloned_server')
  // Ingress: the lab's own proxy joins the bridge, and the target file names the fork's address on it.
  assert.deepEqual(h.engine.connects, [['network', 'connect', forkNet, RUN_PROXY]])
  const order = (name: string): number => h.calls.findIndex(a => a[0] === 'run' && a.includes(name))
  assert.ok(order(cloneName) < order(fork.containerName), 'the clone runs before the fork')
  const joined = h.calls.findIndex(a => a[0] === 'network' && a[1] === 'connect')
  assert.ok(order(fork.containerName) < joined, 'the proxy is joined to a started fork')
  // No template database is ever minted on the live server: its only exec is the one `S_0` dump (and SHOWs).
  assert.ok(!h.calls.some(argv => argv.some(a => a.includes('CREATE DATABASE'))))
  const { forkId } = fork
  assert.match(forkId, /^kovo-pgfork-[0-9a-f]{16}$/)
  assert.deepEqual(h.preambles, [`FORK ${forkId} -> 10.89.0.10:3000`])
  const record = readLabRunRecord(h.stateDir, 'run-fork-a')
  for (const name of [fork.containerName, cloneName])
    assert.ok(record?.containerNames.includes(name), `${name} is named write-ahead`)

  await h.router.disposeRun('run-fork-a')
  assert.equal(existsSync(join(h.proxyDir, `fork-${forkId}.target`)), false)
  assert.ok(
    !h.calls.some(argv => argv[1] === 'rm' && argv.includes(RUN_PROXY)),
    'the lab keeps its proxy: a fork only leaves it',
  )
  for (const name of [fork.containerName, cloneName])
    assert.ok(
      h.calls.some(argv => argv[0] === 'container' && argv[1] === 'rm' && argv.includes(name)),
      `${name} is reaped`,
    )
  assert.deepEqual(h.engine.removedNetworks, [forkNet])
  assert.deepEqual(
    [...h.engine.removedVolumes].sort(),
    [...h.engine.volumes].sort(),
    'clone + S_0 removed',
  )
  assert.deepEqual(readLabRunRecord(h.stateDir, 'run-fork-a')?.containerNames, [PRIMARY.name])
  assert.deepEqual(readLabRunRecord(h.stateDir, 'run-fork-a')?.volumes, [])
  await fork.dispose() // idempotent
})

test('bootedLabForks refuses a primary sharing a PostgreSQL socket dir or mount source, before any fork launch', async t => {
  // Only the primary's own mount proves a share here: the booted server is no compose service.
  const shared = [
    ['live_mount_shared', 'type=volume,source=pg-sockets,target=/var/run/postgresql'],
    [
      'fork_mounts_unattested',
      `type=volume,source=${LIVE_PG.container}-data,target=/srv/pgdata,readonly`,
    ],
  ] as const
  for (const [reason, mount] of shared) {
    const mountArgs = ['--mount', mount]
    const h = await routerHarness(t, { DATABASE_URL: 'postgres://app:pw@db:5432/appdb' }, mountArgs)
    assert.deepEqual(
      bareRefusal(
        await h.router.portFor('run-fork-a').fork(AbortSignal.timeout(2_000), FRESH_STATE),
      ),
      {
        kind: 'unavailable',
        reason,
      },
    )
    assert.deepEqual(h.engine.networks, [], 'no fork bridge')
    assert.deepEqual(h.engine.forkApps, [], 'no fork launched')
    await h.router.disposeRun('run-fork-a')
    assert.deepEqual(h.engine.removedVolumes, h.engine.volumes, 'the run S_0 is removed')
  }
})

const FORK_ENV = {
  DATABASE_URL: 'postgres://app:pw@db:5432/appdb',
  CACHE_URL: 'redis://cache:6379',
}
const OURS = { 'dev.kovo.lab': '1', 'dev.kovo.run': 'run-fork-a' }
const PROXY = { ...OURS, 'dev.kovo.role': 'proxy' }
const EXT = { ...OURS, 'dev.kovo.role': 'ext-sidecar' }
/** The live launch names the run's `kovo-net-sinkhole` (a booted lab always arms it). */
const RUN_SINKHOLE = {
  kind: 'lab_sinkhole',
  ip: '10.220.63.14',
} as LabContainerRunArgsInput['resolver']

test('bootedLabForks forks a sinkhole-armed booted Postgres lab: own sinkhole, bridged peers detached first', async t => {
  // ONLY this run's host-stamped relays (`dev.kovo.role` proxy / ext-sidecar) are bridged: app + postgres + sinkhole +
  // kovo-egress + kovo-ext, zero live compose siblings.
  const bridged = [
    { container: RUN_PROXY, aliases: ['kovo-egress'], labels: PROXY },
    { container: 'kovo-lab-ext-0011aabbcc', aliases: ['kovo-ext', 'mock-smtp'], labels: EXT },
  ]
  // This run's alias-free containers (its sinkhole, another fork's server clone) are dialed by no name: never bridged.
  const exempt = ['sinkhole', 'forkpg'].map(kind => ({
    container: `kovo-lab-${kind}-0011aabbcc`,
    aliases: [],
    labels: OURS,
  }))
  const sensorDir = scratchDir(t, 'kfz-')
  const events: { kind: string; detail: Record<string, unknown> }[] = []
  const forkResolver: ForkPgResolverPlan = {
    kind: 'fork_sinkhole',
    spec: {
      portability: ROOTFUL_DOCKER_PLAN,
      sensorDir,
      image: LAB_PROXY_IMAGE_DEFAULT,
      user: '10001:10001',
      emit: (kind, _message, detail) => events.push({ kind, detail }),
    },
  }
  const h = await routerHarness(t, FORK_ENV, [], [...bridged, ...exempt], RUN_SINKHOLE, {
    forkResolver,
  })
  const outcome = await h.router.portFor('run-fork-a').fork(AbortSignal.timeout(4_000), FRESH_STATE)
  assert.equal(outcome.kind, 'forked', JSON.stringify(outcome))
  if (outcome.kind !== 'forked') return
  assert.equal(outcome.fork.backend, 'cloned_server')
  const [forkNet] = h.engine.networks
  assert.ok(forkNet && h.engine.networks.length === 1)
  // The fork bridge's own sinkhole: hardened, ONLY on the fork bridge, pinned inside its block.
  const [sink] = h.engine.sinkholes
  assert.ok(sink && h.engine.sinkholes.length === 1)
  assertSandboxRuleArgv(sink, 'relay')
  assert.deepEqual(flagValues(sink, '--network'), [forkNet])
  const [ip] = flagValues(sink, '--ip')
  assert.ok(ip !== undefined && ip !== '10.220.63.14', 'never the run sinkhole address')
  const bound = events.find(e => e.kind === 'lab.net_sinkhole.bound')
  assert.equal(bound?.detail.ip, ip, 'the run witness sink hears the fork sinkhole')
  const [sensorMount] = flagValues(sink, '--mount')
  const sensorSubdir = /source=([^,]+),/.exec(sensorMount ?? '')?.[1] ?? ''
  assert.ok(sensorSubdir.startsWith(`${sensorDir}/f`), 'a private sensor dir under the run plane')
  // The fork names it with `--dns` and runs only on its bridge.
  const run = h.calls.find(argv => argv[0] === 'run' && argv.includes('dev.kovo.role=fork'))
  assert.ok(run)
  assertSandboxRuleArgv(run, 'lab')
  assert.deepEqual(flagValues(run, '--dns'), [ip])
  assert.deepEqual(flagValues(run, '--network'), [forkNet])
  // Every bridgeable peer joins under exactly its live aliases; the live server and its tap never do.
  const joins = h.engine.connects.filter(argv => argv.includes('--alias'))
  assert.equal(
    h.engine.connects.length,
    joins.length,
    'the bridged proxy is the ingress: joined once',
  )
  assert.deepEqual(
    joins,
    [...bridged]
      .sort((a, b) => idOf(a.container).localeCompare(idOf(b.container)))
      .map(p => [
        'network',
        'connect',
        ...p.aliases.flatMap(a => ['--alias', a]),
        forkNet,
        idOf(p.container),
      ]),
  )
  for (const live of [LIVE_PG.container, TAP.container, ...exempt.map(p => p.container)])
    assert.ok(
      !h.engine.connects.some(argv => argv.includes(live) || argv.includes(idOf(live))),
      `${live} never joins the fork bridge`,
    )
  const sinkName = sink[sink.indexOf('--name') + 1]!
  assert.ok(readLabRunRecord(h.stateDir, 'run-fork-a')?.containerNames.includes(sinkName))

  await h.router.disposeRun('run-fork-a')
  const rmAt = h.calls.findIndex(a => a[0] === 'network' && a[1] === 'rm' && a.includes(forkNet))
  for (const { container } of bridged) {
    const detach = ['network', 'disconnect', '--force', forkNet, idOf(container)]
    const at = h.calls.findIndex(a => a.join(' ') === detach.join(' '))
    assert.ok(at >= 0 && at < rmAt, `${container} is detached before the bridge is removed`)
  }
  assert.deepEqual(h.engine.removedNetworks, [forkNet])
  assert.ok(h.calls.some(a => a[0] === 'container' && a[1] === 'rm' && a.includes(sinkName)))
  assert.equal(existsSync(sensorSubdir), false, 'the fork sensor dir is removed')
  assert.deepEqual(readLabRunRecord(h.stateDir, 'run-fork-a')?.containerNames, [PRIMARY.name])
})

test('bootedLabForks still refuses a fork whose bridge can never carry a peer or the live sinkhole', async t => {
  const check = async (
    label: string,
    h: Awaited<ReturnType<typeof routerHarness>>,
    reason: 'fork_peers_unattested' | 's0_freeze_refused' = 'fork_peers_unattested',
  ) => {
    assert.deepEqual(
      bareRefusal(
        await h.router.portFor('run-fork-a').fork(AbortSignal.timeout(2_000), FRESH_STATE),
      ),
      { kind: 'unavailable', reason },
      label,
    )
    assert.deepEqual(h.engine.networks, [], `${label}: no fork bridge`)
    assert.deepEqual(h.engine.dumps, [], `${label}: the live server was never dumped`)
    assert.deepEqual(h.engine.forkApps, [], `${label}: no fork launched`)
    await h.router.disposeRun('run-fork-a')
    assert.deepEqual(h.engine.removedVolumes, h.engine.volumes, `${label}: the run S_0 is removed`)
  }
  // The live launch names the run sinkhole, but the run's sensors cannot re-arm one for the fork bridge.
  const unarmed = await routerHarness(t, FORK_ENV, [], [], RUN_SINKHOLE)
  await check('unarmed sinkhole', unarmed)
  const foreign = { ...OURS, 'dev.kovo.run': 'run-x' }
  for (const peer of [
    // Another Kovo run's containers (alias-free or not) are never this run's to bridge, and leave with that run.
    { container: 'kovo-lab-relay-ffff', aliases: [], labels: foreign },
    { container: 'kovo-lab-ext-ffff', aliases: ['kovo-ext'], labels: foreign },
  ])
    await check(peer.container, await routerHarness(t, FORK_ENV, [], [peer]))
  for (const peer of [
    // A front answering a live server name AND another: no clone replaces it, the bridge never carries it.
    { container: 'app-a-pgbouncer-1', aliases: ['db', 'pool'] },
    // This run's own container that is no service of the lab holds nothing of the target to copy.
    { container: 'kovo-lab-aux-0011aabbcc', aliases: ['aux'], labels: OURS },
    // A live-server tap front is never bridged, even with a bridge role stamped on it.
    { container: 'kovo-lab-dbtap-ffeeddccbb', aliases: ['db', 'pool'], labels: PROXY },
  ])
    await check(peer.container, await routerHarness(t, FORK_ENV, [], [peer]))
  // A live compose sibling answering only its own names (a pooler, a worker, a cache), unlabelled or booted by this run
  // without a bridge role: each can forward a fork's writes into a live server, so none is ever bridged. A fork gets its
  // own frozen copy or, as from this scripted engine that can freeze none, nothing.
  for (const peer of [
    { container: 'app-a-pgbouncer-2', aliases: ['pool'] },
    { container: 'app-a-worker-1', aliases: ['worker'] },
    {
      container: 'kovo-lab-cache-0011aabbcc',
      aliases: ['cache'],
      labels: { ...OURS, 'dev.kovo.service': 'cache' },
    },
    {
      container: 'kovo-lab-db2-0011aabbcc',
      aliases: ['reports-db'],
      labels: { ...OURS, 'dev.kovo.service': 'db2' },
    },
  ])
    await check(peer.container, await routerHarness(t, FORK_ENV, [], [peer]), 's0_freeze_refused')
  const uninspectable = { uninspectable: ['app-a-mystery-1'] }
  const mystery = await routerHarness(t, FORK_ENV, [], [], undefined, uninspectable)
  await check('uninspectable', mystery)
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
    portability: ROOTFUL_DOCKER_PLAN,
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
  const proxy = { proxyContainerName: RUN_PROXY, proxyDir: '/p' }
  const base = { healthTimeoutMs: 1_000, proxy } as const
  const target = { origin: 'http://127.0.0.1:18080', internalPort: 3000, healthPath: '/health' }
  const profile = newLabLaunchProfile({ fsSentinelMount: undefined, bootOrigins: new Map() })
  assert.equal(labForkTemplateOf({ ...base, profile: undefined, target }), undefined)
  assert.equal(labForkTemplateOf({ ...base, profile, target }), undefined)
  const runArgs = { ...runArgsInput({}), mountArgs: ['--tmpfs', '/data:rw,mode=0700'] }
  profile.primaryLaunch = { kind: 'launched', runArgs, container: PRIMARY }
  assert.equal(labForkTemplateOf({ ...base, profile, target: undefined }), undefined)
  assert.equal(labForkTemplateOf({ ...base, profile, target, proxy: undefined }), undefined)
  const template = labForkTemplateOf({ ...base, profile, target })
  assert.equal(template?.internalPort, 3000)
  assert.deepEqual([template?.proxyContainer, template?.proxyDir], [RUN_PROXY, '/p'])
  assert.deepEqual([template?.runArgs, template?.primaryContainer], [runArgs, PRIMARY])
})

function fakePlaneCaptures(): LabExtHostPlaneCaptures {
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
      envelopeFor: () => assert.fail(),
      envelopeSince: () => assert.fail(),
      status: () => assert.fail(),
      telemetry: () => assert.fail(),
      watchSecret: () => assert.fail(),
    },
    oidc: { signedSnapshot: () => assert.fail(), read: () => assert.fail() },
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
      host: NO_CLONE_HOST,
      endpoints: { oidc: endpoint, smtp: endpoint, http: endpoint },
      canonical: [],
      planeCaptures,
      sensorJournal: testRunSensorJournal(),
      close: async () => {
        closes += 1
      },
    },
    { kind: 'lab' },
    new AbortController().signal,
  )
  const bound = runner.extPlaneCapturesFor('run-ext-planes')
  assert.equal(bound.kind, 'bound')
  if (bound.kind === 'bound') {
    const { execObserver, ...hostPlanes } = bound.port
    assert.deepEqual(hostPlanes, planeCaptures)
    for (const plane of ['smtp', 'http', 'sensors', 'oidc'] as const)
      assert.equal(hostPlanes[plane], planeCaptures[plane], plane)
    assert.equal(
      typeof execObserver.fence,
      'function',
      'the run registry adds the exec observer fence',
    )
  }
  await runner.stopLabTarget('run-ext-planes')
  assert.equal(closes, 1)
  assert.equal(runner.extPlaneCapturesFor('run-ext-planes').kind, 'unbound')
  assert.deepEqual(
    bareRefusal(
      await runner
        .forkPortFor('run-ext-planes', { kind: 'lab' })
        .fork(AbortSignal.timeout(1_000), FRESH_STATE),
    ),
    {
      kind: 'unavailable',
      reason: 'template_retargeting',
    },
  )
})
