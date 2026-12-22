/**
 * KOVO-NEXT-P5B-WIRE: live fork-universe routing and ext plane-capture plumbing (hermetic, < 5s, no Docker).
 *
 * - The REAL trusted proxy script (`LAB_PROXY_SCRIPT`, spawned on a scratch proxy dir) serves `fork.sock`: a host fork
 *   forwarder's `FORK <id>\n` preamble reaches only the host-written `fork-<id>.target` upstream (preamble stripped),
 *   an id with no target file is refused, and the live `target` file is never written.
 * - `rewriteForkDbEnv` keeps postgres env verbatim (`pg_cloned_server`), redirects named-volume sqlite env to the fork
 *   and fails closed (`db_env_unrewritable`, `sqlite_tmpfs_unshareable`) when redirection cannot be guaranteed.
 * - The fork primary argv passes `assertSandboxRuleArgv` (non-root, `--cap-drop ALL`, `no-new-privileges`,
 *   `--read-only`, no live alias, no published port, `dev.kovo.role=fork`, no `--add-host`); an isolated fork joins
 *   only its own bridge on the engine resolver.
 * - `LabForkRouter` launches a fork end to end over a scripted engine + stub `fork.sock` (post-merge P0s
 *   pmr-d8a840a8da5e / pmr-b34233a91d63): the live server is frozen ONCE (`pg_dumpall` -> `S_0` volume, the warm DB
 *   pool never started, so no template database is minted on the live server), the fork runs ONLY on its own
 *   `--internal` bridge where a hardened clone answers every name of the live server AND its `kovo-db-tap` front,
 *   `fork-<id>.target` names the one-way ingress relay, the env rides verbatim, teardown reaps fork + relay + clone +
 *   bridge + volumes, a primary sharing a PostgreSQL socket dir / mount source is refused without any fork launch,
 *   and so is one launched with the run's sinkhole resolver or whose live network holds a peer the bridge lacks.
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
import type { LabUniversePort } from '../src/server/runtime/lab/lab-runner-types.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { listenDisposableStream } from '../src/server/runtime/disposable-handles.ts'
import type { DisposableStreamListener } from '../src/server/runtime/disposable-handles.ts'
import { fromTest, spawnDisposable } from './helpers/disposable.ts'
import { flagValues, pgForkEngine } from './helpers/pg-fork-server-engine.ts'
import type { PgForkEngineHost } from './helpers/pg-fork-server-engine.ts'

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
    kind: 'pg_cloned_server',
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
  assert.equal(rewrite.kind, 'pg_cloned_server')
  if (rewrite.kind !== 'pg_cloned_server') return
  const network = {
    kind: 'isolated',
    name: 'kovo-lab-forknet-001122aabbcc',
    resolver: { kind: 'engine_internal', reason: 'sinkhole_not_bound' },
  } as const
  const argv = buildLabForkRunArgs(
    { runArgs: runArgsInput({ DATABASE_URL: 'x' }) },
    'kovo-lab-fork-001122aabbcc',
    { ...rewrite, mountArgs: [], network },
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
  assert.deepEqual(flagValues(flags, '--network'), [network.name])
  assert.ok(!flags.includes('--dns'))
  const live = buildLabForkRunArgs(
    { runArgs: runArgsInput({ DATABASE_URL: 'x' }) },
    'kovo-lab-fork-001122aabbcc',
    { ...rewrite, mountArgs: [], network: { kind: 'live' } },
  )
  assert.deepEqual(flagValues(live, '--network'), [runArgsInput({}).networkName])
  // A bridge-IPv4 pin is never admitted any more (SANDBOX-RULE): `--add-host` is loopback-only.
  assert.throws(() =>
    assertSandboxRuleArgv(
      [...argv.slice(0, 2), '--add-host', 'db:172.18.0.200', ...argv.slice(2)],
      'lab',
    ),
  )
})

/** The live server answers only its container name; its `kovo-db-tap` front answers the service alias `db`. */
const TAP = { container: 'kovo-lab-dbtap-0123456789ab', aliases: ['db'] }

async function routerHarness(
  t: TestContext,
  env: Record<string, string>,
  mountArgs: readonly string[] = [],
  peers: readonly PgForkEngineHost[] = [],
  resolver: LabContainerRunArgsInput['resolver'] = {
    kind: 'engine_internal',
    reason: 'sinkhole_not_bound',
  },
) {
  const stateDir = scratchDir(t, 'kfs-')
  const proxyDir = scratchDir(t, 'kfd-')
  const calls: string[][] = []
  const engine = pgForkEngine({
    network: 'kovo-lab-runfork-0011aabb',
    servers: [{ container: LIVE_PG.container, aliases: [] }],
    fronts: [TAP],
    peers,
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
  // ONE `S_0` per Postgres universe (its frozen server): the warm DB pool is never started nor checked out.
  const universe: Pick<LabUniversePort, 'start' | 'checkout'> = {
    start: () => assert.fail('a Postgres universe never starts the warm DB pool'),
    checkout: () => assert.fail('a Postgres fork never checks out a pool fork'),
  }
  const template: LabForkTemplate = {
    runArgs: { ...runArgsInput(env), mountArgs: [...mountArgs], resolver },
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
    universe,
    templateFor: runId => (runId === 'run-fork-a' ? template : undefined),
    dbFronts: runId => names =>
      runId === 'run-fork-a' && names.includes(LIVE_PG.container) ? [TAP.container] : [],
    relayImage: { kind: 'lab_proxy_default' },
  })
  t.after(() => router.disposeAll())
  return { router, calls, preambles, engine, stateDir, proxyDir }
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
  // The live server was frozen once (`pg_dumpall` through its own client) into a labelled `S_0` volume.
  assert.equal(h.engine.dumps.length, 1)
  // A superuser identity dumps its role password hashes: the clone authenticates exactly like the live server.
  assert.ok(!h.engine.dumps[0]?.includes('--no-role-passwords'))
  const [s0Init] = h.engine.s0Inits
  assert.ok(s0Init && h.engine.s0Inits.length === 1)
  assertSandboxRuleArgv(s0Init, 'lab')
  assert.deepEqual(flagValues(s0Init, '--network'), ['none'])
  // ONE fork bridge (`--internal`, run-labelled) holds the clone, the fork and (second leg) the relay.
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
  assert.deepEqual(fork.connections, [{ ...LIVE_PG, container: cloneName }])
  // The fork runs ONLY on its bridge with the env verbatim; nothing pins a live name.
  const run = h.calls.find(argv => argv[0] === 'run' && argv.includes('dev.kovo.role=fork'))
  assert.ok(run)
  assertSandboxRuleArgv(run, 'lab')
  assert.deepEqual(flagValues(run, '--network'), [forkNet])
  assert.ok(run.includes('DATABASE_URL=postgres://app:pw@db:5432/appdb'), 'env rides verbatim')
  assert.ok(!run.includes('--add-host') && !run.includes('--dns'))
  assert.equal(fork.backend, 'pg_cloned_server')
  // One-way ingress: the relay starts on the live network, then joins the bridge; the target file names it.
  const [relay] = h.engine.relays
  assert.ok(relay && h.engine.relays.length === 1)
  assertSandboxRuleArgv(relay, 'relay')
  assert.deepEqual(flagValues(relay, '--network'), ['kovo-lab-runfork-0011aabb'])
  assert.ok(!relay.includes('--publish'))
  const relayName = relay[relay.indexOf('--name') + 1]!
  assert.deepEqual(JSON.parse(relay.at(-1)!), {
    listenPort: 3000,
    targetHost: '10.89.0.10',
    targetPort: 3000,
  })
  assert.deepEqual(h.engine.connects, [['network', 'connect', forkNet, relayName]])
  const order = (name: string): number => h.calls.findIndex(a => a[0] === 'run' && a.includes(name))
  assert.ok(order(cloneName) < order(fork.containerName), 'the clone runs before the fork')
  assert.ok(order(fork.containerName) < order(relayName), 'the relay dials the started fork')
  // No template database is ever minted on the live server: its only exec is the one `S_0` dump (and SHOWs).
  assert.ok(!h.calls.some(argv => argv.some(a => a.includes('CREATE DATABASE'))))
  const { forkId } = fork
  assert.match(forkId, /^kovo-pgfork-[0-9a-f]{16}$/)
  assert.deepEqual(h.preambles, [`FORK ${forkId} -> ${relayName}:3000`])
  const record = readLabRunRecord(h.stateDir, 'run-fork-a')
  for (const name of [fork.containerName, relayName, cloneName])
    assert.ok(record?.containerNames.includes(name), `${name} is named write-ahead`)

  await h.router.disposeRun('run-fork-a')
  assert.equal(existsSync(join(h.proxyDir, `fork-${forkId}.target`)), false)
  for (const name of [fork.containerName, relayName, cloneName])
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

test('LabForkRouter refuses a primary sharing a PostgreSQL socket dir or mount source, before any fork launch', async t => {
  const shared: (readonly string[])[] = [
    ['--mount', 'type=volume,source=pg-sockets,target=/var/run/postgresql'],
    ['--mount', `type=volume,source=${LIVE_PG.container}-data,target=/srv/pgdata,readonly`],
  ]
  for (const mountArgs of shared) {
    const h = await routerHarness(t, { DATABASE_URL: 'postgres://app:pw@db:5432/appdb' }, mountArgs)
    assert.deepEqual(await h.router.portFor('run-fork-a').fork(AbortSignal.timeout(2_000)), {
      kind: 'unavailable',
      reason: 'db_env_unrewritable',
    })
    assert.deepEqual(h.engine.networks, [], 'no fork bridge')
    assert.deepEqual(h.engine.forkApps, [], 'no fork launched')
    await h.router.disposeRun('run-fork-a')
    assert.deepEqual(h.engine.removedVolumes, h.engine.volumes, 'the run S_0 is removed')
  }
})

test('LabForkRouter refuses an isolated fork that would lose a live peer or the run sinkhole', async t => {
  const env = { DATABASE_URL: 'postgres://app:pw@db:5432/appdb', CACHE_URL: 'redis://cache:6379' }
  const ours = { 'dev.kovo.lab': '1', 'dev.kovo.run': 'run-fork-a' }
  // A primary launched with the run's sinkhole resolver: its Layer 6C witnesses never reach a fork bridge.
  const sinkhole = {
    kind: 'lab_sinkhole',
    ip: '10.220.63.14',
  } as LabContainerRunArgsInput['resolver']
  const armed = await routerHarness(t, env, [], [], sinkhole)
  assert.deepEqual(await armed.router.portFor('run-fork-a').fork(AbortSignal.timeout(2_000)), {
    kind: 'unavailable',
    reason: 'fork_peers_unreachable',
  })
  assert.deepEqual(armed.engine.networks, [], 'no fork bridge')
  await armed.router.disposeRun('run-fork-a')
  // Peers the primary dials by a service name, none of them on a fork bridge.
  for (const peer of [
    // A compose sibling.
    { container: 'kovo-lab-cache-0011aabbcc', aliases: ['cache'], labels: ours },
    // The run's own lab proxy: its `kovo-egress` sink.
    { container: 'kovo-lab-proxy-0011aabbcc', aliases: ['kovo-egress'], labels: ours },
    // The run's `kovo-ext` capture pipe.
    { container: 'kovo-lab-ext-0011aabbcc', aliases: ['kovo-ext', 'mock-smtp'], labels: ours },
    // An alias-free container of ANOTHER run is not this run's own.
    { container: 'kovo-lab-relay-ffff', aliases: [], labels: { ...ours, 'dev.kovo.run': 'run-x' } },
  ]) {
    const h = await routerHarness(t, env, [], [peer])
    assert.deepEqual(
      await h.router.portFor('run-fork-a').fork(AbortSignal.timeout(2_000)),
      { kind: 'unavailable', reason: 'fork_peers_unreachable' },
      peer.container,
    )
    assert.deepEqual(h.engine.networks, [], 'no fork bridge')
    assert.deepEqual(h.engine.forkApps, [], 'no fork launched')
    await h.router.disposeRun('run-fork-a')
    assert.deepEqual(h.engine.removedVolumes, h.engine.volumes, 'the run S_0 is removed')
  }
  // Clean twin: this run's alias-free containers (another fork's relay or primary) are dialed by no service name.
  const infra = ['forkrelay', 'fork'].map(kind => ({
    container: `kovo-lab-${kind}-0011aabbcc`,
    aliases: [],
    labels: ours,
  }))
  const twin = await routerHarness(t, env, [], infra)
  const outcome = await twin.router.portFor('run-fork-a').fork(AbortSignal.timeout(4_000))
  assert.equal(outcome.kind, 'forked', JSON.stringify(outcome))
  await twin.router.disposeRun('run-fork-a')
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
    new AbortController().signal,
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
