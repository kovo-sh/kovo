/**
 * Fork Isolation Leaks 5 + 6 (hermetic, no Docker, no internal mocks: the real routers over a scripted engine CLI
 * edge, `pgForkEngine` with zero live servers as a SQLite stack's engine).
 *
 * - ONE engine-agnostic admission (`admitIsolatedFork`, `servers: []` for a SQLite / pool universe): a booted or
 *   attached SQLite fork runs only on its own `--internal` bridge behind a one-way ingress relay, carries this run's
 *   own relays, and is `fork_peers_unreachable` beside an unattested live compose sibling (never joining the live
 *   network with it).
 * - Primary mounts: every shared live mount rides `readonly` on both launch paths (only the cloned data volume stays
 *   writable); an in-primary socket dir (a writable volume at a packaged socket dir) and a host socket dir bound in by
 *   its HOST source are `db_env_unrewritable`, whatever the universe's engine.
 * - Booted FS sentinel: an armed run's shared `<hostDir>/write` bind (writable in every live service) is swapped for a
 *   private per-fork dir at the same `writeDir`, so the fork is admitted (it would be refused sharing the live bind)
 *   and never mounts the live write dir; the read file stays `readonly`; dispose removes the private dir.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, realpathSync, rmSync, statSync } from 'node:fs'
import type { Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { ContainerSupervisor, writeLabRunRecord } from '../src/server/lab-runner.ts'
import { listenDisposableStream } from '../src/server/runtime/disposable-handles.ts'
import type { DbConnection } from '../src/server/runtime/lab/db-plant.ts'
import { LabAttachForkRouter } from '../src/server/runtime/lab/lab-attach-fork.ts'
import {
  admitIsolatedFork,
  primaryMountsOfArgs,
} from '../src/server/runtime/lab/lab-fork-pg-route.ts'
import { LabForkRouter } from '../src/server/runtime/lab/lab-fork-router.ts'
import type { LabForkOutcome, LabForkTemplate } from '../src/server/runtime/lab/lab-fork-router.ts'
import { LAB_FORK_SOCKET_FILE } from '../src/server/runtime/lab/lab-proxy-relay.ts'
import { LAB_LABELS, LAB_RELAY_ROLES } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import type { LabPrimaryVolume } from '../src/server/runtime/lab/lab-runner-base.ts'
import type {
  LabFsSentinelMount,
  LabUniverseForkHandle,
  LabUniversePort,
} from '../src/server/runtime/lab/lab-runner-types.ts'
import {
  buildLabFsSentinelMountArgs,
  mintLabFsSentinel,
} from '../src/server/runtime/lab/oss-onboarder.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { fromTest, listenDisposable } from './helpers/disposable.ts'
import { flagValues, idOf, pgForkEngine } from './helpers/pg-fork-server-engine.ts'
import type { PgForkEngineHost } from './helpers/pg-fork-server-engine.ts'

const RUN = 'run-leak56'
const NETWORK = 'kovo-lab-runleak-0011aabb'
const PRIMARY = { name: 'kovo-lab-app-aabbccdd00', id: idOf('kovo-lab-app-aabbccdd00') }
const VOLUME: LabPrimaryVolume = {
  kind: 'volume',
  volumeName: 'kovo-lab-data-runleak-app-aa11',
  volumeNonce: 'aa11',
  dataDir: '/app/data',
  baselineVolume: null,
  user: '10001:10001',
}
const CLONE: LabPrimaryVolume = { ...VOLUME, volumeName: 'kovo-lab-data-runleak-app-bb22' }
const LIVE_MOUNT = `type=volume,source=${VOLUME.volumeName},target=/app/data`
const CLONE_MOUNT = `type=volume,source=${CLONE.volumeName},target=/app/data`
const LIVE_SQLITE: DbConnection = {
  engine: 'sqlite',
  container: PRIMARY.id,
  file: '/app/data/app.db',
}
const FORK_SQLITE: DbConnection = {
  ...LIVE_SQLITE,
  file: '/app/data/kovo-fork-00112233aabbccdd.sqlite',
}
/** A live compose sibling the primary dials by service name (unlabelled, unattested): never on a fork's bridge. */
const SIBLING: PgForkEngineHost = { container: 'app-a-worker-1', aliases: ['worker'] }
/** This run's own host-stamped lab proxy (its `kovo-egress` sink): the one peer a fork bridge carries. */
const PROXY: PgForkEngineHost = {
  container: 'kovo-lab-proxy-0011aabb',
  aliases: ['kovo-egress'],
  labels: {
    [LAB_LABELS.lab]: '1',
    [LAB_LABELS.run]: RUN,
    [LAB_LABELS.role]: LAB_RELAY_ROLES.proxy,
  },
}
const signal = (): AbortSignal => AbortSignal.timeout(4_000)

function scratch(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** A fake warm-pool universe handing out one SQLite fork tuple; `drops` records each handle dispose. */
function poolOf(fork: DbConnection) {
  const drops: string[] = []
  const handle: LabUniverseForkHandle = {
    forkId: 'kovo-fork-00112233aabbccdd',
    backend: 'sqlite_tmpfs',
    connections: [fork],
    dispose: async () => void drops.push(handle.forkId),
  }
  const universe: Pick<LabUniversePort, 'start' | 'checkout' | 'disposeRun'> = {
    disposeRun: async () => {},
    start: async () => ({ kind: 'warm', backend: handle.backend, standby: 1 }),
    checkout: () => ({ kind: 'forked', handle, checkoutMs: 0, backend: handle.backend }),
  }
  return { universe, drops }
}

/** The fork primary's own `docker run` (labelled `role=fork`; never a relay, a clone or a `--rm` volume helper). */
const forkRunOf = (calls: readonly string[][]): string[] | undefined =>
  calls.find(a => a[0] === 'run' && !a.includes('--rm') && a.includes(`${LAB_LABELS.role}=fork`))

/** A booted volume-SQLite lab's `LabForkRouter`: `mountArgs` beyond the live data volume, an optional sentinel. */
async function booted(
  t: TestContext,
  opts: {
    readonly mountArgs?: readonly string[]
    readonly sentinel?: LabFsSentinelMount
    readonly peers?: readonly PgForkEngineHost[]
    readonly others?: readonly PgForkEngineHost[]
  },
) {
  const stateDir = scratch(t, 'kl56s-')
  const proxyDir = scratch(t, 'kl56p-')
  const engine = pgForkEngine({
    network: NETWORK,
    servers: [],
    peers: opts.peers,
    others: opts.others,
  })
  const calls: string[][] = []
  const docker: DockerRunner = async args => {
    calls.push([...args])
    return engine.answer(args) ?? ''
  }
  const supervisor = new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid })
  const now = Date.now()
  writeLabRunRecord(stateDir, {
    ...{ version: 1, runId: RUN, networkName: NETWORK, containerNames: [PRIMARY.name] },
    ...{
      containerIds: [PRIMARY.id],
      volumes: [],
      startedAt: now,
      updatedAt: now,
      pid: process.pid,
    },
  })
  await listenDisposableStream(
    fromTest(t),
    (socket: Socket) => socket.once('data', () => socket.end('HTTP/1.0 200 OK\r\n\r\n')),
    { socketPath: join(proxyDir, LAB_FORK_SOCKET_FILE) },
  )
  const exec = {
    run: async (argv: readonly string[]) => engine.answer(argv) ?? assert.fail(argv.join(' ')),
  }
  const pool = poolOf(FORK_SQLITE)
  const mountArgs = ['--mount', LIVE_MOUNT, ...(opts.mountArgs ?? [])]
  const template: LabForkTemplate = {
    runArgs: {
      ...{ containerName: PRIMARY.name, networkName: NETWORK, runId: RUN, serviceName: 'app' },
      ...{ imageName: 'kovo-lab-img-app-aabbccdd00:local', cmd: ['node', '/app/server.js'] },
      ...{
        internalPort: 8080,
        mountArgs,
        env: { DATABASE_URL: 'file:/app/data/app.db' },
        extraEnv: {},
      },
      ...{ memoryLimit: '512m', cpus: '1.0', pidsLimit: 128, user: '10001:10001', readOnly: true },
      ...{
        writableTmpfs: [],
        networkAliases: ['app'],
        extraLabels: { 'dev.kovo.owner-pid': '4242' },
      },
      resolver: { kind: 'engine_internal', reason: 'sinkhole_not_bound' },
      networkIdentity: { kind: 'service_aliases' },
    },
    primaryContainer: PRIMARY,
    primaryData: VOLUME,
    proxyDir,
    internalPort: 3000,
    healthPath: '/health',
    healthTimeoutMs: 3_000,
  }
  const router = new LabForkRouter({
    docker,
    exec,
    discover: async () => ({ kind: 'discovered', conns: [LIVE_SQLITE] }),
    volumes: { clone: async () => CLONE },
    supervisor,
    universe: pool.universe,
    templateFor: runId => (runId === RUN ? template : undefined),
    dbFronts: () => () => [],
    relayImage: { kind: 'lab_proxy_default' },
    forkResolverFor: () => ({ kind: 'engine_internal' }),
    fsSentinelFor: runId => (runId === RUN ? opts.sentinel : undefined),
  })
  t.after(() => router.disposeAll())
  const fork = (): Promise<LabForkOutcome> => router.portFor(RUN).fork(signal())
  return { router, engine, calls, drops: pool.drops, io: { docker, exec, supervisor }, fork }
}

const ATTACH_NETWORK = 'app-a_default'
const ATTACH_ORIGIN = 'http://127.0.0.1:18080'
const ATTACH_DATA = { Type: 'volume', Name: 'app-a_data', Destination: '/app/data', RW: true }

/** An attached volume-SQLite stack (`app-a`): the resolver, the primary inspect and the relay's loopback port. */
async function attached(
  t: TestContext,
  opts: {
    readonly mounts?: readonly Record<string, unknown>[]
    readonly peers?: readonly PgForkEngineHost[]
  },
) {
  const stateDir = scratch(t, 'kl56a-')
  const health = await listenDisposable(t, (_req, res) => res.end('ok'))
  const engine = pgForkEngine({ network: ATTACH_NETWORK, servers: [], peers: opts.peers })
  const calls: string[][] = []
  const ports = (port: string) => ({ '3000/tcp': [{ HostIp: '127.0.0.1', HostPort: port }] })
  const run = async (args: readonly string[]): Promise<string> => {
    calls.push([...args])
    const answered = engine.answer(args)
    if (answered !== undefined) return answered
    const [verb] = args
    if (verb === 'ps') return `${PRIMARY.id}\n`
    if (verb === 'inspect' && args[2]?.startsWith('[{{json .Id}}'))
      return JSON.stringify([PRIMARY.id, ports('18080'), { 'com.docker.compose.project': 'app-a' }])
    if (verb === 'inspect' && args[2] === '{{json .}}' && args.at(-1) === PRIMARY.id)
      return JSON.stringify({
        ...{ Id: PRIMARY.id, Name: `/${PRIMARY.name}`, Image: `sha256:${'c'.repeat(64)}` },
        Config: {
          Env: ['DATABASE_URL=file:/app/data/app.db'],
          Cmd: ['node', 'server.js'],
          User: '1000:1000',
        },
        Mounts: [ATTACH_DATA, ...(opts.mounts ?? [])],
        NetworkSettings: { Ports: ports('18080'), Networks: { [ATTACH_NETWORK]: {} } },
      })
    if (verb === 'inspect' && args[2] === '{{json .NetworkSettings.Ports}}')
      return JSON.stringify(ports(String(health.port)))
    return ''
  }
  const docker = run as DockerRunner
  const supervisor = new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid })
  const pool = poolOf(FORK_SQLITE)
  const router = new LabAttachForkRouter({
    exec: { run },
    discover: async () => ({ kind: 'discovered', conns: [LIVE_SQLITE] }),
    supervisor,
    universe: pool.universe,
    healthTimeoutMs: 3_000,
    relayImage: { kind: 'lab_proxy_default' },
    env: {},
  })
  t.after(() => router.disposeAll())
  const fork = (): Promise<LabForkOutcome> => router.portFor(RUN, ATTACH_ORIGIN).fork(signal())
  return { router, engine, calls, drops: pool.drops, fork }
}

/** The fork runs only on its own `--internal` bridge, unpublished, behind exactly one relay on the live network. */
function assertIsolated(
  calls: readonly string[][],
  engine: ReturnType<typeof pgForkEngine>,
  liveNetwork: string,
): string[] {
  const run = forkRunOf(calls)
  assert.ok(run, 'the fork primary launched')
  assertSandboxRuleArgv(run, 'lab')
  const [bridge] = engine.networks
  assert.match(bridge ?? '', /^kovo-lab-forknet-[0-9a-f]+$/)
  assert.deepEqual(
    flagValues(run, '--network'),
    [bridge],
    'only its own bridge, never the live network',
  )
  assert.ok(!run.includes('--publish'), 'the fork publishes nothing itself')
  const create = calls.find(a => a[0] === 'network' && a[1] === 'create')
  assert.ok(create?.includes('--internal'), 'the fork bridge is --internal')
  assert.equal(engine.relays.length, 1, 'one ingress relay')
  assert.deepEqual(flagValues(engine.relays[0] ?? [], '--network'), [liveNetwork])
  assert.ok(
    calls.some(
      a => a.join(' ') === `network connect ${bridge} ${nameOfRun(engine.relays[0] ?? [])}`,
    ),
    'the relay joins the fork bridge',
  )
  return run
}

const nameOfRun = (argv: readonly string[]): string => argv[argv.indexOf('--name') + 1] ?? ''

test('a booted SQLite fork runs on its own --internal bridge with an ingress relay, carrying only its run relays', async t => {
  const h = await booted(t, { peers: [PROXY] })
  const outcome = await h.fork()
  assert.equal(outcome.kind, 'forked', JSON.stringify(outcome))
  if (outcome.kind !== 'forked') return
  assertIsolated(h.calls, h.engine, NETWORK)
  assert.equal(
    h.engine.connects.length,
    2,
    'the run proxy and the relay are dual-homed onto the bridge',
  )
  assert.ok(h.engine.connects.some(a => a.includes(idOf(PROXY.container))))
  await outcome.fork.dispose()
  assert.deepEqual(
    h.engine.removedNetworks,
    h.engine.networks,
    'the bridge is reaped with the fork',
  )
  assert.deepEqual(h.drops, ['kovo-fork-00112233aabbccdd'])
})

test('an attached SQLite fork runs on its own --internal bridge behind a loopback-publishing relay', async t => {
  const h = await attached(t, {})
  const outcome = await h.fork()
  assert.equal(outcome.kind, 'forked', JSON.stringify(outcome))
  if (outcome.kind !== 'forked') return
  assertIsolated(h.calls, h.engine, ATTACH_NETWORK)
  assert.deepEqual(flagValues(h.engine.relays[0] ?? [], '--publish'), ['127.0.0.1:0:3000'])
  await outcome.fork.dispose()
  assert.deepEqual(h.drops, ['kovo-fork-00112233aabbccdd'])
})

test('a SQLite fork beside an unattested live compose sibling is refused on both paths, never launched', async t => {
  for (const make of [
    () => booted(t, { peers: [SIBLING] }),
    () => attached(t, { peers: [SIBLING] }),
  ]) {
    const h = await make()
    assert.deepEqual(await h.fork(), { kind: 'unavailable', reason: 'fork_peers_unreachable' })
    assert.equal(forkRunOf(h.calls), undefined, 'no fork primary launched')
    assert.deepEqual(h.engine.networks, [], 'no bridge created')
    assert.deepEqual(h.drops, ['kovo-fork-00112233aabbccdd'], 'the pool fork is dropped')
  }
})

test('every shared primary mount rides readonly on both paths; only the cloned data volume stays writable', async t => {
  const uploads = 'type=volume,source=kovo-lab-uploads-aa11,target=/app/uploads'
  const b = await booted(t, { mountArgs: ['--mount', uploads, '--tmpfs', '/run/app:rw'] })
  const forked = await b.fork()
  assert.equal(forked.kind, 'forked', JSON.stringify(forked))
  const run = forkRunOf(b.calls) ?? []
  assert.deepEqual(flagValues(run, '--mount'), [`${uploads},readonly`, CLONE_MOUNT])
  assert.ok(!run.some(a => a.includes(VOLUME.volumeName)), 'the live data volume is never mounted')

  const a = await attached(t, {
    mounts: [{ Type: 'bind', Source: '/srv/app-a/uploads', Destination: '/app/uploads', RW: true }],
  })
  const attachedFork = await a.fork()
  assert.equal(attachedFork.kind, 'forked', JSON.stringify(attachedFork))
  const mounts = flagValues(forkRunOf(a.calls) ?? [], '--mount')
  assert.ok(mounts.includes('type=bind,source=/srv/app-a/uploads,target=/app/uploads,readonly'))
  assert.ok(
    mounts.some(m => m.startsWith('type=volume,source=kovo-lab-vol-') && !m.endsWith(',readonly')),
    'the cloned data volume is the one writable mount',
  )
  assert.ok(
    !mounts.some(m => m.includes('source=app-a_data,')),
    'the live data volume is never mounted',
  )
})

test('an in-primary socket dir or a host socket dir bound by its source refuses a SQLite fork on both paths', async t => {
  const cases = [
    { argv: 'type=volume,source=kovo-lab-pooler-sock,target=/var/run/postgresql', host: false },
    { argv: 'type=bind,source=/var/run/postgresql,target=/sockets', host: true },
    { argv: 'type=bind,source=/run/mysqld,target=/srv/db-sock,readonly', host: true },
  ]
  for (const { argv, host } of cases) {
    const b = await booted(t, { mountArgs: ['--mount', argv] })
    assert.deepEqual(await b.fork(), { kind: 'unavailable', reason: 'db_env_unrewritable' }, argv)
    assert.equal(forkRunOf(b.calls), undefined)
    const fields = new Map(argv.split(',').map(f => [f.split('=')[0], f.split('=')[1] ?? 'true']))
    const mount = host
      ? {
          Type: 'bind',
          Source: fields.get('source'),
          Destination: fields.get('target'),
          RW: !fields.has('readonly'),
        }
      : { Type: 'volume', Name: fields.get('source'), Destination: fields.get('target'), RW: true }
    const a = await attached(t, { mounts: [mount] })
    assert.deepEqual(await a.fork(), { kind: 'unavailable', reason: 'db_env_unrewritable' }, argv)
    assert.equal(forkRunOf(a.calls), undefined)
    assert.deepEqual(a.drops, ['kovo-fork-00112233aabbccdd'])
  }
})

test('a booted fork with an armed FS sentinel gets its own write dir and is never refused for the live bind', async t => {
  const sentinel = mintLabFsSentinel({ baseDir: scratch(t, 'kl56f-') })
  t.after(() => rmSync(sentinel.hostDir, { recursive: true, force: true }))
  const sentinelArgs = buildLabFsSentinelMountArgs(sentinel)
  const liveWrite = realpathSync(join(sentinel.hostDir, 'write'))
  const liveRead = realpathSync(join(sentinel.hostDir, 'read'))
  // A live worker holds the same sentinel binds (the runner arms them on every service).
  const worker: PgForkEngineHost = {
    container: 'kovo-lab-worker-0011aabb',
    aliases: [],
    mounts: [
      { Type: 'bind', Source: liveRead, Destination: sentinel.readPath, RW: false },
      { Type: 'bind', Source: liveWrite, Destination: sentinel.writeDir, RW: true },
    ],
  }
  const h = await booted(t, { mountArgs: sentinelArgs, sentinel, others: [worker] })
  // The live launch's mounts verbatim would share the writable sentinel bind with the worker: refused.
  const verbatim = await admitIsolatedFork(h.io, {
    ...{ runId: RUN, networkName: NETWORK, primary: PRIMARY, servers: [], signal: signal() },
    primaryMounts: primaryMountsOfArgs(sentinelArgs),
    externalBridgePeerIds: new Set<string>(),
  })
  assert.deepEqual(verbatim, { kind: 'unavailable', reason: 'db_env_unrewritable' })

  const outcome = await h.fork()
  assert.equal(outcome.kind, 'forked', JSON.stringify(outcome))
  if (outcome.kind !== 'forked') return
  const mounts = flagValues(assertIsolated(h.calls, h.engine, NETWORK), '--mount')
  const [read, write] = sentinelArgs.filter((_a, i) => i % 2 === 1)
  assert.ok(mounts.includes(`${read}`), 'the read sentinel rides readonly, as live')
  assert.ok(read?.endsWith(',readonly'))
  assert.ok(!mounts.includes(write ?? ''), 'the live write bind is never mounted')
  assert.ok(!mounts.some(m => m.includes(`source=${liveWrite},`)))
  const own = mounts.find(m => m.includes(`target=${sentinel.writeDir}`)) ?? ''
  const forkDir = /source=([^,]+),/.exec(own)?.[1] ?? ''
  assert.ok(forkDir.startsWith(`${realpathSync(sentinel.hostDir)}/fork-`), own)
  assert.ok(!own.endsWith(',readonly'), 'the fork writes its own sentinel dir')
  assert.equal(
    statSync(forkDir).mode & 0o777,
    0o777,
    'any container uid writes it, like the live one',
  )
  await outcome.fork.dispose()
  assert.ok(!existsSync(forkDir), 'dispose removes the private sentinel dir')
  assert.ok(existsSync(liveWrite), 'the live sentinel write dir is untouched')
})
