/**
 * Fork Isolation Leaks 5 + 6 (hermetic, no Docker, no internal mocks: the real routers, the real SQLite freeze and the
 * real volume clone over a scripted engine CLI edge, `pgForkEngine` with zero live servers as a SQLite stack's engine;
 * host binds and unix sockets are real inodes).
 *
 * - ONE engine-agnostic admission (`admitIsolatedFork`, `servers: []` for a SQLite universe): a booted or
 *   attached SQLite fork runs only on its own `--internal`, IPv6-less bridge behind the run's `fork.sock` proxy, carries
 *   this run's own relays, and gets its own frozen copy of an unattested live peer on ANY network of the primary.
 * - Primary mounts: every mount of the live primary (volume, anonymous `VOLUME`, host bind; read-only included) is the
 *   fork's own clone on both launch paths, never a `readonly` share (a unix socket connects through one), but a named
 *   volume the primary holds read-only and no container writes: that one is mounted as is, `readonly`.
 * - Refused `live_mount_shared` (`fork_mounts_unattested` when only another, unlabelled container proves it), whatever the universe's engine (a bind on an engine on another host:
 *   `engine_unforkable`): a packaged or host socket dir, a read-only host path the primary writes under another one.
 * - Not refused: one volume mounted read-only and writable by the primary (its fork mounts one copy at both places), and a
 *   mount shared with a stopped container (every fork starts from the one copy made while it was stopped).
 * - FS sentinel: an armed run's shared `<hostDir>/write` bind (writable in every live service) is swapped for a private
 *   per-fork dir at the same `writeDir`, named on the fork (`fsSentinel`) for the prove host; dispose removes it.
 */
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { ContainerSupervisor, writeLabRunRecord } from '../src/server/lab-runner.ts'
import { listenDisposableStream } from '../src/server/runtime/disposable-handles.ts'
import { LabForkMountCache } from '../src/server/runtime/lab/lab-fork-mount-cache.ts'
import type { DbConnection } from '../src/server/runtime/lab/db-plant.ts'
import { admitIsolatedFork } from '../src/server/runtime/lab/lab-fork-pg-route.ts'
import { readableMountsOfArgs } from '../src/server/runtime/lab/lab-fork-mount-argv.ts'
import type { LabForkTemplate } from '../src/server/runtime/lab/lab-fork-adapter-booted.ts'
import type { LabForkOutcome } from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import { LAB_LABELS, LAB_RELAY_ROLES } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import type { LabPrimaryVolume } from '../src/server/runtime/lab/lab-runner-base.ts'
import type { LabFsSentinelMount } from '../src/server/runtime/lab/lab-runner-types.ts'
import {
  buildLabFsSentinelMountArgs,
  mintLabFsSentinel,
} from '../src/server/runtime/lab/oss-onboarder.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import {
  CANNED_OK,
  serveForkSocket,
  withForkIngress,
  loopbackApp,
} from './helpers/fork-ingress-engine.ts'
import { fromTest, listenDisposable } from './helpers/disposable.ts'
import { labUniverseLedger } from './helpers/lab-universe-ledger.ts'
import { mysqlForkEngine } from './helpers/mysql-fork-server-engine.ts'
import { flagValues, idOf, pgForkEngine } from './helpers/pg-fork-server-engine.ts'
import type { PgForkEngineHost } from './helpers/pg-fork-server-engine.ts'
import { S0Ledger } from '../src/server/runtime/lab/lab-s0-forkability.ts'
import { hostForkIo } from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'
import { bareRefusal } from './helpers/bare-refusal.ts'
import { hostAttachForks, hostBootedForks, FRESH_STATE } from './helpers/fork-db-ports.ts'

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
const LIVE_MOUNT = `type=volume,source=${VOLUME.volumeName},target=/app/data`
const LIVE_SQLITE: DbConnection = {
  engine: 'sqlite',
  container: PRIMARY.id,
  file: '/app/data/app.db',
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
const REFUSED = { kind: 'unavailable', reason: 'live_mount_shared' } as const
/** A share no running compose service proves, or a stack that changed under a target attested forkable. */
const MOVED = { kind: 'unavailable', reason: 'fork_mounts_unattested' } as const
const REMOTE = { kind: 'unavailable', reason: 'engine_unforkable' } as const
/** The scripted engine cannot run the root-daemon helpers a sibling freeze needs. */
const UNFREEZABLE_PEER = { kind: 'unavailable', reason: 's0_freeze_refused' } as const
const UNATTESTED_PEER = { kind: 'unavailable', reason: 'fork_peers_unattested' } as const

function scratch(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** A real host dir holding one regular file, as a bind source. */
function hostDir(t: TestContext): string {
  const dir = realpathSync(scratch(t, 'kl56h-'))
  mkdirSync(join(dir, 'sub'))
  writeFileSync(join(dir, 'sub', 'app.conf'), 'x=1\n')
  return dir
}

/** A live unix socket listening at `socketPath` until the test ends (or `close` runs). */
const liveSocket = (t: TestContext, socketPath: string) =>
  listenDisposableStream(fromTest(t), socket => socket.end(), { socketPath })

/** The run's `S_0` snapshot left the live data dir again: nothing the run minted leaks. */
function assertPoolDropped(calls: readonly string[][]): void {
  const { frozen, dropped } = labUniverseLedger(calls)
  assert.ok(frozen.length > 0, 'the run froze an S_0')
  assert.deepEqual(dropped, frozen, 'the snapshot is removed')
}

/** Refused before the live database was read: the run wrote no snapshot into the live data dir. */
const assertNothingFrozen = (calls: readonly string[][]): void =>
  assert.deepEqual(
    labUniverseLedger(calls).frozen,
    [],
    'no snapshot of the live database was taken',
  )

/** The fork primary's own `docker run` (labelled `role=fork`; never a relay, a clone or a `--rm` volume helper). */
const forkRunOf = (calls: readonly string[][]): string[] | undefined =>
  calls.find(
    a =>
      (a[0] === 'run' || a[0] === 'create') &&
      !a.includes('--rm') &&
      a.includes(`${LAB_LABELS.role}=fork`),
  )

/** A booted volume-SQLite lab's `bootedLabForks`: `mountArgs` beyond the live data volume, an optional sentinel. */
async function booted(
  t: TestContext,
  opts: {
    readonly mountArgs?: readonly string[]
    readonly env?: Record<string, string>
    readonly sentinel?: LabFsSentinelMount
    readonly peers?: readonly PgForkEngineHost[]
    readonly others?: readonly PgForkEngineHost[]
    readonly stopped?: readonly PgForkEngineHost[]
    readonly engineHost?: string
    /** Runs before the engine answers each argv. */
    readonly before?: (argv: readonly string[]) => Promise<void>
  },
) {
  const stateDir = scratch(t, 'kl56s-')
  const proxyDir = scratch(t, 'kl56p-')
  const engine = pgForkEngine({
    network: NETWORK,
    servers: [],
    peers: opts.peers,
    others: opts.others,
    stopped: opts.stopped,
    engineHost: opts.engineHost,
    primary: { ...PRIMARY, mountArgs: ['--mount', LIVE_MOUNT, ...(opts.mountArgs ?? [])] },
  })
  const mountArgs = ['--mount', LIVE_MOUNT, ...(opts.mountArgs ?? [])]
  const calls: string[][] = []
  // The pool's own `sqlite3` / `rm` execs in the primary answer nothing, like the real CLI.
  const engineCli: DockerRunner = async args => {
    calls.push([...args])
    await opts.before?.(args)
    return engine.answer(args) ?? ''
  }
  const { docker } = withForkIngress(fromTest(t), engineCli, CANNED_OK)
  const supervisor = new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid })
  supervisor.registerActiveRun(RUN, await activeState(t))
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
  await serveForkSocket(fromTest(t), proxyDir, CANNED_OK)
  const exec = { run: (argv: readonly string[]) => docker([...argv]), readSession: HERMETIC_READS }
  const template: LabForkTemplate = {
    runArgs: {
      ...{ containerName: PRIMARY.name, networkName: NETWORK, runId: RUN, serviceName: 'app' },
      ...{ imageName: 'kovo-lab-img-app-aabbccdd00:local', cmd: ['node', '/app/server.js'] },
      ...{
        internalPort: 8080,
        mountArgs,
        env: { DATABASE_URL: 'file:/app/data/app.db', ...opts.env },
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
    proxyContainer: PROXY.container,
    proxyDir,
    liveOrigin: 'http://127.0.0.1:18080',
    internalPort: 3000,
    healthPath: '/health',
    healthTimeoutMs: 3_000,
  }
  const router = hostBootedForks({
    watchForkSensors: async () => async () => undefined,
    s0: new S0Ledger(),
    docker,
    exec,
    discover: async () => ({ kind: 'discovered', conns: [LIVE_SQLITE] }),
    supervisor,
    templateFor: runId => (runId === RUN ? template : undefined),
    dbFronts: () => () => [],
    relayImage: { kind: 'lab_proxy_default' },
    forkResolverFor: () => ({ kind: 'engine_internal' }),
    fsSentinelFor: runId => (runId === RUN ? opts.sentinel : undefined),
  })
  t.after(() => router.disposeAll())
  const port = router.portFor(RUN)
  const fork = (): Promise<LabForkOutcome> => port.fork(signal(), FRESH_STATE)
  return { router, engine, calls, io: hostForkIo({ docker, exec, supervisor }), port, fork }
}

/** The booted run as the supervisor tracks it: the primary service the data volume clone is named after. */
async function activeState(
  t: TestContext,
): Promise<Parameters<ContainerSupervisor['registerActiveRun']>[1]> {
  const { server: forwarder } = await listenDisposable(t, (_req, res) => res.end())
  return {
    handle: {
      ...{ targetId: 'target', runId: RUN, networkName: NETWORK, containerName: PRIMARY.name },
      ...{ containerNames: [PRIMARY.name], containerIp: '127.0.0.1', imageName: '', origin: '' },
      ...{ baseUrls: {}, hostPort: 1, internalPort: 3000, healthPath: '/health' },
      ...{ sanitizedRepoDir: '', seededPersonas: [], startedAt: 1, stop: async () => undefined },
    },
    labConfig: {},
    primaryService: { name: 'app' },
    ...{ builtImages: [], containerNames: [PRIMARY.name], containerIds: [PRIMARY.id], volumes: [] },
    forwarder,
    proxyContainerName: '',
    proxyDir: '',
  }
}

const ATTACH_NETWORK = 'app-a_default'
const ATTACH_ORIGIN = 'http://127.0.0.1:18080'
const ATTACH_DATA = { Type: 'volume', Name: 'app-a_data', Destination: '/app/data', RW: true }

interface AttachedOptions {
  readonly mounts?: readonly Record<string, unknown>[]
  readonly env?: readonly string[]
  readonly peers?: readonly PgForkEngineHost[]
  readonly stopped?: readonly PgForkEngineHost[]
  readonly engineHost?: string
  readonly sentinel?: LabFsSentinelMount
  /** The stack's DB is this MySQL server instead of the primary's own SQLite file. */
  readonly mysql?: boolean
  /** Members of `app-a_edge`, a second network the primary joins. */
  readonly edge?: readonly string[]
}

const MYSQL_SERVER: PgForkEngineHost = { container: 'app-a-db-1', aliases: ['db'] }
const LIVE_MYSQL: DbConnection = {
  engine: 'mysql',
  container: MYSQL_SERVER.container,
  user: 'app',
  database: 'app',
  auth: { kind: 'password_env', password: 'app_pw' },
}
const EDGE_NETWORK = 'app-a_edge'

/** An attached stack (`app-a`, volume SQLite unless `mysql`): the resolver, the primary inspect. */
async function attached(t: TestContext, opts: AttachedOptions) {
  const stateDir = scratch(t, 'kl56a-')
  const health = await listenDisposable(t, (_req, res) => res.end('ok'))
  const shape = {
    network: ATTACH_NETWORK,
    peers: opts.peers,
    stopped: opts.stopped,
    engineHost: opts.engineHost,
  }
  const engine = opts.mysql
    ? mysqlForkEngine({ ...shape, servers: [MYSQL_SERVER], flavor: 'mysql' })
    : pgForkEngine({ ...shape, servers: [] })
  const networks = opts.edge === undefined ? [ATTACH_NETWORK] : [ATTACH_NETWORK, EDGE_NETWORK]
  const calls: string[][] = []
  const ports = (port: string) => ({ '3000/tcp': [{ HostIp: '127.0.0.1', HostPort: port }] })
  const run = async (args: readonly string[]): Promise<string> => {
    calls.push([...args])
    const answered = engine.answer(args)
    if (args[0] === 'ps' && answered !== undefined)
      return [answered.trim(), ...(opts.edge ?? []).map(idOf)].join('\n')
    if (answered !== undefined) return answered
    const [verb] = args
    const target = args.at(-1) ?? ''
    if (verb === 'ps') return `${PRIMARY.id}\n`
    if (verb === 'inspect' && args[4]?.startsWith('[{{json .Id}}'))
      return JSON.stringify([PRIMARY.id, ports('18080'), { 'com.docker.compose.project': 'app-a' }])
    if (verb === 'inspect' && args[4] === '{{json .}}' && target === PRIMARY.id)
      return JSON.stringify({
        ...{ Id: PRIMARY.id, Name: `/${PRIMARY.name}`, Image: `sha256:${'c'.repeat(64)}` },
        State: { Status: 'running', Running: true },
        Config: {
          Env: opts.env ?? ['DATABASE_URL=file:/app/data/app.db'],
          Cmd: ['node', 'server.js'],
          User: '1000:1000',
        },
        Mounts: [...(opts.mysql ? [] : [ATTACH_DATA]), ...(opts.mounts ?? [])],
        NetworkSettings: {
          Ports: ports('18080'),
          Networks: Object.fromEntries(networks.map(n => [n, {}])),
        },
      })
    // A second network's members: engine ids the primary dials there, each on that network only.
    if (verb === 'network' && args[1] === 'inspect' && target === EDGE_NETWORK)
      return JSON.stringify(
        Object.fromEntries(
          [PRIMARY.name, ...(opts.edge ?? [])].map(name => [idOf(name), { Name: name }]),
        ),
      )
    const edge = (opts.edge ?? []).find(name => idOf(name) === target)
    if (verb === 'inspect' && args[4] === '{{json .}}' && edge !== undefined)
      return JSON.stringify({
        ...{ Id: target, Name: `/${edge}`, Config: { Labels: {} }, Mounts: [] },
        NetworkSettings: { Networks: { [EDGE_NETWORK]: { Aliases: ['edge'] } } },
      })
    if (verb === 'inspect' && args[4] === '{{json .NetworkSettings.Networks}}')
      return JSON.stringify({ [ATTACH_NETWORK]: {} })
    return ''
  }
  const ingress = withForkIngress(fromTest(t), args => run(args), loopbackApp(health.port))
  const { docker } = ingress
  const supervisor = new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid })
  const conn = opts.mysql ? LIVE_MYSQL : LIVE_SQLITE
  const router = hostAttachForks({
    watchForkSensors: async () => async () => undefined,
    s0: new S0Ledger(),
    docker,
    exec: { run: (argv, on) => docker([...argv], on), readSession: HERMETIC_READS },
    discover: async () => ({ kind: 'discovered', conns: [conn] }),
    supervisor,
    healthTimeoutMs: 3_000,
    fsSentinelFor: () => opts.sentinel,
    relayImage: { kind: 'lab_proxy_default' },
    env: {},
  })
  t.after(() => router.disposeAll())
  const port = router.portFor(RUN, ATTACH_ORIGIN)
  const fork = (): Promise<LabForkOutcome> => port.fork(signal(), FRESH_STATE)
  return { router, engine, calls, ingress, port, fork }
}

/** Refused with `outcome` before anything launched: no fork primary, no bridge. */
async function assertRefused(
  h: Pick<Awaited<ReturnType<typeof attached>>, 'fork' | 'calls' | 'engine'>,
  outcome: typeof REFUSED | typeof REMOTE | typeof UNFREEZABLE_PEER,
  why: string,
): Promise<void> {
  assert.deepEqual(bareRefusal(await h.fork()), outcome, why)
  assert.equal(forkRunOf(h.calls), undefined, `${why}: no fork primary launched`)
  assert.deepEqual(h.engine.networks, [], `${why}: no bridge created`)
}

/** The fork runs only on its own `--internal` bridge, unpublished, which the run's `proxy` container joins once. */
function assertIsolated(
  calls: readonly string[][],
  engine: ReturnType<typeof pgForkEngine>,
  proxy: string,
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
  assert.ok(create?.includes('--ipv6=false'), 'and never IPv6-enabled by an engine default')
  const joins = engine.connects.filter(a => a.includes(proxy) || a.includes(idOf(proxy)))
  assert.equal(joins.length, 1, 'the run proxy joins the fork bridge once')
  assert.ok(joins[0]?.includes(bridge ?? ''))
  return run
}

const nameOfRun = (argv: readonly string[]): string => argv[argv.indexOf('--name') + 1] ?? ''

test('a booted SQLite fork runs on its own --internal bridge, carrying only the run proxy that is its ingress', async t => {
  const h = await booted(t, { peers: [PROXY] })
  const outcome = await h.fork()
  assert.equal(outcome.kind, 'forked', JSON.stringify(outcome))
  if (outcome.kind !== 'forked') return
  assertIsolated(h.calls, h.engine, PROXY.container)
  assert.equal(
    h.engine.connects.length,
    1,
    'the proxy admission bridged is the ingress: it is never connected twice',
  )
  assert.ok(h.engine.connects.some(a => a.includes(idOf(PROXY.container))))
  await outcome.fork.dispose()
  assert.deepEqual(
    h.engine.removedNetworks,
    h.engine.networks,
    'the bridge is reaped with the fork',
  )
  assertPoolDropped(h.calls)
})

test('an attached SQLite fork runs on its own --internal bridge behind the run attach proxy', async t => {
  const h = await attached(t, {})
  const outcome = await h.fork()
  assert.equal(outcome.kind, 'forked', JSON.stringify(outcome))
  if (outcome.kind !== 'forked') return
  const [proxy = []] = h.ingress.proxies
  assertIsolated(h.calls, h.engine, nameOfRun(proxy))
  assert.deepEqual(flagValues(proxy, '--network'), [...h.ingress.holders], 'never the live network')
  assert.ok(!proxy.includes('--publish'))
  await outcome.fork.dispose()
  assertPoolDropped(h.calls)
})

test('a SQLite fork beside a live compose sibling S_0 cannot freeze is refused on both paths, never launched', async t => {
  for (const make of [
    () => booted(t, { peers: [SIBLING] }),
    () => attached(t, { peers: [SIBLING] }),
  ]) {
    const h = await make()
    assert.deepEqual(bareRefusal(await h.fork()), UNFREEZABLE_PEER)
    assert.equal(forkRunOf(h.calls), undefined, 'no fork primary launched')
    assert.deepEqual(h.engine.networks, [], 'no bridge created')
    assertNothingFrozen(h.calls)
  }
})

/** The one-volume copy helper, named after the volume it fills. */
const isCloneHelper = (argv: readonly string[]): boolean =>
  argv[0] === 'run' && (flagValues(argv, '--name')[0] ?? '').startsWith('kovo-lab-volclone-')

/** The clone volume the `cp` helper seeded read-only from `source` (a `--mount` value's `type=...,source=...`). */
function cloneOf(calls: readonly string[][], source: string): string {
  const helper = calls.find(
    a =>
      isCloneHelper(a) &&
      flagValues(a, '--mount').includes(`${source},target=/kovo-baseline,readonly`),
  )
  assert.ok(helper, `a clone helper copied ${source}`)
  assertSandboxRuleArgv(helper, 'lab')
  assert.deepEqual(flagValues(helper, '--network'), ['none'])
  const [, into = ''] = flagValues(helper, '--mount')
  return into.split(',')[1]?.slice('source='.length) ?? ''
}

/** The run's one `S_0` volume, cloned from the live data volume. */
const s0VolumeOf = (calls: readonly string[][]): string =>
  cloneOf(calls, `type=volume,source=${VOLUME.volumeName}`)

/** The fork's own copy of app mount `source`: a clone of the run's one `S_0` copy of it, never of the live mount. */
const appCloneOf = (calls: readonly string[][], source: string): string =>
  cloneOf(calls, `type=volume,source=${cloneOf(calls, source)},volume-subpath=kovo-clone`)

/** No copy helper ever mounted live volume `source`. */
const assertNeverCopied = (calls: readonly string[][], source: string): void =>
  assert.ok(!calls.some(a => isCloneHelper(a) && a.some(v => v.includes(`source=${source},`))))

test('every mount but a writer-free read-only volume is a clone on both paths, readonly where the primary holds it so', async t => {
  const dir = hostDir(t)
  const file = join(dir, 'sub', 'app.conf')
  // `/app/run` holds the primary's own socket at a non-packaged path; any share of it would still connect.
  const socketVolume = 'type=volume,source=app-a_run'
  const anonymous = `type=volume,source=${'e'.repeat(64)}`
  const readOnly = `type=bind,source=${dir},target=/app/static,readonly`
  const secrets = 'type=volume,source=app-a_secrets,target=/run/keys,readonly'
  const b = await booted(t, {
    mountArgs: [
      ...['--mount', `${socketVolume},target=/app/run`, '--mount', readOnly],
      ...['--mount', secrets],
      ...['--tmpfs', '/run/app:rw'],
    ],
  })
  const forked = await b.fork()
  assert.equal(forked.kind, 'forked', JSON.stringify(forked))
  if (forked.kind !== 'forked') return
  const run = forkRunOf(b.calls) ?? []
  assertSandboxRuleArgv(run, 'lab')
  const staticClone = (calls: readonly string[][]): string =>
    `type=volume,source=${appCloneOf(calls, `type=bind,source=${dir}`)},target=/app/static,volume-subpath=kovo-clone,readonly`
  assert.deepEqual(flagValues(run, '--mount'), [
    `type=volume,source=${cloneOf(b.calls, `type=volume,source=${s0VolumeOf(b.calls)}`)},target=/app/data`,
    `type=volume,source=${appCloneOf(b.calls, socketVolume)},target=/app/run,volume-subpath=kovo-clone`,
    staticClone(b.calls),
    secrets,
  ])
  assertNeverCopied(b.calls, 'app-a_secrets')
  await forked.fork.dispose()
  const s0Volumes = [
    s0VolumeOf(b.calls),
    cloneOf(b.calls, socketVolume),
    cloneOf(b.calls, `type=bind,source=${dir}`),
  ]
  assert.deepEqual(
    [...b.engine.removedVolumes].sort(),
    b.engine.volumes.filter(volume => !s0Volumes.includes(volume)).sort(),
    'every clone is reaped with the fork, and nothing of S_0',
  )

  const other = hostDir(t)
  const a = await attached(t, {
    mounts: [
      { Type: 'volume', Name: 'app-a_run', Destination: '/app/run', RW: true },
      { Type: 'volume', Name: 'e'.repeat(64), Destination: '/app/cache', RW: true },
      { Type: 'bind', Source: other, Destination: '/app/uploads', RW: true },
      {
        Type: 'bind',
        Source: join(other, 'sub', 'app.conf'),
        Destination: '/etc/app.conf',
        RW: true,
      },
      { Type: 'bind', Source: dir, Destination: '/app/static', RW: false },
      { Type: 'volume', Name: 'app-a_secrets', Destination: '/run/keys', RW: false },
    ],
  })
  const attachedFork = await a.fork()
  assert.equal(attachedFork.kind, 'forked', JSON.stringify(attachedFork))
  if (attachedFork.kind !== 'forked') return
  const forkRun = forkRunOf(a.calls) ?? []
  assertSandboxRuleArgv(forkRun, 'lab')
  const volume = (source: string, target: string): string =>
    `type=volume,source=${cloneOf(a.calls, source)},target=${target}`
  const own = (source: string, target: string): string =>
    `type=volume,source=${appCloneOf(a.calls, source)},target=${target},volume-subpath=kovo-clone`
  assert.deepEqual(flagValues(forkRun, '--mount'), [
    volume(`type=volume,source=${cloneOf(a.calls, 'type=volume,source=app-a_data')}`, '/app/data'),
    own(socketVolume, '/app/run'),
    own(anonymous, '/app/cache'),
    own(`type=bind,source=${other}`, '/app/uploads'),
    own(`type=bind,source=${join(other, 'sub', 'app.conf')}`, '/etc/app.conf'),
    staticClone(a.calls),
    secrets,
  ])
  assertNeverCopied(a.calls, 'app-a_secrets')
  assert.ok(existsSync(file))
  await a.router.disposeRun(RUN)
  assert.deepEqual([...a.engine.removedVolumes].sort(), [...a.engine.volumes].sort())
})

test('a read-only host path the primary can write under another one is refused on both paths; one volume is one copy', async t => {
  const b = await booted(t, {
    mountArgs: [
      ...['--mount', 'type=volume,source=app-a_run,target=/app/run'],
      ...['--mount', 'type=volume,source=app-a_run,target=/srv/peek,readonly'],
    ],
  })
  // One volume is one copy, wherever it is mounted: what the fork writes at one place it reads at the other.
  assert.equal((await b.fork()).kind, 'forked')
  const copy = `type=volume,source=${appCloneOf(b.calls, 'type=volume,source=app-a_run')}`
  const mounts = flagValues(forkRunOf(b.calls) ?? [], '--mount')
  assert.deepEqual(mounts.slice(-2), [
    `${copy},target=/app/run,volume-subpath=kovo-clone`,
    `${copy},target=/srv/peek,volume-subpath=kovo-clone,readonly`,
  ])
  const dir = hostDir(t)
  const nested = ['--mount', `type=bind,source=${join(dir, 'sub')},target=/app/run`]
  nested.push('--mount', `type=bind,source=${dir},target=/srv/peek,readonly`)
  await assertRefused(await booted(t, { mountArgs: nested }), REFUSED, 'booted')
  const a = await attached(t, {
    mounts: [
      { Type: 'bind', Source: join(dir, 'sub'), Destination: '/app/run', RW: true },
      { Type: 'bind', Source: dir, Destination: '/srv/peek', RW: false },
    ],
  })
  await assertRefused(a, REFUSED, 'attached')
})

/** No launch argv names live source `source`; only a `--network none` copy helper ever mounted it. */
function assertNeverShared(calls: readonly string[][], source: string): void {
  const holders = calls.filter(a => a[0] === 'run' && a.some(v => v.includes(`source=${source},`)))
  assert.ok(holders.length > 0, 'the mount was cloned')
  for (const argv of holders) {
    assert.ok(isCloneHelper(argv))
    assert.deepEqual(flagValues(argv, '--network'), ['none'])
  }
}

test('a host bind holding a socket, before or after admission, reaches the fork only as a clone', async t => {
  const dir = hostDir(t)
  await liveSocket(t, join(dir, 'sub', 'pooler.sock'))
  for (const RW of [true, false]) {
    const bind = { Type: 'bind', Source: dir, Destination: '/tmp/host', RW }
    const a = await attached(t, { mounts: [bind] })
    assert.equal((await a.fork()).kind, 'forked', `attached RW=${RW}`)
    assertNeverShared(a.calls, dir)
    const argv = `type=bind,source=${dir},target=/tmp/host${RW ? '' : ',readonly'}`
    const late = join(dir, `late-${RW}.sock`)
    const b = await booted(t, {
      mountArgs: ['--mount', argv],
      before: async args => {
        if (args[0] === 'network' && args[1] === 'create') await liveSocket(t, late)
      },
    })
    assert.equal((await b.fork()).kind, 'forked', `booted RW=${RW}`)
    assert.ok(existsSync(late), 'the socket appeared after admission')
    assertNeverShared(b.calls, dir)
  }
})

test('an engine on another host attests no bind: refused, while a volumes-only stack still forks', async t => {
  const engineHost = 'some-other-host'
  const bind = { Type: 'bind', Source: hostDir(t), Destination: '/app/static', RW: false }
  await assertRefused(await attached(t, { engineHost, mounts: [bind] }), REMOTE, 'remote bind')
  const volumes = await attached(t, {
    engineHost,
    mounts: [{ Type: 'volume', Name: 'app-a_run', Destination: '/app/run', RW: true }],
  })
  assert.equal((await volumes.fork()).kind, 'forked')
})

test('a stopped container sharing a primary mount changes nothing for a fork, also under a pre-warmed standby', async t => {
  const run = { Type: 'volume', Name: 'app-a_run', Destination: '/app/run', RW: true }
  const sidecar: PgForkEngineHost = { container: 'app-a-redis-1', aliases: [], mounts: [run] }
  const cold = await attached(t, { mounts: [run], stopped: [sidecar] })
  assert.equal((await cold.fork()).kind, 'forked')
  assertNeverShared(cold.calls, 'app-a_run')

  for (const make of [
    (stopped: PgForkEngineHost[]) => attached(t, { mounts: [run], stopped }),
    (stopped: PgForkEngineHost[]) =>
      booted(t, {
        mountArgs: ['--mount', 'type=volume,source=app-a_run,target=/app/run'],
        stopped,
      }),
  ]) {
    const stopped: PgForkEngineHost[] = []
    const h = await make(stopped)
    const standby = new AbortController()
    t.after(() => standby.abort())
    assert.deepEqual(await h.port.prewarm(standby.signal), { kind: 'ready' })
    const launched = nameOfRun(forkRunOf(h.calls) ?? [])
    stopped.push(sidecar) // created, never started: whatever it writes later, no fork mounts the live volume
    const outcome = await h.fork()
    assert.ok(outcome.kind === 'forked', JSON.stringify(outcome))
    assert.equal(outcome.fork.containerName, launched, 'the standby is handed over')
    assertNeverShared(h.calls, 'app-a_run')
    const copies = h.calls.filter(
      argv =>
        isCloneHelper(argv) && argv.some(arg => arg.startsWith('type=volume,source=app-a_run,')),
    )
    assert.equal(copies.length, 1, 'the live volume was read once, for S_0')
  }
})

test('a booted cold fork whose stack changed while it booted is refused once healthy, never handed over', async t => {
  const run = { Type: 'volume', Name: 'app-a_run', Destination: '/app/run', RW: true }
  const others: PgForkEngineHost[] = []
  const h = await booted(t, {
    mountArgs: ['--mount', 'type=volume,source=app-a_run,target=/app/run'],
    others,
    before: async argv => {
      // The fork primary already runs: only a check after its boot can see this service, which `S_0` holds no copy of.
      if (argv[0] === 'network' && argv[1] === 'connect')
        others.push({ container: 'app-a-redis-1', aliases: [], mounts: [run] })
    },
  })
  assert.deepEqual(bareRefusal(await h.fork()), UNATTESTED_PEER)
  const launched = nameOfRun(forkRunOf(h.calls) ?? [])
  assert.ok(launched, 'the fork primary had launched')
  assert.ok(h.calls.some(a => a[0] === 'container' && a[1] === 'rm' && a.includes(launched)))
  const s0Volumes = [s0VolumeOf(h.calls), cloneOf(h.calls, 'type=volume,source=app-a_run')]
  const clones = h.engine.volumes.filter(volume => !s0Volumes.includes(volume))
  assert.deepEqual(
    [...h.engine.removedVolumes].sort(),
    clones.sort(),
    'S_0 stays for the next fork',
  )
  assert.deepEqual(h.engine.removedNetworks, h.engine.networks)
  assertPoolDropped(h.calls)
})

test('a target frozen forkable keeps its S_0 attestation across disposeRun and resume, forking again', async t => {
  const stacks = [
    { make: () => booted(t, {}), spawns: 2 },
    { make: () => attached(t, {}), spawns: 2 },
  ]
  for (const { make, spawns } of stacks) {
    const h = await make()
    const first = await h.port.forkability(signal())
    assert.ok(first.kind === 'attested' && first.value.kind === 'forkable', JSON.stringify(first))
    assert.equal(first.trialContainerSpawns, spawns, 'the helpers that fill and digest S_0')
    assert.equal(forkRunOf(h.calls), undefined, 'attested before any fork launched')
    assert.equal((await h.fork()).kind, 'forked')
    await h.router.disposeRun(RUN)
    assert.equal(await h.port.forkability(signal()), first, 'the same frozen reading')
    assert.equal((await h.fork()).kind, 'forked', 'the resumed run forks again')
  }
})

test('a booted data-volume clone whose create fails is a typed refusal that still removes the volume', async t => {
  let created = ''
  const h = await booted(t, {
    before: async argv => {
      if (argv[0] !== 'volume' || argv[1] !== 'create') return
      created = argv.at(-1) ?? ''
      throw new Error('engine: connection lost')
    },
  })
  assert.deepEqual(bareRefusal(await h.fork()), {
    kind: 'unavailable',
    reason: 'fork_volume_clone_failed',
  })
  assert.ok(created !== '')
  assert.ok(
    h.calls.some(a => a[0] === 'volume' && a[1] === 'rm' && a.includes(created)),
    'the engine may have made it before the CLI failed',
  )
  assertPoolDropped(h.calls)
})

test('an attached MySQL fork is refused by the router over a socket dir; each network of its primary gets a bridge', async t => {
  const env = ['DATABASE_URL=mysql://app:app_pw@db:3306/app']
  const run = { Type: 'volume', Name: 'app-a_run', Destination: '/app/run', RW: true }
  const base = { mysql: true, env } as const
  const packaged = { ...run, Destination: '/run/mysqld' }
  await assertRefused(await attached(t, { ...base, mounts: [packaged] }), REFUSED, 'socket dir')
  const stopped = [{ container: 'app-a-proxysql-1', aliases: [], mounts: [run] }]
  const beside = await attached(t, { ...base, mounts: [run], stopped })
  assert.equal((await beside.fork()).kind, 'forked', 'a stopped sidecar on its volume')

  // A live peer on the second network is a sibling to freeze, which this scripted engine cannot; it is never bridged.
  const edge = ['app-a-edge-1']
  const unfrozen = await attached(t, { ...base, edge })
  await assertRefused(unfrozen, UNFREEZABLE_PEER, 'edge peer')
  assert.deepEqual(unfrozen.engine.connects, [])
  const alone = await attached(t, { ...base, edge: [] })
  assert.equal((await alone.fork()).kind, 'forked', 'a second network holding only the primary')
  assert.equal(alone.engine.networks.length, 2)
  const attested = await attached(t, { ...base, edge })
  attested.router.attestBridgePeers(RUN, new Set(edge.map(idOf)))
  assert.equal((await attested.fork()).kind, 'forked')
  // Carried on the bridge of its own network alone, where the database's clone is not.
  const [created = []] = attested.calls.filter(argv => argv[0] === 'create')
  const [appBridge] = flagValues(created, '--network')
  const app = nameOfRun(created)
  const further = attested.engine.networks.find(network => network !== appBridge) ?? ''
  const joins = attested.engine.connects.map(argv => argv.slice(2))
  assert.deepEqual(joins.slice(0, 2), [
    ['--alias', 'edge', further, idOf('app-a-edge-1')],
    [further, app],
  ])
  assert.ok(attested.calls.some(argv => argv.join(' ') === `start ${app}`))
})

test('an in-primary socket dir or a host socket dir bound by its source refuses a SQLite fork on both paths', async t => {
  const cases = [
    { argv: 'type=volume,source=kovo-lab-pooler-sock,target=/var/run/postgresql', host: false },
    { argv: 'type=bind,source=/var/run/postgresql,target=/sockets', host: true },
    { argv: 'type=bind,source=/run/mysqld,target=/srv/db-sock,readonly', host: true },
  ]
  for (const { argv, host } of cases) {
    const b = await booted(t, { mountArgs: ['--mount', argv] })
    assert.deepEqual(await b.fork(), REFUSED, argv)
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
    assert.deepEqual(await a.fork(), REFUSED, argv)
    assert.equal(forkRunOf(a.calls), undefined)
    assertNothingFrozen(a.calls)
    assertNothingFrozen(b.calls)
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
    ...{ runId: RUN, primary: PRIMARY, servers: [], signal: signal() },
    mountCache: new LabForkMountCache(),
    primaryMounts: readableMountsOfArgs(sentinelArgs),
    ...{ replacedMounts: [], hostOwnedMounts: [] },
    siblings: new Set<string>(),
    externalBridgePeerIds: new Set<string>(),
  })
  assert.deepEqual(bareRefusal(verbatim), MOVED)

  const outcome = await h.fork()
  assert.equal(outcome.kind, 'forked', JSON.stringify(outcome))
  if (outcome.kind !== 'forked') return
  const mounts = flagValues(assertIsolated(h.calls, h.engine, PROXY.container), '--mount')
  const [read, write] = sentinelArgs.filter((_a, i) => i % 2 === 1)
  assert.ok(mounts.includes(`${read}`), 'the read sentinel rides readonly, as live')
  assert.ok(read?.endsWith(',readonly'))
  assert.ok(!mounts.includes(write ?? ''), 'the live write bind is never mounted')
  assert.ok(!mounts.some(m => m.includes(`source=${liveWrite},`)))
  const own = mounts.find(m => m.includes(`target=${sentinel.writeDir}`)) ?? ''
  const forkDir = /source=([^,]+),/.exec(own)?.[1] ?? ''
  assert.ok(outcome.fork.fsSentinel.kind === 'private_write_dir', 'the prove host is told where')
  assert.equal(realpathSync(outcome.fork.fsSentinel.hostDir), forkDir)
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

test('an attached fork swaps the sentinel write bind for its own dir too; an unarmed one mounts none', async t => {
  const sentinel = mintLabFsSentinel({ baseDir: scratch(t, 'kl56g-') })
  t.after(() => rmSync(sentinel.hostDir, { recursive: true, force: true }))
  const write = realpathSync(join(sentinel.hostDir, 'write'))
  const read = realpathSync(join(sentinel.hostDir, 'read'))
  const mounts = [
    { Type: 'bind', Source: read, Destination: sentinel.readPath, RW: false },
    { Type: 'bind', Source: write, Destination: sentinel.writeDir, RW: true },
  ]
  const h = await attached(t, { mounts, sentinel })
  const outcome = await h.fork()
  assert.equal(outcome.kind, 'forked', JSON.stringify(outcome))
  if (outcome.kind !== 'forked') return
  const site = outcome.fork.fsSentinel
  assert.ok(site.kind === 'private_write_dir')
  const own = flagValues(forkRunOf(h.calls) ?? [], '--mount')
  assert.ok(
    own.includes(`type=bind,source=${realpathSync(site.hostDir)},target=${sentinel.writeDir}`),
    own.join('\n'),
  )
  assert.ok(!own.some(m => m.includes(`source=${write},`)), 'the live write bind is never mounted')
  await outcome.fork.dispose()
  assert.ok(!existsSync(site.hostDir) && existsSync(write))

  const unarmed = await (await attached(t, {})).fork()
  assert.ok(unarmed.kind === 'forked' && unarmed.fork.fsSentinel.kind === 'not_armed')
})
