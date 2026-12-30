/**
 * A compose service on `network_mode: "service:front"` has no endpoint on any network, so no network listing names it.
 * A fork must still hold it: it is found by its `HostConfig.NetworkMode`, frozen with whose network it runs in, and its
 * clone joins the clone of that container.
 *
 *   (1) `$0`, a `docker` CLI shim over a compose topology: discovery, and what stays unattested;
 *   (2) `$0`, a scripted engine: the clones' argv, their order and where their ports are dialed, for a cold fork and for
 *       the pod a VM template is captured from; and the sandbox rule for the joined network;
 *   (3) with `KOVO_REQUIRE_DOCKER_TESTS=1`, on a real engine: the fork app reaches its backend over loopback.
 *
 * @landing-docker-images node:24-bookworm-slim
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { promisify } from 'node:util'
import type { DockerRunner } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import { LOCAL_CONTAINER_HOST } from '../src/server/runtime/lab/lab-container-processes.ts'
import {
  hostForkIo,
  startForkIsolation,
  stopForkIsolation,
} from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import type { ForkLedger } from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import { LabForkMountCache } from '../src/server/runtime/lab/lab-fork-mount-cache.ts'
import type { OpaqueReadiness } from '../src/server/runtime/lab/lab-fork-opaque-readiness.ts'
import {
  dropOpaqueS0,
  freezeOpaqueSiblings,
} from '../src/server/runtime/lab/lab-fork-opaque-sibling.ts'
import type { OpaqueSiblingS0 } from '../src/server/runtime/lab/lab-fork-opaque-sibling.ts'
import {
  attestPgForkPeers,
  refusedOtherNetworkPeers,
} from '../src/server/runtime/lab/lab-fork-pg-peers.ts'
import { snapshotPodOf } from '../src/server/runtime/lab/lab-fork-snapshot-pod.ts'
import type { SnapshotCandidate } from '../src/server/runtime/lab/lab-fork-snapshot.ts'
import { checkContainerNetwork } from '../src/server/runtime/lab/sandbox-rule-network.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import type { VmGuestEngine } from '../src/server/runtime/lab/vm/vm-guest-engine.ts'
import { ContainerSupervisor } from '../src/server/runtime/sandbox/container-supervisor.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'
import type { ShimContainer } from './helpers/sealed-egress-docker-shim.ts'
import { composeTopology, dockerShim } from './helpers/sealed-egress-lab.ts'
import { kovoOwned, strangerOwned } from './helpers/owner-labels.ts'

const flagValues = (argv: readonly string[], flag: string): string[] =>
  argv.flatMap((word, at) => (argv[at - 1] === flag ? [word] : []))
const hexId = (digit: string): string => digit.repeat(64)

// ---- (1) discovery ----

const FULL = composeTopology({ project: 'app-a', hostPort: 3000, oneOff: 'absent' })
const [FRONT, WORKER] = FULL.containers as [ShimContainer, ShimContainer]
const beside = (name: string, digit: string, networkMode: string): ShimContainer => ({
  ...{ ...WORKER, id: hexId(digit), name: `app-a-${name}-1`, service: name, env: [] },
  networkMode,
})
const joined = (name: string, digit: string, owner: { readonly id: string }) =>
  beside(name, digit, `container:${owner.id}`)

function attestInput(t: TestContext, siblings: ReadonlySet<string> = new Set()) {
  return {
    ...{ runId: 'run-netns', networkName: FULL.network, siblings, signal: t.signal },
    ...{ primary: { id: FRONT.id, name: FRONT.name }, servers: [] },
    externalBridgePeerIds: new Set<string>(),
    mountCache: new LabForkMountCache(),
  }
}

async function attested(
  t: TestContext,
  containers: readonly ShimContainer[],
  siblings?: ReadonlySet<string>,
) {
  const exec = { run: dockerShim(t, { ...FULL, containers }).run, readSession: HERMETIC_READS }
  const { freezable, unattested, ...rest } = await attestPgForkPeers(exec, attestInput(t, siblings))
  assert.deepEqual(rest, { bridgeable: [], unreachable: [] })
  return { owners: freezable.map(peer => [peer.name, peer.netnsOwner]), unattested }
}

test('a service in the network of the primary or of a sibling is found with its owner', async t => {
  const backend = joined('backend', '1', FRONT)
  const helper = joined('helper', '2', WORKER)
  const chained = joined('chained', '3', backend)
  const elsewhere = { ...beside('other', '4', 'app-b_default'), ownNetwork: 'app-b_default' }
  const outside = joined('outside', '5', elsewhere)
  const stack = [FRONT, WORKER, backend, helper, chained, elsewhere, outside]
  const found = [
    [backend.name, { kind: 'primary' }],
    [chained.name, { kind: 'primary' }],
    [helper.name, { kind: 'sibling', name: WORKER.name }],
    [WORKER.name, { kind: 'own' }],
  ]
  assert.deepEqual(await attested(t, stack), { owners: found, unattested: [] })
  assert.deepEqual(await attested(t, stack.toReversed()), { owners: found, unattested: [] })
  // Once S_0 holds them, nothing is left to freeze.
  const frozen = new Set([WORKER, backend, helper, chained].map(({ id }) => id))
  assert.deepEqual(await attested(t, stack, frozen), { owners: [], unattested: [] })
})

test('one whose network owner is missing, stopped, ambiguous or cyclic stays unattested', async t => {
  const ghost = { id: hexId('9') }
  const [a, b] = [joined('a', '6', { id: hexId('7') }), joined('b', '7', { id: hexId('6') })]
  const twin = {
    ...beside('twin', '8', 'app-b_default'),
    ...{ id: `${FRONT.id.slice(0, 12)}${'0'.repeat(52)}`, ownNetwork: 'app-b_default' },
  }
  const cases: readonly (readonly [string, readonly ShimContainer[], readonly ShimContainer[]])[] =
    [
      ['missing', [joined('backend', '1', ghost)], []],
      ['stopped', [joined('backend', '1', WORKER)], [{ ...WORKER, state: 'exited' }]],
      ['ambiguous', [beside('backend', '1', `container:${FRONT.id.slice(0, 12)}`)], [twin]],
      ['cyclic', [a, b], []],
    ]
  for (const [what, lost, others] of cases) {
    const { owners, unattested } = await attested(t, [FRONT, ...others, ...lost])
    assert.deepEqual(owners, [], what)
    const expected = lost.map(({ name }) => `${name} (the owner of its network is unknown)`)
    assert.deepEqual(unattested, expected, what)
  }
  // Another project's own leftover, and a fork clone Kovo is tearing down, are no part of the target.
  const foreign = { ...joined('backend', '1', ghost), project: 'app-b' }
  const labels = { 'dev.kovo.lab': '1', 'dev.kovo.run': 'run-b', 'dev.kovo.role': 'fork' }
  const clone = { ...joined('clone', '2', ghost), lifecycle: { kind: 'plain', labels } } as const
  assert.deepEqual(await attested(t, [FRONT, foreign, clone]), { owners: [], unattested: [] })
})

test('a container known to have its own network is not inspected again; one that joined another is', async t => {
  const other = { ...beside('other', '4', 'app-b_default'), ownNetwork: 'app-b_default' }
  const backend = joined('backend', '1', FRONT)
  const shim = dockerShim(t, { ...FULL, containers: [FRONT, other, backend] })
  const mountCache = new LabForkMountCache()
  for (const { id, name, networkMode } of [other, backend])
    mountCache.remember(id, { name, labels: {}, rawMounts: [], networkMode })
  const inspected: string[] = []
  const run = (argv: readonly string[], signal: AbortSignal) => {
    if (argv[0] === 'inspect') inspected.push(argv.at(-1) ?? '')
    return shim.run([...argv], signal)
  }
  const input = { ...attestInput(t), mountCache }
  const { freezable } = await attestPgForkPeers({ run, readSession: HERMETIC_READS }, input)
  assert.deepEqual(
    freezable.map(peer => [peer.name, peer.netnsOwner]),
    [[backend.name, { kind: 'primary' }]],
  )
  assert.deepEqual(inspected, [backend.id])
})

test('a service of the primary is refused on none of its other networks', async t => {
  const backend = joined('backend', '1', FRONT)
  const moreNetworks = [{ name: 'app-a_side', members: [FRONT.id] }]
  const shim = dockerShim(t, { ...FULL, containers: [FRONT, backend], moreNetworks })
  const { networkName: _, ...input } = attestInput(t)
  assert.deepEqual(
    await refusedOtherNetworkPeers(
      { run: shim.run, readSession: HERMETIC_READS },
      { ...input, otherNetworks: ['app-a_side'] },
    ),
    { unreachable: [], unattested: [] },
  )
})

// ---- (2) clones ----

const UNLIMITED = { kind: 'unlimited' } as const
const frozen = (
  name: string,
  netnsOwner: OpaqueSiblingS0['netnsOwner'],
  readiness: OpaqueReadiness,
): OpaqueSiblingS0 => ({
  ...{ live: { id: hexId('c'), name }, image: `${name}:1`, user: '1000:1000', mounts: [] },
  launch: {
    ...{ env: {}, entrypoint: { kind: 'none' }, cmd: [], workdir: '', tmpfs: [] },
    quotas: { memoryBytes: UNLIMITED, cpus: UNLIMITED, pids: UNLIMITED },
  },
  ...{ netnsOwner, readiness },
})
const own = (alias: string): OpaqueSiblingS0['netnsOwner'] => ({
  ...{ kind: 'own', aliases: [alias] },
  hostIdentity: { hostname: `${alias}-host`, domainname: 'app-a.test' },
})
const serves = (port: number): OpaqueReadiness => ({ kind: 'tcp_ports', ports: [port] })
const RELAY = 'relay:1'
const FORK_IP = '10.220.0.9'

/** An engine that runs whatever it is given: only a container on a network of its own has an address. */
function scriptedEngine(t: TestContext) {
  const calls: string[][] = []
  const nets = new Map<string, string>()
  const docker: DockerRunner = async argv => {
    assertSandboxRuleArgv(argv, 'lab')
    calls.push([...argv])
    const name = argv.at(-1) ?? ''
    if (argv[0] === 'run') nets.set(nameOf(argv), flagValues(argv, '--network')[0] ?? '')
    if (argv[0] !== 'inspect') return ''
    const net = nets.get(name) ?? ''
    const networks = net.startsWith('container:') ? {} : { [net]: { IPAddress: FORK_IP } }
    if (argv.includes('{{json .NetworkSettings.Networks}}')) return JSON.stringify(networks)
    if (argv.includes('{{.State.Status}}')) return 'running'
    if (argv.some(word => word.startsWith('[{{json .State.Pid}}')))
      return JSON.stringify([42, networks])
    return JSON.stringify({ Status: 'running', ExitCode: 0 })
  }
  const stateDir = mkdtempSync(join(tmpdir(), 'knsc-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const io = hostForkIo({
    ...{ docker, exec: { run: argv => docker([...argv]), readSession: HERMETIC_READS } },
    supervisor: new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid }),
  })
  /** The `run` of the clone of `image`, and where it stands among all calls. */
  const runOf = (image: string) => {
    const at = calls.findIndex(argv => argv[0] === 'run' && argv.includes(image))
    const argv = calls[at]
    assert.ok(argv, `${image} was never run`)
    return { at, argv, name: nameOf(argv) }
  }
  return { io, docker, calls, runOf }
}
const nameOf = (argv: readonly string[]): string => flagValues(argv, '--name')[0] ?? ''

/** Every readiness probe of `port`: where it stands among all calls, and the address it dials. */
const probesOf = (calls: readonly (readonly string[])[], port: number) =>
  calls.flatMap((argv, at) =>
    argv[0] === 'run' && argv.includes(RELAY) && argv.at(-1) === String(port)
      ? [{ at, address: argv.at(-2) }]
      : [],
  )

function assertJoined(argv: readonly string[], owner: string): void {
  assert.deepEqual(flagValues(argv, '--network'), [`container:${owner}`])
  for (const flag of ['--network-alias', '--hostname', '--domainname'])
    assert.equal(argv.includes(flag), false, `the engine refuses ${flag} beside a joined network`)
}

test('a clone that joins a sibling starts after it, with no name of its own; one of the primary waits for the app', async t => {
  const { io, calls, runOf, docker } = scriptedEngine(t)
  const ledger: ForkLedger = { runId: 'run-netns', created: [] }
  t.after(() => stopForkIsolation(io, ledger))
  const input = {
    ...{ runId: 'run-netns', servers: [], peers: [], helperImage: RELAY, env: {} },
    resolver: { kind: 'engine_internal' } as const,
    ...{ readyTimeoutMs: 2_000, signal: t.signal },
  }
  const siblings = [
    frozen('helper', { kind: 'sibling', name: 'store' }, serves(7002)),
    frozen('backend', { kind: 'primary' }, serves(8000)),
    frozen('store', own('store'), serves(7001)),
  ]
  const isolation = await startForkIsolation(io, { ...input, siblings }, ledger)
  const [store, helper] = [runOf('store:1'), runOf('helper:1')]
  assert.deepEqual(flagValues(store.argv, '--network'), [isolation.network])
  assert.deepEqual(flagValues(store.argv, '--network-alias'), ['store'])
  assert.deepEqual(flagValues(store.argv, '--hostname'), ['store-host'])
  assert.deepEqual(flagValues(store.argv, '--domainname'), ['app-a.test'])
  assertJoined(helper.argv, store.name)
  assert.ok(store.at < helper.at)
  const [probe] = probesOf(calls, 7002)
  assert.ok(probe && probe.at > helper.at)
  assert.equal(probe.address, FORK_IP, 'dialed where its owner is')
  assert.equal(
    calls.some(argv => argv.includes('backend:1')),
    false,
    'the app does not run yet',
  )

  const app = 'kovo-lab-fork-0011aabbccdd'
  const hardened = ['--user', '1000:1000', '--cap-drop', 'ALL', '--log-driver', 'none']
  const security = ['--security-opt', 'no-new-privileges', '--network', isolation.network]
  await docker(['run', '--detach', ...kovoOwned, '--name', app, ...hardened, ...security, 'app:1'])
  const whole = await isolation.joinPrimary(app)
  assertJoined(runOf('backend:1').argv, app)
  const names = whole.siblings.map(({ live }) => live.name)
  assert.deepEqual(names, ['store', 'helper', 'backend'])
  const containers = ledger.created.flatMap(made => (made.kind === 'container' ? [made.name] : []))
  assert.deepEqual(containers.toSorted(), whole.siblings.map(s => s.container).toSorted())

  const orphan = [frozen('helper', { kind: 'sibling', name: 'gone' }, serves(7002))]
  await assert.rejects(
    startForkIsolation(io, { ...input, siblings: orphan }, ledger),
    /helper runs in the network of gone, which S_0 does not hold/,
  )
})

test('the pod starts a backend of the primary after the app and before the app is waited for', async t => {
  const { io, docker, calls, runOf } = scriptedEngine(t)
  let healthAskedAt = -1
  const { origin } = await listenDisposable(t, (_req, res) => {
    if (healthAskedAt < 0) healthAskedAt = calls.length
    res.end('ok')
  })
  const candidate = {
    ...{ runId: 'run-netns', io, env: {}, relayImage: RELAY, peers: [], sentinelSpec: undefined },
    s0: {
      ...{ sql: { kind: 'none' }, appMounts: [] },
      siblings: [frozen('backend', { kind: 'primary' }, serves(8000))],
    },
    target: {
      ...{ image: 'app:1', env: {}, extraEnv: {}, forkUser: '1000:1000', mounts: [] },
      primaryUser: { kind: 'non_root', user: '1000:1000' },
      ...{ primary: { id: FRONT.id, name: FRONT.name }, internalPort: 3000 },
      ...{ healthPath: '/', healthTimeoutMs: 4_000 },
      originBase: { scheme: 'http', host: '127.0.0.1', bind: '127.0.0.1' },
      runArgs: (run: { containerName: string; isolation: { network: string } }) => [
        ...['run', '--detach', '--name', run.containerName, '--network', run.isolation.network],
        ...['--user', '1000:1000', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges'],
        ...['--log-driver', 'none', 'app:1'],
      ],
    },
  } as unknown as SnapshotCandidate
  const routed: unknown[] = []
  const engine = {
    ...{ docker, endpoint: { kind: 'guest' }, env: {}, appOrigin: origin },
    routeApp: async (route: unknown) => void routed.push(route),
  } as unknown as VmGuestEngine
  const images = new Map(['app:1', 'backend:1', RELAY].map(ref => [ref, ref]))
  const guest = {} as Parameters<typeof snapshotPodOf>[1]
  const pod = await snapshotPodOf(candidate, guest, []).start(engine, t.signal, images)
  const [app, backend] = [runOf('app:1'), runOf('backend:1')]
  assertJoined(backend.argv, app.name)
  const [probe] = probesOf(calls, 8000)
  assert.ok(probe && app.at < backend.at && backend.at < probe.at && probe.at < healthAskedAt)
  assert.equal(probe.address, FORK_IP)
  const lookup = calls.find(argv => argv.includes('{{json .NetworkSettings.Networks}}'))
  assert.equal(lookup?.at(-1), app.name, 'its address is the one of the app clone')
  assert.deepEqual(routed, [{ pid: 42, ip: FORK_IP, port: 3000 }])
  assert.deepEqual(pod.containers, [app.name, backend.name])
})

test('only a lab container joins a network, and only that of a container of a Kovo fork', () => {
  for (const name of ['kovo-lab-fork-0011aabbccdd', 'kovo-lab-opaque-0011aabbccdd'])
    assert.equal(checkContainerNetwork(`container:${name}`, 'lab'), null)
  const refused = [
    ...['host', 'HOST', 'ns:/proc/1/ns/net', 'container:', 'container:prod-db'],
    ...[`container:${FRONT.id}`, 'container:kovo-lab-db-0011aabbcc', 'container:kovo-lab-proxy-00'],
    ...['container:kovo-lab-fork-', 'container:kovo-lab-opaque-', 'CONTAINER:kovo-lab-fork-00'],
    ...['container:x-kovo-lab-fork-00', 'container:kovo-lab-fork-00,host', 'container:container:a'],
    ...['container:kovo-lab-fork-00/../db', 'container:kovo-lab-fork-00 ', 'kovo-lab-fork:00'],
  ]
  for (const value of refused) assert.notEqual(checkContainerNetwork(value, 'lab'), null, value)
  const spec = ['--user', '1000:1000', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges']
  const run = (network: string) =>
    ['run', ...spec, '--log-driver', 'none', '--network', network, 'app:1'] as const
  const fork = 'container:kovo-lab-fork-0011aabbccdd'
  assert.equal(assertSandboxRuleArgv(run(fork), 'lab'), 'run')
  for (const role of ['relay', 'worker'] as const)
    assert.throws(() => assertSandboxRuleArgv(run(fork), role), /forbidden_value/)
  for (const value of refused)
    assert.throws(() => assertSandboxRuleArgv(run(value), 'lab'), /forbidden_value/, value)
  // It is a mode of a container's own network, never a network to connect one to.
  const connect = ['network', 'connect', fork, 'kovo-lab-proxy-0011aabb']
  assert.throws(() => assertSandboxRuleArgv(connect, 'lab'), /forbidden_value/)
})

// ---- (3) a real engine ----

const IMAGE = 'node:24-bookworm-slim'
const exec = promisify(execFile)
const raw = async (args: readonly string[], signal?: AbortSignal): Promise<string> =>
  (await exec('docker', [...args], { signal, maxBuffer: Infinity })).stdout

test('real engine: a backend in the network of front is frozen, cloned and answers the fork app on loopback', async t => {
  if (process.env.KOVO_REQUIRE_DOCKER_TESTS !== '1')
    return t.skip('live Docker contract: set KOVO_REQUIRE_DOCKER_TESTS=1 to run')
  const tag = randomBytes(4).toString('hex')
  const [runId, network] = [`run-netns-${tag}`, `netns-target-${tag}`]
  const base = join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(base, { recursive: true })
  const stateDir = mkdtempSync(join(base, 'netns-'))
  const [made, images]: [string[], string[]] = [[], []]
  await using cleanup = new AsyncDisposableStack()
  cleanup.defer(() => rmSync(stateDir, { recursive: true, force: true }))
  cleanup.defer(async () => void (await raw(['network', 'rm', network])))
  cleanup.defer(async () => void (await raw(['rmi', '--force', ...images])))
  cleanup.defer(async () => void (await raw(['rm', '--force', '--volumes', ...made])))
  await raw(['network', 'create', '--internal', ...strangerOwned, network])
  const hardened = [
    ...['--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--pull=never'],
    ...['--user', '1000:1000', '--log-driver', 'json-file'],
  ]
  /** The base image declaring `port`: the engine takes no `--expose` beside a joined network, only what the image says. */
  const declaring = async (port: number): Promise<string> => {
    const ref = `netns-image-${tag}:${port}`
    await raw(['commit', '--change', `EXPOSE ${port}`, made[0] ?? '', ref])
    images.push(ref)
    return ref
  }
  const start = async (
    name: string,
    where: readonly string[],
    js: string,
    image = IMAGE,
  ): Promise<string> => {
    made.push(name)
    const run = ['run', '--detach', ...strangerOwned, '--name', name, ...hardened, ...where]
    return (await raw([...run, image, 'node', '-e', js])).trim()
  }
  const answers = (text: string, port: number, host: string) =>
    `require('net').createServer(s => s.end('${text}')).listen(${port}, '${host}')`
  const front = `netns-front-${tag}`
  const primary = {
    name: front,
    id: await start(front, ['--network', network], answers('front', 3000, '0.0.0.0')),
  }
  const inFront = ['--network', `container:${primary.id}`]
  const [backend, local] = [`netns-backend-${tag}`, `netns-local-${tag}`]
  await start(backend, inFront, answers('backend', 8000, '0.0.0.0'), await declaring(8000))
  // One the front alone can dial.
  await start(local, inFront, answers('local', 8001, '127.0.0.1'), await declaring(8001))

  const docker: DockerRunner = (args, signal) => {
    assertSandboxRuleArgv(args, 'lab')
    return raw(args, signal)
  }
  const io = {
    ...{ docker, supervisor: new ContainerSupervisor({ docker, stateDir, env: {} }) },
    exec: {
      run: (argv: readonly string[], signal: AbortSignal) => docker([...argv], signal),
      readSession: HERMETIC_READS,
    },
  }
  const signal = AbortSignal.timeout(60_000)
  const { freezable, unattested } = await attestPgForkPeers(io.exec, {
    ...{ runId, networkName: network, primary, servers: [], siblings: new Set<string>(), signal },
    externalBridgePeerIds: new Set<string>(),
    mountCache: new LabForkMountCache(),
  })
  assert.deepEqual(
    [freezable.map(peer => [peer.name, peer.netnsOwner]), unattested],
    [
      [
        [backend, { kind: 'primary' }],
        [local, { kind: 'primary' }],
      ],
      [],
    ],
  )
  const outcome = await freezeOpaqueSiblings(io, {
    ...{ runId, siblings: freezable, networkName: network, helperImage: IMAGE, signal },
    ...{ host: LOCAL_CONTAINER_HOST, mountCache: new LabForkMountCache(), sentinel: undefined },
    app: {
      ...{ id: primary.id, user: '1000:1000', mounts: [] },
      primaryUser: { kind: 'non_root', user: '1000:1000' },
    },
  })
  if (outcome.kind === 'refused') assert.fail(`refused ${outcome.reason}: ${outcome.detail}`)
  const { siblings, held } = outcome.s0
  cleanup.defer(() => dropOpaqueS0(io, runId, held))
  const readiness = new Map(siblings.map(s => [s.live.name, s.readiness]))
  assert.deepEqual(readiness.get(backend), serves(8000))
  assert.deepEqual(readiness.get(local), { kind: 'process_up' })

  const ledger: ForkLedger = { runId, created: [] }
  cleanup.defer(() => stopForkIsolation(hostForkIo(io), ledger))
  const isolation = await startForkIsolation(
    hostForkIo(io),
    {
      ...{ runId, servers: [], siblings, helperImage: IMAGE, env: {}, peers: [], signal },
      ...{ resolver: { kind: 'engine_internal' } as const, readyTimeoutMs: 30_000 },
    },
    ledger,
  )
  assert.deepEqual(isolation.siblings, [])
  const app = `kovo-lab-fork-${randomBytes(6).toString('hex')}`
  ledger.created.push({ kind: 'container', name: app })
  await docker([
    ...['run', '--detach', ...kovoOwned, '--name', app, ...hardened],
    ...['--network', isolation.network],
    ...[IMAGE, 'node', '-e', answers('fork', 3000, '0.0.0.0')],
  ])
  const whole = await isolation.joinPrimary(app)
  assert.equal(whole.siblings.length, 2)
  const dial = (port: number) =>
    raw([
      ...['exec', app, 'node', '-e'],
      `require('net').connect(${port}, '127.0.0.1').on('data', d => process.stdout.write(d))`,
    ])
  assert.equal(await dial(8000), 'backend')
  assert.equal(await dial(8001), 'local')
})
