/**
 * `app-a` beside sidecars the operator's sensors descriptor attests, on a rootless Podman bridge: a network of Podman's own
 * namespace, which this host cannot dial. Its clones reach them all the same, through a relay in that namespace.
 *
 *   (1) `$0`, no Podman, no KVM: what admits the route, what each peer needs of it, and what a VM's teardown does to a
 *       relay process. The relay itself: `lab-vm-clone-relays.test.ts`.
 *   (2) on a host with rootless Podman and the image, a relay's real dial into an `--internal` network; skipped elsewhere.
 *   (3) with `KOVO_REQUIRE_KVM_TESTS=1`, the real thing on the host's own rootless Podman. A missing `/dev/kvm`, `podman`
 *       or image FAILS it. Its canary relay is idle once, and once has a canary broker of this process behind it.
 *
 * @landing-docker-images python:3.12-alpine node:24-bookworm-slim
 * @landing-requires-kvm
 * @landing-requires-podman
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { once } from 'node:events'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { connect } from 'node:net'
import { userInfo } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import type { TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { promisify } from 'node:util'
import { LAB_EXT_DIR } from '../packages/cli/src/lab-ext.mjs'
import { withSessionBus } from '../scripts/lib/session-bus-env.mts'
import { FARM_OOB_RELAY_SOCKET } from '../scripts/lib/upper-bound-oob-relay.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { RunScope } from '../src/server/core/fx/run-scope.ts'
import { hasActiveCanaryRelayBinding } from '../src/server/core/ports/canary-relay-binding.ts'
import { spawnDisposable as spawnOnHost } from '../src/server/runtime/disposable-handles.ts'
import { LAB_PROXY_IMAGE_DEFAULT } from '../src/server/lab-proxy.ts'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import {
  listSqliteFiles,
  runEngineArgv,
} from '../src/server/runtime/lab/container-engine-runner.ts'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { discoverAttachLiveDbs } from '../src/server/runtime/lab/lab-fork-adapter-attach.ts'
import { eligibleOn, hostForkSnapshots } from '../src/server/runtime/lab/lab-fork-snapshot-host.ts'
import type { RunRelayLookup } from '../src/server/runtime/lab/lab-fork-snapshot-host.ts'
import type { SnapshotCandidate } from '../src/server/runtime/lab/lab-fork-snapshot.ts'
import { S0Ledger } from '../src/server/runtime/lab/lab-s0-forkability.ts'
import {
  isPeerAddressOn,
  podmanNetnsRouteOf,
} from '../src/server/runtime/lab/lab-podman-peer-route.ts'
import type { GuestPeerRoute } from '../src/server/runtime/lab/lab-podman-peer-route.ts'
import { launchVm } from '../src/server/runtime/lab/vm/vm-guest-engine.ts'
import { openPodmanPeerRelay } from '../src/server/runtime/lab/vm/vm-podman-peer-relay.ts'
import { ContainerSupervisor } from '../src/server/runtime/sandbox/container-supervisor.ts'
// Registers the OOB relay module a broker is built with, as the composition root does.
import '../src/server/store.ts'
import { attachedSqliteLab } from './helpers/attached-sqlite-lab.ts'
import { spawnDisposable } from './helpers/disposable.ts'
import { FRESH_STATE, hostAttachForks } from './helpers/fork-db-ports.ts'
import { BRIDGE_MAC, NETWORK_ID, ipv4, podmanShim, routeTable } from './helpers/podman-shim.ts'
import type { Namespace } from './helpers/podman-shim.ts'
import { HEALTHY, VM_HOST, scratch, scripted } from './helpers/scripted-qemu.ts'
import {
  NO_RUN_RELAYS,
  appNetworkOf,
  peerOn,
  REQUIRE_KVM,
  VM_CACHE,
  peerRouteOf,
  provisionedCloningHost,
  published,
  routedBy,
} from './helpers/vm-host-artifacts.ts'
import { strangerOwned } from './helpers/owner-labels.ts'
import { unwatchedForks } from './helpers/fork-sensor-watch.ts'

const exec = promisify(execFile)
const HOST = { kind: 'cloning_host', vm: VM_HOST, agentKey: Buffer.alloc(32, 7) } as const
const NONE: GuestPeerRoute = { kind: 'none' }

/** A real candidate of `app-a`. */
async function candidateOf(t: TestContext): Promise<SnapshotCandidate> {
  const seen: SnapshotCandidate[] = []
  const lab = await attachedSqliteLab(t, 'run-podman', (_req, res) => void res.end('ok'), {
    engine: { capture: () => assert.fail('no VM'), restore: () => assert.fail('no VM') },
    eligibilityOf: async candidate => {
      seen.push(candidate)
      return { kind: 'cold_docker_only', detail: 'scripted' }
    },
  })
  assert.equal((await lab.port.fork(AbortSignal.timeout(10_000), FRESH_STATE)).kind, 'forked')
  return seen[0] ?? assert.fail('the coordinator asked for no eligibility')
}

const onEngine = (candidate: SnapshotCandidate, answer: () => unknown): SnapshotCandidate => {
  const { io } = candidate
  const run = async (): Promise<string> => JSON.stringify(answer())
  return { ...candidate, io: { ...io, live: { ...io.live, exec: { ...io.live.exec, run } } } }
}

describe('the route to a rootless Podman bridge', () => {
  const NETWORK = {
    ...{ id: NETWORK_ID, driver: 'bridge', network_interface: 'podman7', internal: false },
    subnets: [{ subnet: '10.89.6.0/24', gateway: '10.89.6.1' }],
  }
  const CONNECTED = ['podman7', '0006590A', '00000000', '0001', '00FFFFFF']
  const UPLINK = ['eth0', '00000000', '0108A8C0', '0003', '00000000']
  const NAMESPACE: Namespace = {
    interfaces: {
      lo: [{ ...ipv4('127.0.0.1', 8, '00:00:00:00:00:00'), internal: true }],
      eth0: [ipv4('192.168.8.2', 24, 'aa:bb:cc:dd:ee:01')],
      podman7: [ipv4('10.89.6.1', 24)],
    },
    routes: routeTable(UPLINK, CONNECTED),
  }
  const elsewhere = () => ({ docker0: [], podman7: [] })

  async function routeWith(
    t: TestContext,
    candidate: SnapshotCandidate,
    {
      local = NETWORK as unknown,
      live = { Id: NETWORK_ID, Driver: 'bridge' } as unknown,
      ns = NAMESPACE,
    } = {},
  ) {
    const shim = podmanShim(t, () => local, ns)
    const env = {
      ...{ PATH: shim.path, HOME: '/home/u', XDG_RUNTIME_DIR: '/run/user/1000' },
      ...{ DOCKER_HOST: 'unix:///run/live.sock', CONTAINER_HOST: 'unix:///run/live.sock' },
    }
    const asked = { ...onEngine(candidate, () => live), env }
    return { route: await peerRouteOf(asked, elsewhere), shim }
  }

  it('is found by the id the live engine gives, in the local store and its namespace', async t => {
    const candidate = await candidateOf(t)
    const { route, shim } = await routeWith(t, candidate)
    const expected = {
      ...{ kind: 'podman_rootless_netns_relay', podmanBinary: shim.binary, bridgeIf: 'podman7' },
      ...{ bridgeMac: BRIDGE_MAC, gatewayIp: '10.89.6.1', subnet: '10.89.6.0/24' },
    }
    assert.deepEqual(route, expected)
    const starts = shim.logged().filter(({ verb }) => verb !== undefined)
    assert.deepEqual(
      starts.map(({ verb }) => verb),
      ['network', 'unshare'],
    )
    for (const { env } of starts)
      assert.deepEqual(env, ['HOME', 'PATH', 'XDG_RUNTIME_DIR'], 'never sent to another engine')

    const native = await routeWith(t, candidate, { local: [NETWORK], live: NETWORK })
    assert.deepEqual(native.route, { ...expected, podmanBinary: native.shim.binary }, 'native JSON')
  })

  it('is found on an internal network too: its bridge has an address and a route like any other', async t => {
    const local = { ...NETWORK, internal: true }
    const { route, shim } = await routeWith(t, await candidateOf(t), { local })
    assert.deepEqual(route, {
      ...{ kind: 'podman_rootless_netns_relay', podmanBinary: shim.binary, bridgeIf: 'podman7' },
      ...{ bridgeMac: BRIDGE_MAC, gatewayIp: '10.89.6.1', subnet: '10.89.6.0/24' },
    })
  })

  it('is found on a TEST-NET subnet, and on no public one', async t => {
    const candidate = await candidateOf(t)
    const unresolved = published(t, 'lab.fork.snapshot_peer_unresolved')
    /** The network, its bridge and its connected route, all on `prefix`.0/24. */
    const on = (prefix: string, column: string) => ({
      local: { ...NETWORK, subnets: [{ subnet: `${prefix}.0/24`, gateway: `${prefix}.1` }] },
      ns: {
        interfaces: { ...NAMESPACE.interfaces, podman7: [ipv4(`${prefix}.1`, 24)] },
        routes: routeTable(UPLINK, ['podman7', column, '00000000', '0001', '00FFFFFF']),
      },
    })
    const testNets = { '192.0.2': '000200C0', '198.51.100': '006433C6', '203.0.113': '007100CB' }
    for (const [prefix, column] of Object.entries(testNets)) {
      const { route } = await routeWith(t, candidate, on(prefix, column))
      assert.ok(route?.kind === 'podman_rootless_netns_relay', prefix)
      assert.equal(route.subnet, `${prefix}.0/24`)
      assert.equal(route.gatewayIp, `${prefix}.1`)
      assert.ok(isPeerAddressOn(route, `${prefix}.10`))
      for (const end of ['0', '1', '255']) assert.ok(!isPeerAddressOn(route, `${prefix}.${end}`))
      assert.ok(!isPeerAddressOn(route, '10.89.6.7'), 'a private address of another subnet')
    }
    assert.deepEqual(unresolved, [])
    const { route } = await routeWith(t, candidate, on('203.0.114', '007200CB'))
    assert.deepEqual(route, NONE)
    assert.match(JSON.stringify(unresolved), /its gateway is no private or TEST-NET address/)
    const wide = { subnet: '203.0.112.0/20', gatewayIp: '203.0.113.1' }
    assert.ok(!isPeerAddressOn(wide, '203.0.114.7'), 'a public address of a wider subnet')
  })

  it('leaves a bridge of this host to this process', async t => {
    const shim = podmanShim(t, () => NETWORK, NAMESPACE)
    const live = onEngine(await candidateOf(t), () => ({ Id: NETWORK_ID, Driver: 'bridge' }))
    const asked = { ...live, env: { PATH: shim.path } }
    const route = await peerRouteOf(asked, () => ({ 'br-0123456789ab': [] }))
    assert.deepEqual(route, { kind: 'live_bridge_relay' })
    assert.deepEqual(shim.logged(), [])
  })

  for (const internal of [false, true])
    it(`is none unless everything adds up, and says why: internal ${internal}`, async t => {
      const candidate = await candidateOf(t)
      const unresolved = published(t, 'lab.fork.snapshot_peer_unresolved')
      const network = { ...NETWORK, internal }
      const net = (changed: object) => ({ local: { ...network, ...changed } })
      const gateway = (at: string) => net({ subnets: [{ subnet: '10.89.6.0/24', gateway: at }] })
      const held = (changed: Namespace['interfaces']) => ({
        ns: { ...NAMESPACE, interfaces: { ...NAMESPACE.interfaces, ...changed } },
      })
      const routed = (...row: string[]) => ({
        ns: { ...NAMESPACE, routes: routeTable(UPLINK, row) },
      })
      const [name, to, via, up, mask] = CONNECTED as [string, string, string, string, string]
      const cases: Readonly<Record<string, Parameters<typeof routeWith>[2]>> = {
        'another network of the same name': net({ id: 'e'.repeat(64) }),
        'a short id': { live: { Id: '0123456789ab', Driver: 'bridge' } },
        'an overlay': net({ driver: 'macvlan' }),
        'a bad interface name': net({ network_interface: '../podman7' }),
        'two documents': { local: [network, network] },
        'no subnet': net({ subnets: [] }),
        'two IPv4 subnets': net({
          subnets: [...NETWORK.subnets, { subnet: '10.89.9.0/24', gateway: '10.89.9.1' }],
        }),
        'no gateway': net({ subnets: [{ subnet: '10.89.6.0/24' }] }),
        'a public gateway': net({
          subnets: [{ subnet: '203.0.114.0/24', gateway: '203.0.114.1' }],
        }),
        'a gateway outside the subnet': gateway('10.89.7.1'),
        'the broadcast address for a gateway': gateway('10.89.6.255'),
        'no bridge in the namespace': held({ podman7: [] }),
        'another address on the bridge': held({ podman7: [ipv4('10.89.6.2', 24)] }),
        'another prefix on the bridge': held({ podman7: [ipv4('10.89.6.1', 16)] }),
        'no MAC': held({ podman7: [ipv4('10.89.6.1', 24, '00:00:00:00:00:00')] }),
        'a loopback bridge': held({ podman7: [{ ...ipv4('10.89.6.1', 24), internal: true }] }),
        'a wider network on another interface': held({ tun0: [ipv4('10.89.200.9', 16)] }),
        'a narrower one': held({ tun0: [ipv4('10.89.6.129', 25)] }),
        'no route': { ns: { ...NAMESPACE, routes: routeTable(UPLINK) } },
        'a route that is down': routed(name, to, via, '0000', mask),
        'a route through a gateway': routed(name, to, '0108A8C0', '0003', mask),
        'a route of another interface': routed('eth0', to, via, up, mask),
        'a wider route': routed(name, '0000590A', via, up, '0000FFFF'),
      }
      for (const [what, changed] of Object.entries(cases)) {
        const { route } = await routeWith(t, candidate, { local: network, ...changed })
        assert.deepEqual(route, NONE, what)
      }
      assert.equal(unresolved.length, Object.keys(cases).length)
      const without = onEngine(candidate, () => ({ Id: NETWORK_ID, Driver: 'bridge' }))
      assert.deepEqual(await peerRouteOf({ ...without, env: {} }, elsewhere), NONE, 'no podman')
      assert.equal(unresolved.length, Object.keys(cases).length, 'a host without it is no fault')
    })

  const [MAIL, FRONT] = ['a'.repeat(64), 'c'.repeat(64)]
  const ROUTE: GuestPeerRoute = {
    ...{ kind: 'podman_rootless_netns_relay', podmanBinary: '/usr/bin/podman' },
    ...{ bridgeIf: 'podman7', bridgeMac: BRIDGE_MAC },
    ...{ gatewayIp: '10.89.6.1', subnet: '10.89.6.0/24' },
  }
  /** The eligibility of `app-a` with one attested peer that the engine describes as `doc`. */
  const withPeer = (
    candidate: SnapshotCandidate,
    doc: { readonly Id: string },
    relays: Partial<RunRelayLookup>,
  ) => {
    const peer = { container: doc.Id, name: 'sidecar-mail', aliases: ['lab-mail'] }
    const peers = [peerOn(candidate, { ...peer, attestedBy: 'sensors_descriptor' })]
    return eligibleOn(
      HOST,
      {
        ...onEngine(candidate, () => doc),
        env: {},
        peers,
      },
      { ...NO_RUN_RELAYS, ...relays },
    )
  }
  const docOf = (
    candidate: SnapshotCandidate,
    ip: string,
    ports: object,
    Mounts: object[] = [],
  ) => ({
    ...{ Id: MAIL, Config: { ExposedPorts: ports }, Mounts },
    NetworkSettings: { Networks: { app: { NetworkID: appNetworkOf(candidate), IPAddress: ip } } },
  })

  it('leads to the TCP ports of a container address in its subnet, and nowhere else', async t => {
    const candidate = await candidateOf(t)
    const ports = { '1025/tcp': {}, '0/tcp': {}, '65536/tcp': {}, 'x/tcp': {} }
    const at = (ip: string, exposed: object = ports) =>
      withPeer(candidate, docOf(candidate, ip, exposed), routedBy(candidate, ROUTE))
    const out = await at('10.89.6.7')
    assert.ok(out.kind === 'eligible' && out.plan.relayed.kind === 'run_services')
    const networkName = appNetworkOf(candidate)
    const { peers, peerTransports } = out.plan.relayed
    assert.deepEqual(peers, [{ networkName, name: 'sidecar-mail', ip: '10.89.6.7', port: 1025 }])
    assert.deepEqual([...peerTransports.keys()], [networkName])
    assert.deepEqual(peerTransports.get(networkName), {
      ...{ kind: 'podman_rootless_netns', podmanBinary: '/usr/bin/podman', bridgeIf: 'podman7' },
      ...{ bridgeMac: BRIDGE_MAC, gatewayIp: '10.89.6.1' },
    })
    const cold = (why: string) => ({
      kind: 'cold_docker_only',
      detail: `bridged_peer: sidecar-mail (${why})`,
    })
    for (const ip of ['10.89.7.7', '10.89.6.1', '10.89.6.0', '10.89.6.255', '203.0.113.7']) {
      const outside = `peer IP outside bridge subnet: ${ip} is no container address of 10.89.6.0/24`
      assert.deepEqual(await at(ip), cold(outside))
    }
    assert.deepEqual(await at(''), cold(`no IP on network ${appNetworkOf(candidate)}`))
    assert.deepEqual(await at('10.89.6.7', {}), cold('declares no TCP port'))
    // A clone's streams carry TCP alone: relayed without it, its app would miss a service a cold fork reaches.
    const withUdp = await at('10.89.6.7', { ...ports, '53/udp': {} })
    assert.deepEqual(withUdp, cold('UDP port 53 has no stream to a clone'))
  })

  it('keeps the run cold with every peer it does not lead to, and what each one lacks', async t => {
    const candidate = await candidateOf(t)
    const ids = { mail: MAIL, idp: 'b'.repeat(64), oob: FRONT }
    const peers = Object.entries(ids).map(([name, container]) =>
      peerOn(candidate, {
        ...{ container, name: `sidecar-${name}`, aliases: [] },
        attestedBy: 'sensors_descriptor',
      }),
    )
    /** The eligibility of `app-a` whose sidecars are at these addresses, exposing these ports. */
    const withAll = (
      at: Record<keyof typeof ids, readonly [string, object]>,
      peerRoute: GuestPeerRoute = ROUTE,
    ) => {
      const docs = Object.entries(at).map(([name, [ip, ports]]) => ({
        ...docOf(candidate, ip, ports),
        Id: ids[name as keyof typeof ids],
      }))
      const run = async (argv: readonly string[]): Promise<string> =>
        JSON.stringify(docs.find(({ Id }) => Id === argv.at(-1)))
      const { io } = candidate
      return eligibleOn(
        HOST,
        {
          ...{ ...candidate, env: {} },
          io: { ...io, live: { ...io.live, exec: { ...io.live.exec, run } } },
          peers,
        },
        { ...NO_RUN_RELAYS, ...routedBy(candidate, peerRoute) },
      )
    }
    const cold = (...why: string[]) => ({
      kind: 'cold_docker_only',
      detail: `bridged_peer: ${why.join(', ')}`,
    })
    const [tcp, none] = [{ '8080/tcp': {} }, {}]
    const NO_PORT = 'declares no TCP port'
    assert.deepEqual(
      await withAll({
        mail: ['10.89.6.7', none],
        idp: ['10.89.6.8', none],
        oob: ['10.89.6.9', none],
      }),
      cold(`sidecar-mail (${NO_PORT})`, `sidecar-idp (${NO_PORT})`, `sidecar-oob (${NO_PORT})`),
    )
    const outside =
      'peer IP outside bridge subnet: 10.89.7.9 is no container address of 10.89.6.0/24'
    assert.deepEqual(
      await withAll({
        mail: ['10.89.6.7', tcp],
        idp: ['10.89.6.8', none],
        oob: ['10.89.7.9', tcp],
      }),
      cold(`sidecar-idp (${NO_PORT})`, `sidecar-oob (${outside})`),
      'a peer it leads to is not named',
    )
    assert.deepEqual(
      await withAll(
        { mail: ['10.89.6.7', tcp], idp: ['10.89.6.8', none], oob: ['10.89.6.9', tcp] },
        NONE,
      ),
      cold(
        'sidecar-mail (no bridge route to guest)',
        `sidecar-idp (${NO_PORT})`,
        'sidecar-oob (no bridge route to guest)',
      ),
    )
    const all = await withAll({
      ...{ mail: ['10.89.6.7', tcp], idp: ['10.89.6.8', tcp], oob: ['10.89.6.9', tcp] },
    })
    assert.equal(all.kind, 'eligible')
  })

  it("is not needed by a front of the run's own external services", async t => {
    const candidate = await candidateOf(t)
    const front = scratch(t)
    const mounts = [{ Type: 'bind', Source: front, Destination: LAB_EXT_DIR }]
    const doc = { ...docOf(candidate, '10.89.6.9', { '2525/tcp': {} }, mounts), Id: FRONT }
    const extServices = (served: string): RunRelayLookup['extServices'] => ({
      extHostFor: () => ({ openCloneScope: () => assert.fail('nothing is cloned') }),
      servesSocketsIn: (_runId, dir) => dir === served,
      bindClone: () => assert.fail('nothing is cloned'),
    })
    const relays = { ...routedBy(candidate, NONE), extServices: extServices(front) }
    const out = await withPeer(candidate, doc, relays)
    assert.ok(out.kind === 'eligible' && out.plan.relayed.kind === 'run_services')
    assert.deepEqual(out.plan.relayed.peers, [])
    const foreign = { ...routedBy(candidate, NONE), extServices: extServices('/srv/other') }
    assert.equal((await withPeer(candidate, doc, foreign)).kind, 'cold_docker_only')
  })
})

describe('a relay process that names the socket directory of its VM', () => {
  /** A process with `word` on its command line that ends with 7 on `SIGTERM`. */
  async function helper(t: TestContext, word: string) {
    const script =
      "process.on('SIGTERM', () => process.exit(7)); setInterval(() => {}, 1e6); console.log('up')"
    const spawned = spawnDisposable(t, process.execPath, ['-e', script, word], {
      stdio: ['ignore', 'pipe', 'ignore'],
    })
    const exited = once(spawned.child, 'exit')
    await once(spawned.child.stdout ?? assert.fail('no stdout'), 'data')
    return { ...spawned, exited }
  }
  const claimed = (t: TestContext) => {
    const [vmToken, dir] = ['ab'.repeat(12) + process.pid, scratch(t, '/var/tmp')]
    const [overlayDir, socketDir] = [join(dir, vmToken), join(dir, 's')]
    for (const path of [overlayDir, socketDir]) mkdirSync(path)
    return { kind: 'vm_clone' as const, vmToken, scope: 'f', overlayDir, socketDir }
  }

  it('does not hold up the capture, which waits for QEMU alone', async t => {
    const vm = claimed(t)
    const relay = await helper(t, `${vm.socketDir}/r/peer-8100.sock`)
    const { input, signal } = await scripted(t, HEALTHY)
    const scope = new RunScope()
    t.after(() => scope.dispose())
    const { overlayDir, socketDir } = vm
    const { qmp, ended } = await launchVm(scope, {
      ...{ host: input.ports.host, vm, guest: input.template.guest, signal },
      relays: { socketDir, guestForwards: [], endHelpers: async () => {}, close: async () => {} },
      machine: {
        ...{ mode: 'restore', ramWrites: 'private', ramFile: join(overlayDir, 'ram') },
        ...{ overlayDisk: join(overlayDir, 'disk'), backingDisk: join(socketDir, 'disk') },
        generationId: '00000000-0000-4000-8000-000000000000',
      },
    })
    assert.equal(ended.aborted, false, 'QEMU runs')
    assert.equal((await qmp.execute('quit', {})).kind, 'ok')
    if (!ended.aborted) await once(ended, 'abort', { signal: AbortSignal.timeout(5_000) })
    assert.equal(relay.child.exitCode, null, 'the relay still runs')
  })

  it('is ended by its relays before the VM is killed, and by SIGKILL when that fails', async t => {
    for (const graceful of [true, false]) {
      const vm = claimed(t)
      const relay = await helper(t, `${vm.socketDir}/r/peer-8100.sock`)
      const scope = new RunScope()
      const { socketDir } = vm
      const loader = '/opt/lib/ld-musl-x86_64.so.1'
      const ended = launchVm(scope, {
        host: {
          ...VM_HOST,
          qemu: { argv: [process.execPath, '-e', 'process.exit(1)', '--'], env: {} },
          socat: { argv: [loader, '--library-path', '/opt/lib', '/opt/bin/socat'], env: {} },
        },
        ...{ vm, signal: AbortSignal.timeout(10_000) },
        guest: {
          ...{ shape: { cpus: 1, memoryMiB: 1 }, agentPort: 7000, appPort: 8080 },
          agentKey: Buffer.alloc(32, 9),
        },
        relays: {
          ...{ socketDir, guestForwards: [], close: async () => {} },
          endHelpers: () => (graceful ? relay.killGroup() : Promise.reject(new Error('scripted'))),
        },
        machine: {
          ...{ mode: 'restore', ramWrites: 'private', ramFile: join(vm.overlayDir, 'ram') },
          ...{ overlayDisk: join(vm.overlayDir, 'disk'), backingDisk: join(socketDir, 'disk') },
          generationId: '00000000-0000-4000-8000-000000000000',
        },
      })
      await assert.rejects(ended)
      const disposed = scope.dispose()
      await (graceful ? disposed : assert.rejects(disposed, /scripted/))
      assert.deepEqual(await relay.exited, graceful ? [7, null] : [null, 'SIGKILL'])
    }
  })
})

/** Counts its notes; `/mail/<host>/<port>/<to>` sends one mail there, `/get/<host>/<port>/<path>` reads a page there. */
const APP = `
import http.server, smtplib, sqlite3, urllib.request
def notes():
    with sqlite3.connect("/data/app.db") as c: return c.execute("SELECT count(*) FROM notes").fetchone()[0]
class App(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body, words = str(notes()), self.path.split("/")[1:]
        try:
            if words[0] == "mail":
                with smtplib.SMTP(words[1], int(words[2]), timeout=10) as s: s.sendmail("app@example.test", [words[3]], "Subject: reset\\n\\nhi")
                body = "sent"
            if words[0] == "get":
                body = urllib.request.urlopen(f"http://{words[1]}:{words[2]}/" + "/".join(words[3:]), timeout=10).read().decode()
        except Exception as e: body = "failed: " + repr(e)
        raw = body.encode()
        self.send_response(200); self.send_header("content-length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
with sqlite3.connect("/data/app.db") as c:
    c.executescript("CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY); INSERT INTO notes DEFAULT VALUES")
http.server.ThreadingHTTPServer(("0.0.0.0", 3000), App).serve_forever()
`
/** Prints each recipient, on a declared port and on one it does not declare. */
const CATCHER = `
import socketserver, threading
class Mail(socketserver.StreamRequestHandler):
    def handle(self):
        say = lambda line: self.wfile.write(line + b"\\r\\n")
        say(b"220 sidecar-mail")
        while (line := self.rfile.readline()):
            verb = line[:4].upper()
            if verb == b"RCPT": print(line.decode().strip(), flush=True)
            if verb == b"DATA":
                say(b"354 go")
                while self.rfile.readline() != b".\\r\\n": pass
            say(b"221 bye" if verb == b"QUIT" else b"250 ok")
            if verb == b"QUIT": return
threading.Thread(target=socketserver.ThreadingTCPServer(("0.0.0.0", 1026), Mail).serve_forever).start()
socketserver.ThreadingTCPServer(("0.0.0.0", 1025), Mail).serve_forever()
`
const IDP = `
import http.server
class Idp(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(b"sidecar-idp for " + self.client_address[0].encode())
http.server.ThreadingHTTPServer(("0.0.0.0", 9000), Idp).serve_forever()
`
/** Sends every connection to the host socket in its bind mount, as a farm's canary relay does. */
const OOB_RELAY = `
import socket, socketserver, threading
class Relay(socketserver.BaseRequestHandler):
    def handle(self):
        with socket.socket(socket.AF_UNIX) as host:
            host.connect("/run/oob/${FARM_OOB_RELAY_SOCKET}")
            def pump(src, dst):
                while (data := src.recv(65536)): dst.sendall(data)
                dst.shutdown(socket.SHUT_WR)
            up = threading.Thread(target=pump, args=(self.request, host), daemon=True)
            up.start(); pump(host, self.request)
socketserver.ThreadingTCPServer(("0.0.0.0", 8080), Relay).serve_forever()
`

/** A canary broker of this process on the relay's host socket, for as long as `scope` lasts. */
async function boundBroker(scope: RunScope, relaySocketPath: string): Promise<CanaryBroker> {
  const broker = new CanaryBroker()
  scope.defer(async () => {
    await broker.stopListener()
    broker.closeOob()
  })
  await broker.startListener({ host: '127.0.0.1', port: 0, relaySocketPath })
  return broker
}

const IMAGE = 'docker.io/library/python:3.12-alpine'

/** Why this host cannot run a container on its own rootless Podman without pulling, or null when it can. */
async function rootlessPodmanLack(): Promise<string | null> {
  try {
    const { stdout } = await exec('podman', ['info', '--format', '{{.Host.Security.Rootless}}'], {
      env: withSessionBus(process.env),
    })
    if (stdout.trim() !== 'true') return 'podman is not rootless'
    await exec('podman', ['image', 'exists', IMAGE], { env: withSessionBus(process.env) })
    return null
  } catch (err) {
    return `no rootless podman with ${IMAGE}: ${String(err)}`
  }
}

/** What an HTTP server behind the socket at `path` answers; nothing when the relay drops the connection. */
const askSocket = (path: string): Promise<string> =>
  new Promise(resolve => {
    let got = ''
    const client = connect({ path }, () => client.write('GET / HTTP/1.0\r\n\r\n'))
    client.on('data', data => (got += data.toString()))
    client.on('error', () => {})
    client.on('close', () => resolve(got))
  })

it('a relay dials a container on a real internal rootless Podman network, from its bridge', async t => {
  const lack = await rootlessPodmanLack()
  if (lack !== null) return REQUIRE_KVM ? assert.fail(lack) : t.skip(lack)
  const podman = async (...args: string[]) =>
    (await exec('podman', args, { env: withSessionBus(process.env) })).stdout.trim()
  const id = `p613i-${process.pid}-${Date.now().toString(36)}`
  const [net, bare, peer, barePeer] = [`${id}-net`, `${id}-bare`, `${id}-peer`, `${id}-bare-peer`]
  const teardown = new RunScope()
  t.after(() => teardown.dispose())
  teardown.defer(async () => {
    await podman('rm', '--force', '--ignore', '--time', '0', peer, barePeer)
    await podman('network', 'rm', '--force', net, bare)
  })
  await podman('network', 'create', '--internal', ...strangerOwned, net)
  await podman('network', 'create', '--internal', '--disable-dns', ...strangerOwned, bare)
  const start = (name: string, network: string) =>
    podman(
      ...['run', '--detach', ...strangerOwned, '--pull', 'never', '--name', name],
      ...['--network', network],
      ...['--user', '1000:1000', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges'],
      ...['--memory', '256m', IMAGE, 'python3', '-c', IDP],
    )
  await Promise.all([start(peer, net), start(barePeer, bare)])
  const env = { ...process.env }
  env.XDG_RUNTIME_DIR ??= `/run/user/${userInfo().uid}`
  const signal = AbortSignal.any([t.signal, AbortSignal.timeout(60_000)])
  const routeTo = async (networkName: string) => {
    const [doc] = JSON.parse(await podman('network', 'inspect', networkName))
    assert.equal(doc.internal, true)
    return podmanNetnsRouteOf({ networkName, networkId: doc.id, env, signal })
  }
  const route = (await routeTo(net)) ?? assert.fail('no podman')
  await assert.rejects(routeTo(bare), /its gateway is no private or TEST-NET address/)

  const networks = JSON.parse(
    await podman('inspect', '--format', '{{json .NetworkSettings.Networks}}', peer),
  )
  const socketPath = join(scratch(t, '/var/tmp'), 'peer.sock')
  const { subnet: _subnet, ...bridge } = route
  const end = await openPodmanPeerRelay(teardown, {
    env,
    segments: [{ bridge, peers: [{ socketPath, ip: networks[net].IPAddress, port: 9000 }] }],
  })
  let answer = ''
  while ((answer = await askSocket(socketPath)) === '') await delay(100, undefined, { signal })
  assert.ok(answer.endsWith(`sidecar-idp for ${route.gatewayIp}`), answer)
  await end()

  await podman('rm', '--force', '--time', '0', peer)
  await assert.rejects(routeTo(net), /does not hold/, 'its bridge goes with its last container')
})

const KVM = { skip: REQUIRE_KVM ? false : 'KOVO_REQUIRE_KVM_TESTS is not set' }
const REACHED =
  'clones of an app on a rootless Podman bridge reach its attested sidecars, and nothing else there'

for (const oobState of ['idle', 'active'] as const)
  it(`${REACHED}: ${oobState} sidecar-oob`, KVM, async t => {
    await provisionedCloningHost(t.signal)
    const podman = async (...args: string[]) =>
      (await exec('podman', args, { env: withSessionBus(process.env) })).stdout.trim()
    const cold = published(t, 'lab.fork.snapshot_cold_docker_only')
    const captured = published(t, 'lab.fork.vm_template_captured')
    const served = published(t, 'lab.fork.vm_clone_served')
    const unresolved = published(t, 'lab.fork.snapshot_peer_unresolved')
    const runId = `p613r-${process.pid}-${Date.now().toString(36)}`
    const dir = mkdtempSync(join(VM_CACHE, 'app-'))
    const sockets = mkdtempSync('/var/tmp/kvp-')
    const [image, net, data] = [`localhost/kovo-p613r:${runId}`, `${runId}-net`, `${runId}-data`]
    const [mail, idp, oob] = ['mail', 'idp', 'oob'].map(name => `${runId}-${name}`) as [
      ...[string, string, string],
    ]
    const late = `${runId}-late`
    // Last in, first out: the run ends before its stack, and its stack before the engine endpoint.
    const teardown = new RunScope()
    t.after(() => teardown.dispose())
    teardown.defer(async () => {
      await podman('rm', '--force', '--ignore', '--time', '0', runId, mail, idp, oob, late)
      await podman('volume', 'rm', '--force', data)
      await podman('network', 'rm', '--force', net)
      await podman('image', 'rm', '--force', image).catch(() => '')
      for (const path of [dir, sockets]) rmSync(path, { recursive: true, force: true })
    })
    // An engine endpoint of its own: the suite needs no user unit.
    const socket = join(sockets, 'podman.sock')
    spawnOnHost(teardown, 'podman', ['system', 'service', '--time', '0', `unix://${socket}`], {
      env: withSessionBus(process.env),
      stdio: 'ignore',
    })
    // What a fork reads of the operator's environment is this process's own.
    const { DOCKER_HOST, XDG_RUNTIME_DIR } = process.env
    teardown.defer(() => {
      for (const [key, was] of Object.entries({ DOCKER_HOST, XDG_RUNTIME_DIR }))
        if (was === undefined) delete process.env[key]
        else process.env[key] = was
    })
    process.env.DOCKER_HOST = `unix://${socket}`
    process.env.XDG_RUNTIME_DIR ??= `/run/user/${userInfo().uid}`
    const { env } = process
    const [context, oobDir] = [join(dir, 'context'), join(sockets, 'o')]
    for (const path of [context, oobDir]) mkdirSync(path)
    chmodSync(oobDir, 0o711) // whatever the umask: the relay's user looks its socket up in there
    for (const [file, text] of Object.entries({
      ...{ 'app.py': APP, 'mail.py': CATCHER, 'idp.py': IDP, 'oob.py': OOB_RELAY },
    }))
      writeFileSync(join(context, file), text)
    const own = 'RUN mkdir /data && chown 1000:1000 /data'
    const from = `FROM docker.io/library/python:3.12-alpine\n${own}\nCOPY --chmod=644 *.py /\n`
    writeFileSync(join(context, 'Dockerfile'), from)
    await podman(
      'pull',
      '--quiet',
      '--policy',
      'missing',
      `docker.io/library/${LAB_PROXY_IMAGE_DEFAULT}`,
    )
    await podman('build', '--quiet', '--network=none', '--tag', image, context)
    await podman('network', 'create', ...strangerOwned, net)
    await podman('volume', 'create', ...strangerOwned, data)
    const broker =
      oobState === 'active'
        ? await boundBroker(teardown, join(oobDir, FARM_OOB_RELAY_SOCKET))
        : null
    assert.equal(hasActiveCanaryRelayBinding(), oobState === 'active')
    const oobRuns =
      oobState === 'active'
        ? ['--expose', '8080', image, 'python3', '/oob.py']
        : [image, 'sleep', 'infinity']
    const hardened = [
      ...['--user', '1000:1000', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges'],
      ...['--memory', '256m', '--network', net],
    ]
    const sidecar = (name: string, alias: string, ...rest: string[]) =>
      podman(
        ...['run', '--detach', ...strangerOwned, '--name', name, '--network-alias', alias],
        ...[...hardened, ...rest],
      )
    // Its log is read below: in a file of its own, no other output on the host can crowd it out.
    const ownLog = ['--log-driver', 'k8s-file']
    const peers = await Promise.all([
      sidecar(mail, 'sidecar-mail', ...ownLog, '--expose', '1025', image, 'python3', '/mail.py'),
      sidecar(idp, 'sidecar-idp', '--expose', '9000', image, 'python3', '/idp.py'),
      sidecar(oob, 'sidecar-oob', '--volume', `${oobDir}:/run/oob`, ...oobRuns),
    ])
    await podman(
      ...['run', '--detach', ...strangerOwned, '--name', runId, ...hardened],
      ...['--volume', `${data}:/data`],
      ...['--label', `com.docker.compose.project=${runId}`],
      ...['--label', 'com.docker.compose.service=web'],
      ...['--label', 'com.docker.compose.oneoff=False'],
      ...['--publish', '127.0.0.1::3000', '--env', 'DB_FILE=/data/app.db'],
      ...[image, 'python3', '/app.py'],
    )
    const origin = `http://${await podman('port', runId, '3000/tcp')}`
    const ask = async (at: string, path = '/') =>
      (await fetch(at + path, { signal: t.signal })).text()
    const healthy = AbortSignal.any([t.signal, AbortSignal.timeout(60_000)])
    while ((await ask(origin).catch(() => '')) !== '1')
      await delay(100, undefined, { signal: healthy })
    for (const name of [mail, idp, oob]) assert.equal(await podman('port', name), '', 'unpublished')
    const onNetwork = () =>
      podman('ps', '--all', '--filter', `network=${net}`, '--format', '{{.Names}}').then(out =>
        out.split('\n').sort(),
      )
    const before = await onNetwork()
    /** A canary of its own for `who`: the path that calls it back through the relay, and the callbacks it had. */
    const canaryOf = (who: string) => {
      if (broker === null) return null
      const { httpUrl, token } = broker.mintCanary(runId, who)
      const path = `/get/sidecar-oob/8080${new URL(httpUrl).pathname}`
      return { path, hits: () => broker.checkCanary(token, { runId }).hits.length }
    }
    const live = canaryOf('live')
    while (live !== null && live.hits() === 0) {
      await ask(origin, live.path)
      await delay(100, undefined, { signal: healthy })
    }

    const engine: DockerRunner = (argv, signal, role) =>
      runEngineArgv(argv, signal, role ?? 'lab', env)
    const run: DbPlantExecutor = {
      run: (argv, signal) => engine([...argv], signal),
      listSqliteFiles: (query, on) => listSqliteFiles(query, on, env),
      readSession: { kind: 'startup_one_shot' },
    }
    const stateDir = join(dir, 'state')
    const routes: GuestPeerRoute[] = []
    const snapshots = hostForkSnapshots(VM_CACHE)(NO_RUN_RELAYS)
    const router = hostAttachForks({
      ...{ docker: engine, exec: run, env, healthTimeoutMs: 60_000 },
      ...{ s0: new S0Ledger(), relayImage: { kind: 'lab_proxy_default' } },
      ...{ fsSentinelFor: () => undefined, watchForkSensors: unwatchedForks },
      discover: (at, signal, attested) => discoverAttachLiveDbs(run, at, signal, attested),
      supervisor: new ContainerSupervisor({ docker: engine, stateDir, ownerPid: process.pid }),
      snapshots: {
        ...snapshots,
        eligibilityOf: async candidate => {
          routes.push(await peerRouteOf(candidate))
          return snapshots.eligibilityOf(candidate)
        },
      },
    })
    teardown.defer(() => router.disposeAll())
    router.attestBridgePeers(runId, new Set(peers))
    const port = router.portFor(runId, origin)
    const open = async () => {
      const out = await port.fork(t.signal, FRESH_STATE)
      return out.kind === 'forked' ? out.fork : assert.fail(JSON.stringify(out))
    }
    const forks = await Promise.all([open(), open()])
    assert.deepEqual([cold, unresolved], [[], []])
    assert.deepEqual(
      routes.map(({ kind }) => kind),
      ['podman_rootless_netns_relay'],
    )
    assert.equal(captured.length, 1)
    assert.ok(served.length > 0)
    /** Every process of a relay of this run, by the directory its sockets are under. */
    const relays = (): string[] =>
      readdirSync('/proc').filter(pid => {
        try {
          const cmdline = readFileSync(`/proc/${pid}/cmdline`, 'utf8')
          return cmdline.includes('--rootless-netns') && cmdline.includes(networkGateway())
        } catch {
          return false // not a process, or one that just ended
        }
      })
    const networkGateway = (): string => {
      const [route] = routes
      return route?.kind === 'podman_rootless_netns_relay' ? `"${route.gatewayIp}"` : assert.fail()
    }
    assert.ok(relays().length > 0)

    // A sibling nobody attested, on the same bridge by the time the clones look for it.
    await sidecar(late, 'sidecar-late', '--expose', '9000', image, 'python3', '/idp.py')
    const lateIp = JSON.parse(
      await podman('inspect', '--format', '{{json .NetworkSettings.Networks}}', late),
    )
    while (!(await ask(origin, `/get/${lateIp[net].IPAddress}/9000`)).startsWith('sidecar-idp'))
      await delay(100, undefined, { signal: t.signal })
    await Promise.all(
      forks.map(async ({ origin: at, entropy }, n) => {
        assert.equal(entropy.kind, 'template_clone')
        assert.equal(await ask(at, `/mail/sidecar-mail/1025/f${n}@example.test`), 'sent')
        assert.match(await ask(at, '/get/sidecar-idp/9000'), /^sidecar-idp for /)
        const canary = canaryOf(`f${n}`)
        if (canary !== null) {
          assert.doesNotMatch(await ask(at, canary.path), /^failed: /)
          assert.equal(canary.hits(), 1, 'its callback reached the broker of the run')
        }
        // It declares only 1025, but a cold fork reaches this listener too.
        assert.equal(await ask(at, `/mail/sidecar-mail/1026/u${n}@example.test`), 'sent')
        for (const refused of [
          `/mail/sidecar-mail/1027/f${n}@example.test`,
          ...(oobState === 'idle' ? ['/get/sidecar-oob/8080'] : []),
          '/get/sidecar-late/9000',
          `/get/${lateIp[net].IPAddress}/9000`,
        ])
          assert.match(await ask(at, refused), /^failed: /, refused)
      }),
    )
    const caught = await podman('logs', mail)
    for (const who of ['f0', 'f1', 'u0', 'u1'])
      assert.ok(caught.includes(`${who}@example.test`), caught)
    // The live app reaches the undeclared port as its clones do.
    assert.equal(await ask(origin, '/mail/sidecar-mail/1026/live@example.test'), 'sent')

    await router.disposeRun(runId)
    assert.deepEqual(relays(), [], 'no relay process outlives the run')
    assert.deepEqual(await onNetwork(), [...before, late].sort(), 'no container was added')
    assert.deepEqual([cold, unresolved], [[], []], 'nothing went cold on the way')
  })
