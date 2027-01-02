/**
 * A canary relay container beside `app-a` (`$0`, no Docker, no KVM): the operator's sensors descriptor attests it, and it
 * forwards every connection to one AF_UNIX socket on the host.
 *
 *   - idle (nothing listens on that socket, or only the farm's demultiplexer does): the run is cloned, on the route
 *     production has;
 *   - active (a canary broker of this process holds a relay socket, or the environment names one): relayed where a guest is routed to the clone's relays, else the run stays on cold Docker;
 *   - whatever the host cannot attest as an idle relay stays on cold Docker with `bridged_peer`.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import type { TestContext } from 'node:test'
import { FARM_OOB_RELAY_SOCKET } from '../scripts/lib/upper-bound-oob-relay.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { RunScope } from '../src/server/core/fx/run-scope.ts'
import {
  hasActiveCanaryRelayBinding,
  registerCanaryRelayBinding,
  unregisterCanaryRelayBinding,
} from '../src/server/core/ports/canary-relay-binding.ts'
import { listenDisposableStream } from '../src/server/runtime/disposable-handles.ts'
import { eligibleOn } from '../src/server/runtime/lab/lab-fork-snapshot-host.ts'
import type { GuestPeerRoute } from '../src/server/runtime/lab/lab-podman-peer-route.ts'
import type { SnapshotCandidate } from '../src/server/runtime/lab/lab-fork-snapshot.ts'
// Registers the OOB relay module a broker is built with, as the composition root does.
import '../src/server/store.ts'
import { attachedSqliteLab } from './helpers/attached-sqlite-lab.ts'
import { FRESH_STATE } from './helpers/fork-db-ports.ts'
import {
  NO_RUN_RELAYS,
  appNetworkOf,
  peerOn,
  published,
  routedBy,
} from './helpers/vm-host-artifacts.ts'

const launcher = { argv: [], env: {} }
const host: Parameters<typeof eligibleOn>[0] = {
  kind: 'cloning_host',
  vm: {
    kind: 'kvm_snapshot',
    ...{ qemu: launcher, qemuImg: launcher, socat: launcher },
    ...{ arch: 'x86_64', firmwareDir: '/fw' },
    guestImage: {
      ...{ path: '/guest.qcow2', sha256: 'a'.repeat(64) },
      boot: { kind: 'boot_sector' },
    },
  },
  agentKey: Buffer.alloc(32, 7),
}
const UNROUTED: GuestPeerRoute = { kind: 'none' }
const ROUTED: GuestPeerRoute = { kind: 'live_bridge_relay' }
const NAME = 'app-a-relay-1'
/** Cold Docker, for the one reason `NAME` has no stand-in. */
const coldFor = (why: string) => ({
  kind: 'cold_docker_only',
  detail: `bridged_peer: ${NAME} (${why})`,
})
const COLD = coldFor('no bridge route to guest')
const RELAY_ID = 'c'.repeat(64)

/** A real candidate of `app-a`, and a relay whose bind-mounted host directory is `dir`. */
async function relayLab(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'koob-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const scope = new RunScope()
  t.after(() => scope.dispose())
  const seen: SnapshotCandidate[] = []
  const lab = await attachedSqliteLab(t, 'run-relay', (_req, res) => void res.end('ok'), {
    engine: { capture: () => assert.fail('no VM'), restore: () => assert.fail('no VM') },
    eligibilityOf: async candidate => {
      seen.push(candidate)
      return { kind: 'cold_docker_only', detail: 'scripted' }
    },
  })
  assert.equal((await lab.port.fork(AbortSignal.timeout(10_000), FRESH_STATE)).kind, 'forked')
  const candidate = seen[0] ?? assert.fail('the coordinator asked for no eligibility')
  const bind = { Type: 'bind', Source: dir, Destination: '/run/oob' }
  const relay = {
    Id: RELAY_ID,
    Config: { ExposedPorts: { '8080/tcp': {} } },
    NetworkSettings: {
      Ports: {},
      Networks: { app: { NetworkID: appNetworkOf(candidate), IPAddress: '10.89.0.9' } },
    },
    Mounts: [bind] as object[] | null,
  }
  const socketPath = join(dir, FARM_OOB_RELAY_SOCKET)
  const ask = (
    peerRoute: GuestPeerRoute,
    {
      doc = relay,
      env = {},
      attestedBy = 'sensors_descriptor',
    }: {
      doc?: object
      env?: NodeJS.ProcessEnv
      attestedBy?: 'sensors_descriptor' | 'run_egress_sink'
    } = {},
  ) => {
    const { io } = candidate
    const run = async (): Promise<string> => JSON.stringify(doc)
    const peer = { container: RELAY_ID, name: NAME, aliases: ['oob-relay'] }
    return eligibleOn(
      host,
      {
        ...{ ...candidate, env },
        io: { ...io, live: { ...io.live, exec: { ...io.live.exec, run } } },
        peers: [peerOn(candidate, { ...peer, attestedBy })],
      },
      { ...NO_RUN_RELAYS, ...routedBy(candidate, peerRoute) },
    )
  }
  /** A listener no broker of this process holds: the farm's demultiplexer. */
  const listen = () => listenDisposableStream(scope, socket => socket.destroy(), { socketPath })
  /** The same listener, held by a broker. */
  const listenBound = async () => {
    registerCanaryRelayBinding(socketPath)
    let bound = true
    const release = () => {
      if (bound) unregisterCanaryRelayBinding(socketPath)
      bound = false
    }
    t.after(release)
    return { listener: await listen(), release }
  }
  const networkName = appNetworkOf(candidate)
  return { ask, bind, dir, listen, listenBound, networkName, relay, socketPath }
}

describe('a canary relay beside the target', () => {
  it('does not hold cloning back while nothing listens behind it', async t => {
    const { ask } = await relayLab(t)
    for (const route of [UNROUTED, ROUTED]) {
      const out = await ask(route)
      assert.ok(out.kind === 'eligible', JSON.stringify(out))
      assert.deepEqual(out.plan.relayed, { kind: 'none' }, 'no stream stands in for it')
    }
  })

  it('is relayed while a broker listens behind it, where a guest is routed to it', async t => {
    const { ask, listenBound, networkName, socketPath } = await relayLab(t)
    await listenBound()
    const out = await ask(ROUTED)
    assert.ok(out.kind === 'eligible' && out.plan.relayed.kind === 'run_services')
    const live = { networkName, name: NAME, ip: '10.89.0.9', port: 8080 }
    assert.deepEqual(out.plan.relayed.peers, [live])
    assert.ok(existsSync(socketPath), 'the live socket of the broker is left alone')
  })

  it('keeps the run cold while a broker listens behind it and no guest reaches it', async t => {
    const { ask, listenBound } = await relayLab(t)
    const { listener, release } = await listenBound()
    assert.deepEqual(await ask(UNROUTED), COLD)
    await listener.close()
    release()
    assert.equal((await ask(UNROUTED)).kind, 'eligible', 'the broker alone kept it cold')
  })

  it("does not hold cloning back while only the farm's demultiplexer listens behind it", async t => {
    const { ask, listen, relay, socketPath } = await relayLab(t)
    await listen()
    for (const route of [UNROUTED, ROUTED]) {
      const out = await ask(route)
      assert.ok(out.kind === 'eligible', JSON.stringify(out))
      assert.deepEqual(out.plan.relayed, { kind: 'none' }, 'no stream stands in for it')
    }
    assert.ok(existsSync(socketPath), 'its live socket is left alone')
    const env = { KOVO_CANARY_RELAY_SOCKET: socketPath }
    assert.deepEqual(await ask(UNROUTED, { env }), COLD, 'the run configures it')
    const doc = { ...relay, Mounts: [] }
    assert.deepEqual(await ask(UNROUTED, { doc }), COLD, 'a peer that is no relay')
  })

  it('keeps the run cold for as long as a real broker holds the socket, whatever the environment says', async t => {
    const { ask, socketPath } = await relayLab(t)
    const broker = new CanaryBroker()
    t.after(async () => {
      await broker.stopListener()
      broker.closeOob()
    })
    const listener = { host: '127.0.0.1', port: 0, relaySocketPath: socketPath }
    await broker.startListener(listener)
    await broker.startListener(listener)
    const sink = { attestedBy: 'run_egress_sink' } as const
    assert.deepEqual(await ask(UNROUTED), COLD)
    const noSink = coldFor('an egress sink with a canary relay that no clone has')
    assert.deepEqual(await ask(UNROUTED, sink), noSink, 'the egress sink too')

    const second = new CanaryBroker()
    t.after(async () => {
      await second.stopListener()
      second.closeOob()
    })
    await assert.rejects(second.startListener(listener), { code: 'EADDRINUSE' })
    assert.deepEqual(await ask(UNROUTED), COLD, 'a failed bind releases no binding but its own')

    await broker.stopListener()
    assert.deepEqual(await ask(UNROUTED), COLD, 'the relay socket outlives the TCP listener')
    broker.closeOob()
    broker.closeOob()
    assert.equal(hasActiveCanaryRelayBinding(), false, 'no binding leaks')
    assert.equal((await ask(UNROUTED)).kind, 'eligible')
    assert.equal((await ask(UNROUTED, sink)).kind, 'eligible')
  })

  it('sees a broker of the other module copy in the process', async t => {
    const { ask, socketPath } = await relayLab(t)
    const url = new URL('../src/server/core/ports/canary-relay-binding.ts?copy', import.meta.url)
    const copy: {
      registerCanaryRelayBinding: typeof registerCanaryRelayBinding
      unregisterCanaryRelayBinding: typeof unregisterCanaryRelayBinding
    } = await import(url.href)
    assert.notEqual(copy.registerCanaryRelayBinding, registerCanaryRelayBinding)
    copy.registerCanaryRelayBinding(socketPath)
    t.after(() => copy.unregisterCanaryRelayBinding(socketPath))
    assert.deepEqual(await ask(UNROUTED), COLD)
  })

  it('keeps the run cold when the run configures a relay socket, bound yet or not', async t => {
    const { ask, socketPath } = await relayLab(t)
    const env = { KOVO_CANARY_RELAY_SOCKET: socketPath }
    assert.deepEqual(await ask(UNROUTED, { env }), COLD)
  })

  it('keeps the run cold when the active relay has no endpoint to relay to', async t => {
    const { ask, listenBound, networkName, relay } = await relayLab(t)
    await listenBound()
    const doc = { ...relay, NetworkSettings: { Ports: {}, Networks: {} } }
    assert.deepEqual(await ask(ROUTED, { doc }), coldFor(`no IP on network ${networkName}`))
  })

  it('takes nothing but its one bind for an idle relay', async t => {
    const { ask, bind, dir, relay } = await relayLab(t)
    const cases: Readonly<Record<string, object>> = {
      'no mount': { ...relay, Mounts: null },
      'a bind elsewhere': { ...relay, Mounts: [{ ...bind, Destination: '/srv/data' }] },
      'a volume': { ...relay, Mounts: [{ ...bind, Type: 'volume' }] },
      'a relative source': { ...relay, Mounts: [{ ...bind, Source: 'oob' }] },
      'two mounts there': { ...relay, Mounts: [bind, bind] },
    }
    for (const [what, doc] of Object.entries(cases))
      assert.deepEqual(await ask(UNROUTED, { doc }), COLD, what)
    const other = { ...relay, Id: 'd'.repeat(64) }
    const unattested = coldFor('unattested peer: the engine answered another id')
    assert.deepEqual(await ask(UNROUTED, { doc: other }), unattested, 'another container')

    const unresolved = published(t, 'lab.fork.snapshot_peer_unresolved')
    const foreign = { ...relay, Mounts: [{ ...bind, Source: join(dir, 'not-on-this-host') }] }
    const outs = [await ask(UNROUTED, { doc: foreign })] // a directory of another host
    const odd = join(dir, 'odd')
    mkdirSync(odd)
    writeFileSync(join(odd, FARM_OOB_RELAY_SOCKET), '')
    const doc = { ...relay, Mounts: [{ ...bind, Source: odd }] }
    outs.push(await ask(UNROUTED, { doc })) // a file where the socket belongs
    assert.deepEqual(
      outs,
      unresolved.map(({ detail }) => coldFor(`unresolved: ${String(detail)}`)),
      'the run says why too',
    )
    assert.deepEqual(
      unresolved.map(({ peer }) => peer),
      [NAME, NAME],
      'both say why',
    )
  })
})
