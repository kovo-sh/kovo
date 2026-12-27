/**
 * A canary relay container beside `app-a` (`$0`, no Docker, no KVM): the operator's sensors descriptor attests it, and it
 * forwards every connection to one AF_UNIX socket on the host.
 *
 *   - idle (nothing listens on that socket): the run is cloned, on the route production has;
 *   - active: relayed where a guest is routed to the clone's relays, else the run stays on cold Docker;
 *   - whatever the host cannot attest as an idle relay stays on cold Docker with `bridged_peer`.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import type { TestContext } from 'node:test'
import { FARM_OOB_RELAY_SOCKET } from '../scripts/lib/upper-bound-oob-relay.ts'
import { RunScope } from '../src/server/core/fx/run-scope.ts'
import { listenDisposableStream } from '../src/server/runtime/disposable-handles.ts'
import { eligibleOn } from '../src/server/runtime/lab/lab-fork-snapshot-host.ts'
import type { GuestPeerRoute } from '../src/server/runtime/lab/lab-fork-snapshot-host.ts'
import type { SnapshotCandidate } from '../src/server/runtime/lab/lab-fork-snapshot.ts'
import { attachedSqliteLab } from './helpers/attached-sqlite-lab.ts'
import { FRESH_STATE } from './helpers/fork-db-ports.ts'
import { NO_RUN_RELAYS, published } from './helpers/vm-host-artifacts.ts'

const launcher = { argv: [], env: {} }
const host: Parameters<typeof eligibleOn>[0] = {
  kind: 'cloning_host',
  vm: {
    kind: 'kvm_snapshot',
    ...{ qemu: launcher, qemuImg: launcher, socat: launcher },
    ...{ firmwareDir: '/fw', guestImage: { path: '/guest.qcow2', sha256: 'a'.repeat(64) } },
  },
  agentKey: Buffer.alloc(32, 7),
}
const UNROUTED: GuestPeerRoute = { kind: 'none' }
const ROUTED: GuestPeerRoute = { kind: 'live_bridge_relay' }
const NAME = 'app-a-relay-1'
const COLD = {
  kind: 'cold_docker_only',
  detail: `bridged_peer: ${NAME} is not reachable from a guest`,
}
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
      Networks: { [candidate.target.networkName]: { IPAddress: '10.89.0.9' } },
    },
    Mounts: [bind] as object[] | null,
  }
  const socketPath = join(dir, FARM_OOB_RELAY_SOCKET)
  const ask = (
    peerRoute: GuestPeerRoute,
    { doc = relay, env = {} }: { doc?: object; env?: NodeJS.ProcessEnv } = {},
  ) => {
    const { io } = candidate
    const run = async (): Promise<string> => JSON.stringify(doc)
    const peer = { container: RELAY_ID, name: NAME, aliases: ['oob-relay'] }
    return eligibleOn(
      host,
      {
        ...{ ...candidate, env },
        io: { ...io, live: { ...io.live, exec: { ...io.live.exec, run } } },
        admit: async () => ({
          ...{ kind: 'admitted' as const, peers: [{ ...peer, attestedBy: 'sensors_descriptor' }] },
        }),
      },
      { ...NO_RUN_RELAYS, peerRoute },
    )
  }
  const listen = () => listenDisposableStream(scope, socket => socket.destroy(), { socketPath })
  return { ask, bind, dir, listen, relay, socketPath }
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
    const { ask, listen, socketPath } = await relayLab(t)
    await listen()
    const out = await ask(ROUTED)
    assert.ok(out.kind === 'eligible' && out.plan.relayed.kind === 'run_services')
    assert.deepEqual(out.plan.relayed.peers, [{ name: NAME, ip: '10.89.0.9', port: 8080 }])
    assert.ok(existsSync(socketPath), 'the live socket of the broker is left alone')
  })

  it('keeps the run cold while a broker listens behind it and no guest reaches it', async t => {
    const { ask, listen } = await relayLab(t)
    const listener = await listen()
    assert.deepEqual(await ask(UNROUTED), COLD)
    await listener.close()
    assert.equal((await ask(UNROUTED)).kind, 'eligible', 'the listener alone kept it cold')
  })

  it('keeps the run cold when the run configures a relay socket, bound yet or not', async t => {
    const { ask, socketPath } = await relayLab(t)
    const env = { KOVO_CANARY_RELAY_SOCKET: socketPath }
    assert.deepEqual(await ask(UNROUTED, { env }), COLD)
  })

  it('keeps the run cold when the active relay has no endpoint to relay to', async t => {
    const { ask, listen, relay } = await relayLab(t)
    await listen()
    const doc = { ...relay, NetworkSettings: { Ports: {}, Networks: {} } }
    assert.deepEqual(await ask(ROUTED, { doc }), COLD)
  })

  it('takes nothing but its one bind for an idle relay', async t => {
    const { ask, bind, dir, relay } = await relayLab(t)
    const cases: Readonly<Record<string, object>> = {
      'no mount': { ...relay, Mounts: null },
      'a bind elsewhere': { ...relay, Mounts: [{ ...bind, Destination: '/srv/data' }] },
      'a volume': { ...relay, Mounts: [{ ...bind, Type: 'volume' }] },
      'a relative source': { ...relay, Mounts: [{ ...bind, Source: 'oob' }] },
      'two mounts there': { ...relay, Mounts: [bind, bind] },
      'another container': { ...relay, Id: 'd'.repeat(64) },
    }
    for (const [what, doc] of Object.entries(cases))
      assert.deepEqual(await ask(UNROUTED, { doc }), COLD, what)

    const unresolved = published(t, 'lab.fork.snapshot_peer_unresolved')
    const foreign = { ...relay, Mounts: [{ ...bind, Source: join(dir, 'not-on-this-host') }] }
    assert.deepEqual(await ask(UNROUTED, { doc: foreign }), COLD, 'a directory of another host')
    const odd = join(dir, 'odd')
    mkdirSync(odd)
    writeFileSync(join(odd, FARM_OOB_RELAY_SOCKET), '')
    const doc = { ...relay, Mounts: [{ ...bind, Source: odd }] }
    assert.deepEqual(await ask(UNROUTED, { doc }), COLD, 'a file where the socket belongs')
    assert.deepEqual(
      unresolved.map(({ peer }) => peer),
      [NAME, NAME],
      'both say why',
    )
  })
})
