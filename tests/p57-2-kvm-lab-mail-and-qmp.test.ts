/**
 * Two things that used to send a whole run to cold Docker (`$0`, no Docker, no KVM):
 *
 *   (1) the lab's mail catcher beside `app-a`, attested by the operator's sensors descriptor: its container only forwards
 *       to AF_UNIX sockets of this host, so with nothing behind them a clone loses nothing;
 *   (2) a QMP connection lost around a clone's `cont`. The real materializer runs against a scripted QEMU: a process of
 *       its own that serves QMP and the guest agent;
 *   (3) on the same QEMU, a clone that never comes up: it is ended within the target's health budget, not waited for.
 */
import assert from 'node:assert/strict'
import { writeFileSync } from 'node:fs'
import { connect } from 'node:net'
import type { Socket } from 'node:net'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import type { TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { LAB_EXT_DIR, LAB_EXT_PIPES } from '../packages/cli/src/lab-ext.mjs'
import { RunScope } from '../src/server/core/fx/run-scope.ts'
import { listenDisposableStream } from '../src/server/runtime/disposable-handles.ts'
import { eligibleOn } from '../src/server/runtime/lab/lab-fork-snapshot-host.ts'
import type { RunRelayLookup } from '../src/server/runtime/lab/lab-fork-snapshot-host.ts'
import { LabForkRssLedger } from '../src/server/runtime/lab/lab-fork-memory.ts'
import { RunForkTemplate } from '../src/server/runtime/lab/lab-fork-snapshot.ts'
import type { SnapshotCandidate } from '../src/server/runtime/lab/lab-fork-snapshot.ts'
import type { ForkTarget } from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import {
  openCorrelatedQmpSession,
  qmpConnectionLost,
} from '../src/server/runtime/lab/vm/qmp-session.ts'
import type { QmpFailure } from '../src/server/runtime/lab/vm/qmp-session.ts'
import {
  openCloneIngress,
  restoreClone,
} from '../src/server/runtime/lab/vm/vm-clone-materializer.ts'
import type { VmGuestEngine } from '../src/server/runtime/lab/vm/vm-guest-engine.ts'
import { attachedSqliteLab } from './helpers/attached-sqlite-lab.ts'
import { FRESH_STATE } from './helpers/fork-db-ports.ts'
import { HEALTHY, VM_HOST, paused, scratch, scripted } from './helpers/scripted-qemu.ts'
import type { Cont, Machine } from './helpers/scripted-qemu.ts'
import { NO_RUN_RELAYS, published } from './helpers/vm-host-artifacts.ts'

describe('the mail catcher beside the target', () => {
  const NAME = 'app-a-mail-1'
  const ID = 'c'.repeat(64)
  /** Cold Docker, for the one reason `NAME` has no stand-in. */
  const coldFor = (why: string) => ({
    kind: 'cold_docker_only',
    detail: `bridged_peer: ${NAME} (${why})`,
  })
  const COLD = coldFor('no bridge route to guest')
  const ROUTED: RunRelayLookup = { ...NO_RUN_RELAYS, peerRoute: { kind: 'live_bridge_relay' } }

  /** A real candidate of `app-a`, and a mail front whose sockets are in the host directory `dir`. */
  async function mailLab(t: TestContext) {
    const dir = scratch(t)
    const scope = new RunScope()
    t.after(() => scope.dispose())
    const seen: SnapshotCandidate[] = []
    const lab = await attachedSqliteLab(t, 'run-mail', (_req, res) => void res.end('ok'), {
      engine: { capture: () => assert.fail('no VM'), restore: () => assert.fail('no VM') },
      eligibilityOf: async candidate => {
        seen.push(candidate)
        return { kind: 'cold_docker_only', detail: 'scripted' }
      },
    })
    assert.equal((await lab.port.fork(AbortSignal.timeout(10_000), FRESH_STATE)).kind, 'forked')
    const candidate = seen[0] ?? assert.fail('the coordinator asked for no eligibility')
    const bind = { Type: 'bind', Source: dir, Destination: LAB_EXT_DIR }
    const front = {
      ...{ Id: ID, Mounts: [bind] as object[] | null },
      Config: { ExposedPorts: { '2525/tcp': {}, '8080/tcp': {} } },
      NetworkSettings: {
        Ports: {},
        Networks: { [candidate.target.networkName]: { IPAddress: '10.89.0.9' } },
      },
    }
    const ask = (relays: RunRelayLookup, doc: object = front) => {
      const { io } = candidate
      const run = async (): Promise<string> => JSON.stringify(doc)
      const peer = { container: ID, name: NAME, aliases: ['lab-mail'] }
      return eligibleOn(
        { kind: 'cloning_host', vm: VM_HOST, agentKey: Buffer.alloc(32, 7) },
        {
          ...{ ...candidate, env: {} },
          io: { ...io, live: { ...io.live, exec: { ...io.live.exec, run } } },
          admit: async () => ({
            ...{
              kind: 'admitted' as const,
              peers: [{ ...peer, attestedBy: 'sensors_descriptor' }],
            },
          }),
        },
        relays,
      )
    }
    const listen = (socket: string) =>
      listenDisposableStream(scope, client => client.destroy(), { socketPath: join(dir, socket) })
    return { ask, bind, dir, front, listen }
  }

  it('does not hold cloning back while nothing serves its sockets', async t => {
    const { ask } = await mailLab(t)
    for (const relays of [NO_RUN_RELAYS, ROUTED]) {
      const out = await ask(relays)
      assert.ok(out.kind === 'eligible', JSON.stringify(out))
      assert.deepEqual(out.plan.relayed, { kind: 'none' })
    }
  })

  it('keeps the run cold while any one of its sockets is served, and no longer', async t => {
    const { ask, listen } = await mailLab(t)
    for (const { socket } of LAB_EXT_PIPES) {
      const listener = await listen(socket)
      assert.deepEqual(await ask(NO_RUN_RELAYS), COLD, socket)
      await listener.close()
      assert.equal((await ask(NO_RUN_RELAYS)).kind, 'eligible', socket)
    }
  })

  it('is relayed to its exact endpoints while served, where a guest is routed to it', async t => {
    const { ask, front, listen } = await mailLab(t)
    await listen('smtp.sock')
    const out = await ask(ROUTED)
    assert.ok(out.kind === 'eligible' && out.plan.relayed.kind === 'run_services')
    assert.deepEqual(
      out.plan.relayed.peers,
      [2525, 8080].map(port => ({ name: NAME, ip: '10.89.0.9', port })),
    )
    const nowhere = { ...front, NetworkSettings: { Ports: {}, Networks: {} } }
    const [network] = Object.keys(front.NetworkSettings.Networks)
    assert.deepEqual(await ask(ROUTED, nowhere), coldFor(`no IP on network ${network}`))
  })

  it("is the clone's own when the run serves it, routed or not, and cold when another process does", async t => {
    const { ask, dir } = await mailLab(t)
    const servedIn = (served: string): RunRelayLookup['extServices'] => ({
      extHostFor: () => ({ openCloneScope: () => assert.fail('nothing is cloned') }),
      servesSocketsIn: (_runId, at) => at === served,
      bindClone: () => assert.fail('nothing is cloned'),
    })
    for (const relays of [NO_RUN_RELAYS, ROUTED]) {
      const out = await ask({ ...relays, extServices: servedIn(dir) })
      assert.ok(out.kind === 'eligible' && out.plan.relayed.kind === 'run_services')
      assert.ok(out.plan.relayed.ext !== null, 'each clone has its own scope of them')
      assert.deepEqual(out.plan.relayed.peers, [], 'the live front is never dialed')
      const notOurs = coldFor(`this run does not serve the sockets in its ${LAB_EXT_DIR}`)
      assert.deepEqual(await ask({ ...relays, extServices: servedIn('/srv/other') }), notOurs)
    }
  })

  it('takes nothing but its one bind on this host for an idle front', async t => {
    const { ask, bind, dir, front } = await mailLab(t)
    const unresolved = published(t, 'lab.fork.snapshot_peer_unresolved')
    const labels = { Labels: { 'app.role': 'mail' }, ExposedPorts: { '1025/tcp': {} } }
    const cases: Readonly<Record<string, object>> = {
      'a catcher of its own, whatever its labels say': { ...front, Mounts: null, Config: labels },
      'a volume': { ...front, Mounts: [{ ...bind, Type: 'volume' }] },
      'a bind elsewhere': { ...front, Mounts: [{ ...bind, Destination: '/data' }] },
      'two relays in one': { ...front, Mounts: [bind, { ...bind, Destination: '/run/oob' }] },
    }
    for (const [what, doc] of Object.entries(cases))
      assert.deepEqual(await ask(NO_RUN_RELAYS, doc), COLD, what)
    const other = { ...front, Id: 'd'.repeat(64) }
    const unattested = coldFor('unattested peer: the engine answered another id')
    assert.deepEqual(await ask(NO_RUN_RELAYS, other), unattested, 'another container')
    assert.equal(unresolved.length, 0)
    const foreign = { ...front, Mounts: [{ ...bind, Source: join(dir, 'not-here') }] }
    const outs = [await ask(NO_RUN_RELAYS, foreign)] // a directory of another host
    writeFileSync(join(dir, 'smtp.sock'), '')
    outs.push(await ask(NO_RUN_RELAYS)) // a file where a socket belongs
    assert.equal(unresolved.length, 2, 'both say why')
    const said = unresolved.map(({ detail }) => coldFor(`unresolved: ${String(detail)}`))
    assert.deepEqual(outs, said, 'and so does the run')
  })
})

describe('why a QMP session is over', () => {
  /** A session whose peer answers the handshake, then `onCont` answers `cont`. */
  async function contAgainst(
    t: TestContext,
    onCont: (socket: Socket, id: number) => void,
    replyTimeoutMs = 10_000,
  ) {
    const scope = new RunScope()
    t.after(() => scope.dispose())
    const serve = (socket: Socket): void => {
      socket.on('error', () => socket.destroy())
      socket.write('{"QMP":{}}\n')
      let buffer = ''
      socket.on('data', chunk => {
        buffer += chunk.toString()
        for (let nl = buffer.indexOf('\n'); nl >= 0; nl = buffer.indexOf('\n')) {
          const { execute, id } = JSON.parse(buffer.slice(0, nl)) as { execute: string; id: number }
          buffer = buffer.slice(nl + 1)
          if (execute === 'cont') onCont(socket, id)
          else socket.write(`${JSON.stringify({ return: {}, id })}\n`)
        }
      })
    }
    const server = await listenDisposableStream(scope, serve, {})
    assert.ok(server.kind === 'tcp')
    const socket = connect({ host: '127.0.0.1', port: server.port })
    t.after(() => socket.destroy())
    const opened = await openCorrelatedQmpSession(socket, { replyTimeoutMs })
    assert.ok(opened.kind === 'ok', JSON.stringify(opened))
    return { session: opened.session, socket }
  }
  const failed = (reply: { readonly kind: 'ok' } | QmpFailure): QmpFailure =>
    reply.kind === 'error' ? reply : assert.fail('a lost reply passed for an answer')

  it('a missing reply says which command, not that the session was closed', async t => {
    const { session, socket } = await contAgainst(t, () => {}, 100)
    const missed = failed(await session.execute('cont', {}))
    assert.ok(missed.poisoned && missed.cause === 'unanswered', JSON.stringify(missed))
    assert.match(missed.reason, /did not answer within 100 ms \(awaiting reply to cont/)
    assert.equal(qmpConnectionLost(missed), true)
    assert.equal(socket.destroyed, true)
    assert.equal(failed(await session.execute('cont', {})).poisoned, true, 'it never answers again')
  })

  it('a closed connection was lost; a wrong answer, a refusal and an own close were not', async t => {
    const dropped = await contAgainst(t, socket => socket.end())
    assert.deepEqual(await dropped.session.execute('cont', {}), {
      ...{ kind: 'error', reason: 'QMP connection closed', poisoned: true, cause: 'disconnected' },
    })

    for (const line of ['{"return":', '[]', '{"return":{},"id":99}']) {
      const lied = await contAgainst(t, socket => socket.end(`${line}\n`))
      const failure = failed(await lied.session.execute('cont', {}))
      assert.ok(failure.poisoned && failure.cause === 'protocol', JSON.stringify(failure))
      assert.equal(qmpConnectionLost(failure), false, line)
    }

    const refusing = await contAgainst(t, (socket, id) => {
      socket.write(`${JSON.stringify({ error: { class: 'GenericError', desc: 'no' }, id })}\n`)
    })
    const refusal = failed(await refusing.session.execute('cont', {}))
    assert.deepEqual(refusal, { kind: 'error', reason: 'GenericError: no', poisoned: false })
    assert.equal(qmpConnectionLost(refusal), false)

    const silent = await contAgainst(t, () => {})
    const pending = silent.session.execute('cont', {})
    await new Promise(resolve => setImmediate(resolve))
    silent.session.close()
    const own = failed(await pending)
    assert.ok(own.poisoned && own.cause === 'closed', JSON.stringify(own))
    assert.equal(qmpConnectionLost(own), false)
  })
})

describe('a QMP connection lost around the cont of a clone', () => {
  const GATED = ['clock_step running', 'vmgenid_read running']
  const recoveries: readonly (readonly [string, Cont[], string, string[]])[] = [
    [
      'a cont QEMU never took is sent again',
      ['drop_untaken', 'ok'],
      'paused',
      ['connect', 'cont drop_untaken', 'connect', 'cont ok'],
    ],
    [
      'a cont QEMU took is not',
      ['drop_taken'],
      'running',
      ['connect', 'cont drop_taken', 'connect'],
    ],
  ]
  for (const [what, conts, found, wire] of recoveries)
    it(`${what}, and the clone passes its gates once`, async t => {
      const recovered = published(t, 'lab.fork.vm_clone_cont_recovered')
      const { clone, signal, nothingLeft, log } = await paused(t, HEALTHY, ...conts)
      const serving = await openCloneIngress(await clone.gate(signal), signal)
      assert.equal(serving.phase, 'serving')
      assert.deepEqual(log(), [...wire, ...GATED])
      assert.deepEqual(recovered, [{ by: 1, forkId: 'f1', lost: 'QMP connection closed', found }])
      await assert.rejects(clone.gate(signal), /already left this phase/)
      await clone.dispose()
      nothingLeft()
    })

  it('needs no second connection when cont is answered', async t => {
    const { clone, signal, log } = await paused(t, HEALTHY, 'ok')
    assert.equal((await clone.gate(signal)).phase, 'gated')
    assert.deepEqual(log(), ['connect', 'cont ok', ...GATED])
  })

  const LOST = 'QMP cont: QMP connection closed; over a new connection: '
  const ends: readonly (readonly [string, Cont[], RegExp, number])[] = [
    ['a malformed reply', ['garbage'], /^QMP cont: QMP sent malformed JSON/, 1],
    ["QEMU's own refusal", ['refuse'], /^QMP cont: GenericError: no$/, 1],
    ['a dead QEMU', ['die'], new RegExp(`^${LOST}QMP: .*(ECONNREFUSED|ENOENT)`), 1],
    ['a machine that shut down', ['drop_and_shut_down'], new RegExp(`^${LOST}.*is shutdown$`), 2],
    ['a second loss', ['drop_untaken', 'drop_untaken'], new RegExp(`^${LOST}QMP cont: `), 2],
    ['a second, malformed reply', ['drop_untaken', 'garbage'], /malformed JSON/, 2],
  ]
  for (const [what, conts, message, connections] of ends)
    it(`${what} ends the clone and leaves nothing of it`, async t => {
      const { clone, signal, nothingLeft, log } = await paused(t, HEALTHY, ...conts)
      await assert.rejects(clone.gate(signal), { message })
      nothingLeft()
      const seen = log()
      assert.equal(seen.filter(line => line === 'connect').length, connections)
      assert.ok(!seen.some(line => line.startsWith('clock_step')), 'the guest is never dialed')
    })
})

describe('a clone that never comes up', { concurrency: true }, () => {
  const WEDGED = { ...HEALTHY, healthTimeoutMs: 1_500 }

  for (const guest of ['mute', 'mute_after_clock'] as const)
    it(`a guest gone ${guest} ends the clone within the health budget`, async t => {
      const { clone, signal, nothingLeft } = await paused(t, { ...WEDGED, guest }, 'ok')
      await assert.rejects(clone.gate(signal), /^Error: the guest agent never answered: /)
      assert.equal(signal.aborted, false)
      nothingLeft()
    })

  it('a snapshot that never finishes loading falls back to cold Docker', async t => {
    const { input, signal, nothingLeft } = await scripted(t, { ...WEDGED, load: 'stuck' })
    const restored = await restoreClone(input)
    assert.ok(restored.kind === 'cold_docker_only', JSON.stringify(restored))
    assert.match(restored.detail, /^VM clone restore: restore: QMP wait aborted: .*timeout/)
    assert.equal(signal.aborted, false)
    nothingLeft()
  })

  it('a slow but healthy one is served', async t => {
    const slow: Machine = { ...HEALTHY, guest: 'slow', load: 'slow', healthTimeoutMs: 10_000 }
    const { clone, signal } = await paused(t, slow, 'ok')
    assert.equal((await openCloneIngress(await clone.gate(signal), signal)).phase, 'serving')
  })

  it("a caller's abort keeps its own reason", async t => {
    const { clone, nothingLeft, log } = await paused(t, { ...HEALTHY, guest: 'mute' }, 'ok')
    const caller = new AbortController()
    const stopped = new Error('run stopped')
    const gated = assert.rejects(clone.gate(caller.signal), err => err === stopped)
    while (!log().includes('dialed')) await delay(10)
    caller.abort(stopped)
    await gated
    nothingLeft()
  })

  it('turns its run cold, which wakes no other clone', async t => {
    const cold = published(t, 'lab.fork.snapshot_cold_docker_only')
    const machine: Machine = { ...WEDGED, guest: 'mute' }
    const { input, signal, nothingLeft, log } = await scripted(t, machine)
    const { ports, template, binding } = input
    const key = { id: 'app-a' }
    const run = new RunForkTemplate({
      ...{ runId: ports.runId, s0EpochOf: () => binding.s0Epoch },
      custody: {
        ...{ ...ports.custody, stateDir: '/nonexistent' },
        ownerExtraLabels: () => assert.fail('no container'),
        removeContainerOutcome: () => assert.fail('no container'),
      },
      rss: new LabForkRssLedger(() => {}),
      engine: {
        restore: restoreClone,
        // The template is sealed already: of the capture only the started stack is needed, not its digest.
        capture: async ({ bringUpS0, signal: capturing }) => {
          await bringUpS0({} as VmGuestEngine, capturing, new Map()).catch(() => undefined)
          return { kind: 'captured', template, dispose: async () => {} }
        },
      },
      eligibility: {
        ...{ kind: 'eligible', key },
        plan: {
          ...{ kind: 'kvm_snapshot', relayed: { kind: 'none' }, ...ports },
          pod: {
            ...{ guest: template.guest, images: [] },
            start: async () => ({
              containers: ['guest-app'],
              connections: [{ engine: 'sqlite', container: 'guest-app', file: '/db.sqlite' }],
            }),
          },
        },
      },
    })
    const target = {
      ...{ originBase: { bind: '127.0.0.1' }, healthTimeoutMs: machine.healthTimeoutMs },
    } as ForkTarget
    for (let at = 0; at < 2; at += 1)
      assert.equal((await run.clone(target, signal)).kind, 'cold_docker_only')
    assert.equal(cold.length, 1)
    assert.match(String(cold[0]?.detail), /^VM clone gate: the guest agent never answered: /)
    assert.equal(log().filter(line => line === 'dialed').length, 1)
    nothingLeft()
    await run.close()
  })
})
