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
import { randomUUID } from 'node:crypto'
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { connect } from 'node:net'
import type { Socket } from 'node:net'
import { tmpdir } from 'node:os'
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
import { openSealedVm } from '../src/server/runtime/lab/vm/vm-clone-relays.ts'
import type { VmGuestEngine } from '../src/server/runtime/lab/vm/vm-guest-engine.ts'
import { topologyDigestOf } from '../src/server/runtime/lab/vm/vm-machine-spec.ts'
import {
  createCaptureRam,
  prepareTemplateDir,
  sealTemplate,
  templateFiles,
} from '../src/server/runtime/lab/vm/vm-template-store.ts'
import { attachedSqliteLab } from './helpers/attached-sqlite-lab.ts'
import { FRESH_STATE } from './helpers/fork-db-ports.ts'
import { NO_RUN_RELAYS, published } from './helpers/vm-host-artifacts.ts'

const launcher = { argv: [], env: {} }
const VM_HOST = {
  kind: 'kvm_snapshot' as const,
  ...{ qemu: launcher, qemuImg: launcher, socat: launcher },
  ...{ firmwareDir: '/fw', guestImage: { path: '/guest.qcow2', sha256: 'a'.repeat(64) } },
}

function scratch(t: TestContext, base = tmpdir()): string {
  const dir = mkdtempSync(join(base, 'kml-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

describe('the mail catcher beside the target', () => {
  const NAME = 'app-a-mail-1'
  const ID = 'c'.repeat(64)
  const COLD = {
    kind: 'cold_docker_only',
    detail: `bridged_peer: ${NAME} is not reachable from a guest`,
  }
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
    assert.deepEqual(await ask(ROUTED, nowhere), COLD, 'no endpoint to relay to')
  })

  it('keeps the run cold when the run has mail services bound, listening yet or not', async t => {
    const { ask } = await mailLab(t)
    const extServices: RunRelayLookup['extServices'] = {
      extHostFor: () => ({ openCloneScope: () => assert.fail('nothing is cloned') }),
      bindClone: () => assert.fail('nothing is cloned'),
    }
    assert.deepEqual(await ask({ ...NO_RUN_RELAYS, extServices }), COLD)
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
      'another container': { ...front, Id: 'd'.repeat(64) },
    }
    for (const [what, doc] of Object.entries(cases))
      assert.deepEqual(await ask(NO_RUN_RELAYS, doc), COLD, what)
    assert.equal(unresolved.length, 0)
    const foreign = { ...front, Mounts: [{ ...bind, Source: join(dir, 'not-here') }] }
    assert.deepEqual(await ask(NO_RUN_RELAYS, foreign), COLD, 'a directory of another host')
    writeFileSync(join(dir, 'smtp.sock'), '')
    assert.deepEqual(await ask(NO_RUN_RELAYS), COLD, 'a file where a socket belongs')
    assert.equal(unresolved.length, 2, 'both say why')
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

/** What the scripted QEMU does with the n-th `cont`. */
type Cont =
  | 'ok'
  | 'drop_untaken'
  | 'drop_taken'
  | 'garbage'
  | 'refuse'
  | 'die'
  | 'drop_and_shut_down'

/** How the scripted machine behaves besides its `cont`s; `mute` takes connections and never writes. */
interface Machine {
  readonly guest: 'answers' | 'slow' | 'mute' | 'mute_after_clock'
  readonly load: 'done' | 'slow' | 'stuck'
  readonly healthTimeoutMs: number
}
const HEALTHY: Machine = { guest: 'answers', load: 'done', healthTimeoutMs: 20_000 }

/** `node fake.cjs <plan> <QEMU argv>`: starts itself again detached, as `-daemonize`, and exits once that one serves. */
const FAKE_QEMU = `
const fs = require('fs'), net = require('net'), { spawn } = require('child_process')
const { createHmac, randomBytes } = require('crypto')
const [planFile, ...argv] = process.argv.slice(2)
const plan = JSON.parse(fs.readFileSync(planFile, 'utf8'))
const after = flag => argv[argv.indexOf(flag) + 1]
const pidfile = after('-pidfile')
if (!process.env.FAKE_SERVES) {
  const child = spawn(process.execPath, process.argv.slice(1), {
    detached: true, stdio: ['ignore', 'ignore', 'ignore', 'ipc'], env: { FAKE_SERVES: '1' },
  })
  child.once('message', () => process.exit(0))
  child.once('exit', () => process.exit(1))
} else {
  let state = 'inmigrate', conts = 0, loaded = plan.load === 'done'
  const log = line => fs.appendFileSync(plan.log, line + '\\n')
  const lines = (socket, onLine) => {
    let buffer = ''
    socket.on('error', () => socket.destroy())
    socket.on('data', chunk => {
      buffer += chunk
      for (let nl; (nl = buffer.indexOf('\\n')) >= 0; ) {
        const line = buffer.slice(0, nl)
        buffer = buffer.slice(nl + 1)
        onLine(JSON.parse(line))
      }
    })
  }
  const qmp = net.createServer(socket => {
    log('connect')
    socket.write('{"QMP":{}}\\n')
    lines(socket, ({ execute, id }) => {
      const reply = value => socket.write(JSON.stringify({ ...value, id }) + '\\n')
      if (execute === 'migrate-incoming') state = 'paused'
      if (execute === 'migrate-incoming' && plan.load === 'slow') setTimeout(() => {
        loaded = true
        const timestamp = { seconds: 1, microseconds: 0 }
        socket.write(JSON.stringify({ event: 'MIGRATION', data: { status: 'completed' }, timestamp }) + '\\n')
      }, 300)
      if (execute === 'query-migrate') return reply({ return: { status: loaded ? 'completed' : 'active' } })
      if (execute === 'query-status') return reply({ return: { status: state } })
      if (execute !== 'cont') return reply({ return: {} })
      const how = plan.conts[conts++]
      log('cont ' + how)
      switch (how) {
        case 'ok': state = 'running'; return reply({ return: {} })
        case 'drop_taken': state = 'running'; return socket.destroy()
        case 'drop_untaken': return socket.destroy()
        case 'drop_and_shut_down': state = 'shutdown'; return socket.destroy()
        case 'garbage': state = 'running'; return socket.write('{"return":\\n')
        case 'refuse': return reply({ error: { class: 'GenericError', desc: 'no' } })
        case 'die': return process.exit(1)
      }
    })
  })
  const agent = net.createServer(socket => {
    if (plan.guest === 'mute') return void log('dialed')
    const challenge = randomBytes(16).toString('hex')
    socket.write(JSON.stringify({ v: 1, challenge }) + '\\n')
    lines(socket, ({ body }) => {
      const { op, nonce, realtimeNs } = JSON.parse(body)
      log(op + ' ' + state)
      if (plan.guest === 'mute_after_clock' && op !== 'clock_step') return
      const generationId = after('-incoming') && argv.find(a => a.startsWith('vmgenid,guid=')).slice(13)
      const answer = JSON.stringify({ ok: true, ...(op === 'clock_step' ? { realtimeNs } : { generationId }) })
      const parts = ['kovo-vm-guest/1', 'reply', challenge, nonce, answer]
      const mac = createHmac('sha256', Buffer.from(plan.key, 'hex')).update(JSON.stringify(parts)).digest('hex')
      const send = () => socket.write(JSON.stringify({ body: answer, mac }) + '\\n')
      setTimeout(send, plan.guest === 'slow' ? 300 : 0)
    })
  })
  const [agentPort] = after('-netdev').split(',').filter(o => o.startsWith('hostfwd='))
  qmp.listen(after('-qmp').slice('unix:'.length).split(',')[0], () =>
    agent.listen(Number(agentPort.split(':')[2].split('-')[0]), '127.0.0.1', () => {
      fs.writeFileSync(pidfile, String(process.pid))
      process.send('serving')
      process.disconnect()
    }))
}
`

/** A sealed template on the scripted QEMU, and what a clone of it leaves on the host. */
async function scripted(t: TestContext, machine: Machine, conts: readonly Cont[] = ['ok']) {
  const [base, tools] = [scratch(t, '/var/tmp'), scratch(t, '/var/tmp')]
  const dir = scratch(t, '/var/tmp')
  const signal = AbortSignal.timeout(20_000)
  const key = Buffer.alloc(32, 9)
  const guest = {
    ...{ shape: { cpus: 1, memoryMiB: 1 }, agentPort: 7000, appPort: 8080, agentKey: key },
  }
  await prepareTemplateDir(dir, process.env, signal)
  await createCaptureRam(dir, guest.shape.memoryMiB)
  writeFileSync(templateFiles(dir).disk, 'disk')
  writeFileSync(templateFiles(dir).vmstate, 'vmstate')
  const binding = { s0Epoch: 'epoch-1', frozenDbDigest: 'digest-1' }
  const topologyDigest = topologyDigestOf(guest.shape)
  const ids = { templateId: 't1', templateGenId: randomUUID() }
  const template = await sealTemplate(dir, { ...ids, ...binding, topologyDigest }, guest, signal)

  const [fake, plan, log] = ['fake.cjs', 'plan.json', 'log'].map(f => join(tools, f)) as [
    ...[string, string, string],
  ]
  writeFileSync(fake, FAKE_QEMU)
  writeFileSync(plan, JSON.stringify({ ...machine, conts, log, key: key.toString('hex') }))
  const held = new Set<unknown>()
  const loader = '/opt/lib/ld-musl-x86_64.so.1'
  const input = {
    ...{ template, binding, signal, forkId: 'f1' },
    target: { healthTimeoutMs: machine.healthTimeoutMs },
    ports: {
      ...{ runId: 'run-cont', scratchBaseDir: base, socketBaseDir: base, env: {} },
      host: {
        ...VM_HOST,
        qemu: { argv: [process.execPath, fake, plan], env: {} },
        qemuImg: { argv: [process.execPath, '-e', ''], env: {} },
        socat: { argv: [loader, '--library-path', '/opt/lib', '/opt/bin/socat'], env: {} },
      },
      custody: {
        claimArtifact: (_run: string, vm: unknown) => void held.add(vm),
        releaseArtifact: (_run: string, vm: unknown) => void held.delete(vm),
      },
      openRelays: (vm: { readonly socketBaseDir: string }) =>
        openSealedVm({ socketBaseDir: vm.socketBaseDir }),
    },
  }
  const running = (): string[] =>
    readdirSync('/proc').filter(pid => {
      try {
        return Number(pid) > 0 && readFileSync(`/proc/${pid}/cmdline`, 'utf8').includes(base)
      } catch {
        return false
      }
    })
  const nothingLeft = (): void => {
    assert.deepEqual(running(), [], 'no process')
    assert.deepEqual(readdirSync(base), [], 'no overlay, no socket')
    assert.equal(held.size, 0, 'no claim')
  }
  const lines = (): string[] => readFileSync(log, 'utf8').trim().split('\n')
  return { input, signal, running, nothingLeft, log: lines }
}

/** One paused clone of it. */
async function paused(t: TestContext, machine: Machine, ...conts: Cont[]) {
  const qemu = await scripted(t, machine, conts)
  const restored = await restoreClone(qemu.input)
  assert.ok(restored.kind === 'restored', JSON.stringify(restored))
  const { clone } = restored
  t.after(() => clone.dispose())
  assert.equal(qemu.running().length, 1)
  return { ...qemu, clone }
}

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
    const slow: Machine = { guest: 'slow', load: 'slow', healthTimeoutMs: 10_000 }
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
