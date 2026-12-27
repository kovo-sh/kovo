/**
 * Two sibling clones with identical frozen guest IPs: every egress, sinkhole, SMTP and HTTP observation lands on exactly
 * the clone whose socket carried it. Real sockets throughout; the guest control protocol runs against a loopback guest.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, rmSync, statSync } from 'node:fs'
import { connect } from 'node:net'
import type { Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { RunScope } from '../src/server/core/fx/run-scope.ts'
import {
  listenDisposable,
  listenDisposableStream,
} from '../src/server/runtime/disposable-handles.ts'
import { resolveLabContainerCgroup } from '../src/server/runtime/lab/lab-cgroup-resolver.ts'
import { labExtServicesBinding } from '../src/server/runtime/lab/lab-ext-binding.ts'
import { LabExternalServicesHost } from '../src/server/runtime/lab/lab-external-host.ts'
import type { DockerRunner } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import { LabRunExtServices } from '../src/server/runtime/lab/lab-run-ext-services.ts'
import { parseLabBridgeIpv4 } from '../src/server/runtime/lab/sandbox-rule-dns.ts'
import {
  VM_GUEST_RELAY_PORTS,
  openCloneRelays,
} from '../src/server/runtime/lab/vm/vm-clone-relays.ts'
import type { VmCloneRelays } from '../src/server/runtime/lab/vm/vm-clone-relays.ts'
import {
  forwardVmGuestDockerSocket,
  readVmGuestClock,
  readVmGuestGenerationId,
  stepVmGuestClock,
  vmGuestDockerRunner,
  vmGuestMac,
} from '../src/server/runtime/lab/vm/vm-guest-agent.ts'
import { fromTest } from './helpers/disposable.ts'

const RUN_ID = 'run-vm-clones'
/** Every clone's app container woke with this address. */
const FROZEN_IP = '10.220.0.5'
const SUN_PATH_BYTES = 107

interface Emitted {
  readonly kind: string
  readonly detail: Record<string, unknown>
}

function scratch(scope: RunScope, base: string): string {
  const dir = mkdtempSync(join(base, 'kvr-'))
  scope.defer(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function exchange(path: string, payload: string | Buffer, until: string): Promise<string> {
  return new Promise((resolve, reject) => {
    let reply = ''
    const socket: Socket = connect({ path }, () => socket.write(payload))
    socket.on('data', chunk => {
      reply += chunk.toString('latin1')
      if (reply.includes(until)) socket.destroy()
    })
    socket.on('error', reject)
    socket.on('close', () => resolve(reply))
  })
}

/** One LIFO teardown per test: listeners close before the directories they write to are removed. */
function testScope(t: TestContext): RunScope {
  const scope = new RunScope()
  t.after(() => scope.dispose())
  return scope
}

async function openPair(t: TestContext) {
  const scope = testScope(t)
  const dir = scratch(scope, tmpdir())
  // Short and disk-backed: the grammar refuses /tmp, and a deep TMPDIR would overflow `sun_path`.
  const socketBaseDir = scratch(scope, '/var/tmp')
  const canary: string[] = []
  const canaryPath = join(socketBaseDir, 'canary.sock')
  const onCanary = (req: { url?: string }, res: { end(text: string): void }): void => {
    canary.push(req.url ?? '')
    res.end('ACK')
  }
  await listenDisposable(scope, onCanary, { socketPath: canaryPath })
  const extSockets = join(socketBaseDir, 'ext')
  mkdirSync(extSockets, { mode: 0o700 })
  const extHost = await LabExternalServicesHost.create(
    { issuer: 'http://mock-idp:8080', tokenLifetimeSec: 600, captureBudgetBytes: 1 << 20 },
    {
      statePath: join(dir, 'ext-host-state.json'),
      socketDir: extSockets,
      loopback: 'enabled',
      nowMs: () => Date.now(),
    },
  )
  const endpoints = await extHost.start()
  const extServices = new LabRunExtServices()
  const docker: DockerRunner = () => assert.fail('a clone never asks the host engine')
  await extServices.bind(
    RUN_ID,
    labExtServicesBinding({
      host: extHost,
      endpoints,
      signal: AbortSignal.timeout(60_000),
      close: () => extHost.close(),
    }),
    { containers: [], docker, fsSentinelRoots: [], attachDbWireJournal: () => () => {} },
  )
  scope.defer(() => extServices.releaseAll())
  const sinkhole = parseLabBridgeIpv4('10.220.0.14')
  assert.ok(sinkhole.kind === 'admitted')
  const events = new Map<string, Emitted[]>()
  const open = async (forkId: string): Promise<VmCloneRelays> => {
    // As deep as a real run's fork directory.
    const overlayDir = join(dir, 'overlay-'.repeat(12), forkId)
    mkdirSync(overlayDir, { recursive: true })
    const seen: Emitted[] = []
    events.set(forkId, seen)
    const relays = await openCloneRelays({
      runId: RUN_ID,
      forkId,
      socketBaseDir,
      overlayDir,
      sinkholeIp: sinkhole.ip,
      ext: { host: extHost, services: extServices },
      peers: [],
      env: { KOVO_CANARY_RELAY_SOCKET: canaryPath },
      emit: (kind, _message, detail) => seen.push({ kind, detail }),
    })
    scope.defer(() => relays.close())
    return relays
  }
  const a = await open('f1')
  const b = await open('f2')
  return {
    scope,
    a,
    b,
    open,
    events,
    canary,
    extHost,
    extServices,
    endpoints,
    sinkhole,
    dir,
    socketBaseDir,
  }
}

function socketOf(relays: VmCloneRelays, service: keyof typeof VM_GUEST_RELAY_PORTS): string {
  const row = relays.guestForwards.find(f => f.guestPort === VM_GUEST_RELAY_PORTS[service])
  assert.ok(row, service)
  return row.socketPath
}

const post = (marker: string): string =>
  `POST /sink/${marker} HTTP/1.1\r\nHost: hooks.example.test\r\nContent-Length: ${marker.length}\r\n` +
  `Connection: close\r\n\r\n${marker}`

const mail = (to: string): string =>
  ['EHLO app', 'MAIL FROM:<app@example.test>', `RCPT TO:<${to}>`, 'DATA']
    .concat(['Subject: reset', '', `for ${to}`, '.', 'QUIT', ''])
    .join('\r\n')

/** A framed DNS A query behind the sinkhole's 9-byte preamble. */
function dnsQuery(label: string): Buffer {
  const name = Buffer.concat([
    ...[label, 'example', 'test'].map(l => Buffer.from([l.length, ...Buffer.from(l)])),
    Buffer.from([0, 0, 1, 0, 1]),
  ])
  const message = Buffer.concat([Buffer.from([0, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]), name])
  const head = Buffer.from([2, ...FROZEN_IP.split('.').map(Number), 0x9c, 0x40, 0, 53, 0, 0])
  head.writeUInt16BE(message.length, 9)
  return Buffer.concat([head, message])
}

test('sibling clones with one frozen IP are each attributed to themselves, on egress and sinkhole', async t => {
  const { a, b, events, canary } = await openPair(t)
  const connections = 8
  await Promise.all(
    [a, b].flatMap(relays =>
      Array.from({ length: connections }, (_, i) =>
        exchange(
          socketOf(relays, 'egress'),
          `CONNECT ${FROZEN_IP}:8089 HTTP/1.1\r\nHost: kovo-egress.internal\r\n\r\n` +
            `GET /${relays.clone.forkId}/${i} HTTP/1.0\r\n\r\n`,
          'ACK',
        ),
      ),
    ),
  )
  assert.equal(canary.length, 2 * connections)
  await Promise.all(
    [a, b].map(r => exchange(socketOf(r, 'sinkhole'), dnsQuery(r.clone.forkId), 'example')),
  )
  for (const { clone } of [a, b]) {
    const seen = events.get(clone.forkId) ?? []
    const attributed = seen.filter(e => e.kind === 'lab.egress.vm_clone_attributed')
    assert.equal(attributed.length, connections)
    assert.deepEqual(
      new Set(attributed.map(e => e.detail.containerId)),
      new Set([clone.containerId]),
    )
    assert.equal(seen.filter(e => e.kind === 'lab.egress_sink.rejected').length, 0)
    const witnesses = seen.filter(e => e.kind === 'lab.net_sinkhole.witness')
    assert.equal(witnesses.length, 1)
    assert.deepEqual(witnesses[0]?.detail.peer, {
      kind: 'attested',
      containerId: `vm-fork:${clone.forkId}`,
      containerName: `vm-fork:${clone.forkId}`,
    })
    assert.equal(
      (witnesses[0]?.detail.event as { qname: string }).qname,
      `${clone.forkId}.example.test`,
    )
  }
})

test('SMTP and HTTP captures never cross clones or reach the run, and the run never reaches a clone', async t => {
  const { a, b, events, extHost, extServices, endpoints } = await openPair(t)
  const deliver = async (smtp: string, http: string, who: string): Promise<void> => {
    assert.match(await exchange(smtp, mail(`${who}@example.test`), '221'), /250/)
    assert.match(await exchange(http, post(who), '"ok":true'), /200 OK/)
  }
  await Promise.all([
    deliver(socketOf(a, 'smtp'), socketOf(a, 'http'), 'f1'),
    deliver(socketOf(b, 'smtp'), socketOf(b, 'http'), 'f2'),
    deliver(endpoints.smtp.socketPath, endpoints.http.socketPath, 'run'),
  ])
  const planes = [
    ...[a, b].map(({ clone }) => {
      const bound = extServices.planeCapturesForClone(RUN_ID, clone.containerId)
      assert.ok(bound.kind === 'bound')
      return { who: clone.forkId, port: bound.port }
    }),
    { who: 'run', port: { smtp: extHost.smtp, http: extHost.http, sensors: extHost.sensors } },
  ]
  for (const { who, port } of planes) {
    assert.deepEqual(
      port.http.exchanges(null).map(e => e.path),
      [`/sink/${who}`],
    )
    const { records } = port.sensors.envelopeFor('smtp_delivery')
    assert.equal(records.length, 1, who)
    assert.equal(port.sensors.envelopeFor('webhook_delivery').records.length, 1, who)
    assert.equal(port.smtp.list({ to: `${who}@example.test` }).length, 1, who)
    for (const other of ['f1', 'f2', 'run'].filter(o => o !== who))
      assert.equal(
        port.smtp.list({ to: `${other}@example.test` }).length,
        0,
        `${who} sees ${other}`,
      )
  }
  for (const seen of events.values())
    assert.equal(seen.filter(e => e.kind === 'lab.ext_mock.vm_clone_scoped').length, 1)
})

test('clone sockets sit in a short 0700 directory apart from the overlay and vanish on close', async t => {
  const { a, b, open, extServices } = await openPair(t)
  assert.notEqual(a.socketDir, b.socketDir)
  for (const relays of [a, b]) {
    assert.ok(Buffer.byteLength(relays.socketDir) <= 100, relays.socketDir)
    assert.equal(statSync(relays.socketDir).mode & 0o777, 0o700)
    assert.equal(relays.guestForwards.length, Object.keys(VM_GUEST_RELAY_PORTS).length)
    for (const { socketPath } of relays.guestForwards) {
      assert.ok(Buffer.byteLength(socketPath) <= SUN_PATH_BYTES, socketPath)
      assert.ok(statSync(socketPath).isSocket())
    }
  }
  await assert.rejects(open('f1'), /already has external services bound for vm-fork:f1/)
  await assert.rejects(open('../f3'), /Unsafe VM fork id/)
  await a.close()
  assert.equal(existsSync(a.socketDir), false)
  assert.deepEqual(extServices.planeCapturesForClone(RUN_ID, a.clone.containerId), {
    kind: 'unbound',
    reason: 'vm_clone_not_bound',
  })
  assert.equal(extServices.planeCapturesForClone(RUN_ID, b.clone.containerId).kind, 'bound')
  assert.ok(existsSync(b.socketDir))
})

test('a clone gets the streams its run has and no other', async t => {
  const { scope, sinkhole, extHost, extServices, dir, socketBaseDir } = await openPair(t)
  const ext = { host: extHost, services: extServices }
  const seen: string[] = []
  for (const [forkId, sinkholeIp, services, streams] of [
    ['only-sinkhole', sinkhole.ip, null, ['sinkhole']],
    ['only-ext', null, ext, ['oidc', 'smtp', 'http']],
  ] as const) {
    const relays = await openCloneRelays({
      ...{ runId: RUN_ID, forkId, socketBaseDir, overlayDir: join(dir, forkId), env: {} },
      ...{ sinkholeIp, ext: services, peers: [], emit: kind => void seen.push(kind) },
    })
    scope.defer(() => relays.close())
    assert.deepEqual(
      relays.guestForwards.map(row => row.guestPort),
      streams.map(stream => VM_GUEST_RELAY_PORTS[stream]),
    )
    const captures = extServices.planeCapturesForClone(RUN_ID, relays.clone.containerId)
    assert.equal(captures.kind, services === null ? 'unbound' : 'bound')
    await relays.close()
    assert.equal(existsSync(relays.socketDir), false)
  }
  assert.deepEqual(seen.filter(kind => kind === 'lab.ext_mock.vm_clone_scoped').length, 1)
})

test('sockets inside the overlay directory, under /tmp or in a deep base are refused', async t => {
  const { scope, extHost, extServices } = await openPair(t)
  const sinkhole = parseLabBridgeIpv4('10.220.0.14')
  assert.ok(sinkhole.kind === 'admitted')
  const overlayDir = scratch(scope, '/var/tmp')
  const openAt = (socketBaseDir: string) =>
    openCloneRelays({
      runId: RUN_ID,
      forkId: 'f9',
      socketBaseDir,
      overlayDir,
      sinkholeIp: sinkhole.ip,
      ext: { host: extHost, services: extServices },
      peers: [],
      env: {},
      emit: () => {},
    })
  await assert.rejects(openAt(join(overlayDir, 's')), /outside the overlay dir/)
  await assert.rejects(openAt('/tmp/s'), /RAM-backed \/tmp/)
  await assert.rejects(openAt(`/var/tmp/${'d'.repeat(100)}`), /sun_path/)
})

/** A guest agent on loopback holding `key`; `forge` breaks its reply MAC. */
async function guestAgent(t: TestContext, key: Buffer, forge = false) {
  const generationId = '7c1f3a52-9d0e-4b6a-8f21-0a1b2c3d4e5f'
  const refused: string[] = []
  let clockNs = 1_000_000_000n
  // Frozen random state: every connection opens with the same challenge.
  const challenge = 'ab'.repeat(16)
  const serve = (socket: Socket): void => {
    socket.on('error', () => socket.destroy())
    socket.write(`${JSON.stringify({ v: 1, challenge })}\n`)
    socket.once('data', (chunk: Buffer) => {
      const { body, mac } = JSON.parse(chunk.toString('utf8')) as { body: string; mac: string }
      if (mac !== vmGuestMac(key, 'request', [challenge, body])) {
        refused.push(body)
        return void socket.destroy()
      }
      const request = JSON.parse(body) as { op: string; nonce: string; realtimeNs?: string }
      if (request.op === 'clock_step') clockNs = BigInt(request.realtimeNs ?? '')
      const answer = {
        clock_step: { ok: true, realtimeNs: clockNs.toString() },
        clock_read: { ok: true, realtimeNs: clockNs.toString() },
        vmgenid_read: { ok: true, generationId: generationId.toUpperCase() },
        docker_forward: { ok: true },
      }[request.op]
      const reply = JSON.stringify(answer)
      const nonce = forge ? 'stale' : request.nonce
      const sealed = { body: reply, mac: vmGuestMac(key, 'reply', [challenge, nonce, reply]) }
      socket.write(`${JSON.stringify(sealed)}\n`)
      if (request.op === 'docker_forward') socket.on('data', data => socket.write(`echo ${data}`))
    })
  }
  const server = await listenDisposableStream(fromTest(t), serve, {})
  assert.ok(server.kind === 'tcp')
  return { target: { hostPort: server.port, key }, refused, generationId }
}

test('the guest agent steps the clock, reads vmgenid, and refuses a wrong key or a replayed reply', async t => {
  const key = randomBytes(32)
  const signal = AbortSignal.timeout(30_000)
  const { target, refused, generationId } = await guestAgent(t, key)
  assert.equal((await readVmGuestClock(target, signal)).guestRealtimeNs, 1_000_000_000n)
  const stepped = await stepVmGuestClock(target, signal)
  assert.ok(stepped.guestRealtimeNs >= stepped.hostBeforeNs)
  assert.ok(stepped.guestRealtimeNs <= stepped.hostAfterNs)
  assert.equal(await readVmGuestGenerationId(target, signal), generationId)
  await assert.rejects(readVmGuestClock({ ...target, key: randomBytes(32) }, signal), /closed/)
  assert.equal(refused.length, 1)
  const forged = await guestAgent(t, key, true)
  await assert.rejects(readVmGuestClock(forged.target, signal), /not authentic/)
})

test("a clone's docker.sock is a 0600 host socket spliced to its authenticated guest stream", async t => {
  const key = randomBytes(32)
  const { target } = await guestAgent(t, key)
  const scope = testScope(t)
  const dir = scratch(scope, '/var/tmp')
  const refusals: unknown[] = []
  const forward = (name: string, withKey: Buffer) =>
    forwardVmGuestDockerSocket(scope, {
      target: { ...target, key: withKey },
      socketPath: join(dir, name),
      signal: AbortSignal.timeout(30_000),
      onRefused: err => refusals.push(err),
    })
  await forward('docker.sock', key)
  await forward('wrong.sock', randomBytes(32))
  assert.equal(statSync(join(dir, 'docker.sock')).mode & 0o777, 0o600)
  assert.equal(await exchange(join(dir, 'docker.sock'), 'GET /_ping', '_ping'), 'echo GET /_ping')
  assert.equal(await exchange(join(dir, 'wrong.sock'), 'GET /_ping', '_ping'), '')
  assert.equal(refusals.length, 1)
})

test('a client that ended its side still gets everything the guest sends afterwards', async t => {
  const key = randomBytes(32)
  const challenge = 'cd'.repeat(16)
  const serve = (guest: Socket): void => {
    guest.write(`${JSON.stringify({ v: 1, challenge })}\n`)
    guest.once('data', (chunk: Buffer) => {
      const { nonce } = JSON.parse(
        (JSON.parse(chunk.toString('utf8')) as { body: string }).body,
      ) as { nonce: string }
      const body = JSON.stringify({ ok: true })
      const mac = vmGuestMac(key, 'reply', [challenge, nonce, body])
      guest.write(`${JSON.stringify({ body, mac })}\n`)
      let sent = ''
      guest.on('data', data => (sent += data.toString()))
      guest.once('end', () => guest.end(`output of ${sent}`))
    })
  }
  const server = await listenDisposableStream(fromTest(t), serve, { allowHalfOpen: true })
  assert.ok(server.kind === 'tcp')
  const scope = testScope(t)
  const socketPath = join(scratch(scope, '/var/tmp'), 'docker.sock')
  await forwardVmGuestDockerSocket(scope, {
    ...{ target: { hostPort: server.port, key }, socketPath },
    signal: AbortSignal.timeout(30_000),
    onRefused: err => assert.fail(String(err)),
  })
  const output = await new Promise<string>((resolve, reject) => {
    let got = ''
    const client = connect({ path: socketPath, allowHalfOpen: true }, () => client.end('exec'))
    client.on('data', data => (got += data.toString()))
    client.on('error', reject)
    client.on('end', () => resolve(got))
  })
  assert.equal(output, 'output of exec')
})

test('a guest engine pid never reaches the host /proc: a type error, and refused when widened', async () => {
  const pidOfThisProcess: DockerRunner = async () => `${process.pid}\n`
  const guest = vmGuestDockerRunner(pidOfThisProcess, 'f1')
  const signal = AbortSignal.timeout(10_000)
  // @ts-expect-error a guest engine runner is not a host one
  const direct = await resolveLabContainerCgroup(guest, 'app-a', signal)
  const widened: DockerRunner = guest
  for (const resolved of [direct, await resolveLabContainerCgroup(widened, 'app-a', signal)]) {
    assert.equal(resolved.kind, 'unmapped')
    if (process.platform === 'linux')
      assert.equal(resolved.kind === 'unmapped' && resolved.reason, 'guest_engine')
  }
})
