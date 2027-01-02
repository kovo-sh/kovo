/**
 * Two sibling clones with identical frozen guest IPs: every sinkhole, SMTP and HTTP observation lands on exactly
 * the clone whose socket carried it. Real sockets throughout; the guest control protocol runs against a loopback guest.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, statSync } from 'node:fs'
import { connect } from 'node:net'
import type { Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { RunScope } from '../src/server/core/fx/run-scope.ts'
import { labForkIds, textOf } from '../src/server/core/ids/lab-ids.ts'
import { listenDisposableStream } from '../src/server/runtime/disposable-handles.ts'
import { resolveLabContainerCgroup } from '../src/server/runtime/lab/lab-cgroup-resolver.ts'
import { labExtServicesBinding } from '../src/server/runtime/lab/lab-ext-binding.ts'
import { LabExternalServicesHost } from '../src/server/runtime/lab/lab-external-host.ts'
import { labIdpConfigSchema } from '../src/server/runtime/lab/lab-idp-config.ts'
import type { LabIdpConfig } from '../src/server/runtime/lab/lab-idp-config.ts'
import type { DockerRunner } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import { LabRunExtServices } from '../src/server/runtime/lab/lab-run-ext-services.ts'
import type { LabGuestVm } from '../src/server/runtime/lab/lab-proxy-egress-sink.ts'
import { parseLabBridgeIpv4 } from '../src/server/runtime/lab/sandbox-rule-dns.ts'
import {
  VM_GUEST_RELAY_PORTS,
  openCloneRelays,
} from '../src/server/runtime/lab/vm/vm-clone-relays.ts'
import type {
  ClonePeerTransport,
  VmCloneRelays,
} from '../src/server/runtime/lab/vm/vm-clone-relays.ts'
import {
  forwardVmGuestDockerSocket,
  readVmGuestClock,
  readVmGuestGenerationId,
  stepVmGuestClock,
  vmGuestDockerRunner,
  vmGuestMac,
} from '../src/server/runtime/lab/vm/vm-guest-agent.ts'
import { encodeVmGuestFrame } from '../src/server/runtime/lab/vm/vm-guest-frame.ts'
import { fromTest } from './helpers/disposable.ts'
import { BRIDGE_MAC, ipv4, podmanShim } from './helpers/podman-shim.ts'
import { openFrame, sealedFrame } from './helpers/vm-guest-agent-process.ts'

const RUN_ID = 'run-vm-clones'
/** Every clone's app container woke with this address. */
const FROZEN_IP = '10.220.0.5'
const SUN_PATH_BYTES = 107

const copyOf = (forkId: string): LabGuestVm => ({ kind: 'copy', forkId: labForkIds.of(forkId) })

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

async function openPair(t: TestContext, signIn: LabIdpConfig | null = null) {
  const scope = testScope(t)
  const dir = scratch(scope, tmpdir())
  // Short and disk-backed: the grammar refuses /tmp, and a deep TMPDIR would overflow `sun_path`.
  const socketBaseDir = scratch(scope, '/var/tmp')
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
  extHost.applySignIn(signIn)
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
  const openVm = async (vm: LabGuestVm): Promise<VmCloneRelays> => {
    const forkId = vm.kind === 'copy' ? textOf(vm.forkId) : vm.templateId
    // As deep as a real run's fork directory.
    const overlayDir = join(dir, 'overlay-'.repeat(12), forkId)
    mkdirSync(overlayDir, { recursive: true })
    const seen: Emitted[] = []
    events.set(forkId, seen)
    const relays = await openCloneRelays({
      runId: RUN_ID,
      vm,
      socketBaseDir,
      overlayDir,
      sinkholeIp: sinkhole.ip,
      ext: { host: extHost, services: extServices },
      peers: [],
      peerTransports: new Map(),
      env: {},
      emit: (kind, _message, detail) => seen.push({ kind, detail }),
    })
    scope.defer(() => relays.close())
    return relays
  }
  const open = async (forkId: string) => openVm(copyOf(forkId))
  const a = await open('f1')
  const b = await open('f2')
  return {
    scope,
    a,
    b,
    open,
    openVm,
    events,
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

test('sibling clones with one frozen IP are each attributed to themselves on the sinkhole', async t => {
  const { a, b, events } = await openPair(t)
  await Promise.all(
    [a, b].map(r => exchange(socketOf(r, 'sinkhole'), dnsQuery(r.clone.vmId), 'example')),
  )
  for (const { clone } of [a, b]) {
    const seen = events.get(clone.vmId) ?? []
    const witnesses = seen.filter(e => e.kind === 'lab.net_sinkhole.witness')
    assert.equal(witnesses.length, 1)
    assert.deepEqual(witnesses[0]?.detail.peer, {
      kind: 'attested',
      containerId: `vm-fork:${clone.vmId}`,
      containerName: `vm-fork:${clone.vmId}`,
    })
    assert.equal(
      (witnesses[0]?.detail.event as { qname: string }).qname,
      `${clone.vmId}.example.test`,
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
      const exec = bound.port.execObserver.status()
      assert.ok(exec.kind === 'unavailable' && exec.reason === 'cgroup_unmapped', exec.kind)
      return { who: clone.vmId, port: bound.port }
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

test('users of the lab’s Auth0 that a clone’s app changes are changed in that clone alone', async t => {
  const domain = 'app-a.eu.auth0.com'
  const [email, password, clientId, clientSecret] = ['bob@app-b.test', 'lab-bob-1', 'web', 's-1']
  const client = { clientId, clientSecret, redirectUris: ['http://web:3000/cb'] }
  const settings = { id: 'auth0|bob', permissions: [], emailVerified: true }
  const management = [
    ...['read:users', 'update:users'],
    ...['read:organizations', 'create:organizations', 'create:organization_invitations'],
  ]
  const { a, b, endpoints, extHost, extServices } = await openPair(
    t,
    labIdpConfigSchema.parse({
      providers: [
        {
          ...{ kind: 'auth0', domain, apis: [], defaultAudience: null },
          clients: [{ ...client, management, loginUri: 'http://web:3000/login' }],
          ...{ claimNames: { roles: null, groups: null }, accounts: [{ email, ...settings }] },
        },
      ],
      accounts: [{ email, password, name: 'Bob', roles: [], groups: [], hd: null }],
      claimNames: { roles: 'roles', groups: 'groups' },
    }),
  )
  const ask = async (socket: string, line: string, body: object, token = ''): Promise<any> => {
    const sent = JSON.stringify(body)
    const answer = await exchange(
      socket,
      `${line} HTTP/1.1\r\nHost: ${domain}\r\nContent-Type: application/json\r\nConnection: close\r\n` +
        `Authorization: Bearer ${token}\r\nContent-Length: ${sent.length}\r\n\r\n${sent}`,
      '}\r\n0\r\n',
    )
    return JSON.parse(/\{.*\}/s.exec(answer)?.[0] ?? assert.fail(answer))
  }
  const lab = endpoints.oidc.socketPath
  const grant = {
    client_id: clientId,
    client_secret: clientSecret,
    grant_type: 'client_credentials',
  }
  const audience = `https://${domain}/api/v2/`
  const { access_token: token } = await ask(lab, 'POST /oauth/token', { ...grant, audience })
  const bob = '/api/v2/users/auth0%7Cbob'
  const clones = [a, b].map(relays => ({ at: socketOf(relays, 'oidc'), name: relays.clone.vmId }))
  await Promise.all(clones.map(({ at, name }) => ask(at, `PATCH ${bob}`, { name }, token)))
  for (const { at, name } of [...clones, { at: lab, name: 'Bob' }])
    assert.equal((await ask(at, `GET ${bob}`, {}, token)).name, name)

  // The mail of an invitation is in the catcher of the lab whose app asked for it, and in no other.
  const inboxes = [
    ...[a, b].map(relays => {
      const bound = extServices.planeCapturesForClone(RUN_ID, relays.clone.containerId)
      assert.ok(bound.kind === 'bound')
      return { at: socketOf(relays, 'oidc'), name: relays.clone.vmId, port: bound.port }
    }),
    { at: lab, name: 'run', port: { smtp: extHost.smtp, sensors: extHost.sensors } },
  ]
  const links = await Promise.all(
    inboxes.map(async ({ at, name }) => {
      const { id } = await ask(at, 'POST /api/v2/organizations', { name }, token)
      const invitee = { email: `new@${name}.test` }
      const invitation = { inviter: { name: 'Bob' }, invitee, client_id: clientId }
      const invited = `POST /api/v2/organizations/${id}/invitations`
      return (await ask(at, invited, invitation, token)).invitation_url
    }),
  )
  for (const [i, { at, name, port }] of inboxes.entries()) {
    const [mail, ...others] = port.smtp.list({})
    assert.deepEqual([mail?.rcptTo, others], [[`new@${name}.test`], []])
    assert.deepEqual(port.smtp.extractLinks(mail!.seq), [links[i]])
    const [record] = port.sensors.envelopeFor('smtp_delivery').records
    assert.deepEqual(record?.peer, { kind: 'host_observer' }, 'no app delivered it')
    const { organizations } = await ask(at, 'GET /api/v2/organizations?take=50', {}, token)
    assert.deepEqual(
      organizations.map((o: { name: string }) => o.name),
      [name],
    )
  }
})

test('clone sockets sit in a short 0700 directory apart from the overlay and vanish on close', async t => {
  const { a, b, open, openVm, extServices } = await openPair(t)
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
  await assert.rejects(open('../f3'), /Unsafe lab fork id/)
  await assert.rejects(openVm({ kind: 'template', templateId: '../f3' }), /Unsafe VM fork id/)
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
      ...{ runId: RUN_ID, vm: copyOf(forkId), socketBaseDir },
      ...{ overlayDir: join(dir, forkId), env: {} },
      ...{
        sinkholeIp,
        ext: services,
        peers: [],
        peerTransports: new Map(),
        emit: kind => void seen.push(kind),
      },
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

test('a clone has no egress stream and reports none, with or without a canary relay configured', async t => {
  const { scope, sinkhole, extHost, extServices, dir, socketBaseDir } = await openPair(t)
  const canary = { KOVO_CANARY_RELAY_SOCKET: join(socketBaseDir, 'canary.sock') }
  for (const [forkId, env] of [
    ['no-canary', {}],
    ['canary', canary],
  ] as const) {
    const seen: string[] = []
    const relays = await openCloneRelays({
      ...{ runId: RUN_ID, vm: copyOf(forkId), socketBaseDir },
      ...{ overlayDir: join(dir, forkId), env },
      ...{ sinkholeIp: sinkhole.ip, ext: { host: extHost, services: extServices } },
      ...{ peers: [], peerTransports: new Map(), emit: kind => void seen.push(kind) },
    })
    scope.defer(() => relays.close())
    // The sinkhole, OIDC, SMTP and HTTP streams, and no 8089.
    const ports = relays.guestForwards.map(row => row.guestPort)
    assert.deepEqual(ports, [8090, 8091, 8092, 8093], forkId)
    for (const { socketPath } of relays.guestForwards) assert.ok(statSync(socketPath).isSocket())
    const egress = seen.filter(kind => kind.startsWith('lab.egress'))
    assert.deepEqual(egress, [], forkId)
  }
})

test('sockets inside the overlay directory, under /tmp or in a deep base are refused', async t => {
  const { scope, extHost, extServices } = await openPair(t)
  const sinkhole = parseLabBridgeIpv4('10.220.0.14')
  assert.ok(sinkhole.kind === 'admitted')
  const overlayDir = scratch(scope, '/var/tmp')
  const openAt = (socketBaseDir: string) =>
    openCloneRelays({
      runId: RUN_ID,
      vm: copyOf('f9'),
      socketBaseDir,
      overlayDir,
      sinkholeIp: sinkhole.ip,
      ext: { host: extHost, services: extServices },
      peers: [],
      peerTransports: new Map(),
      env: {},
      emit: () => {},
    })
  await assert.rejects(openAt(join(overlayDir, 's')), /outside the overlay dir/)
  await assert.rejects(openAt('/tmp/s'), /RAM-backed \/tmp/)
  await assert.rejects(openAt(`/var/tmp/${'d'.repeat(100)}`), /sun_path/)
})

/** The bridge of a scripted rootless namespace, on a loopback address of its own so that dialing from it is real. */
const BRIDGE_IP = '127.0.0.2'
const NETWORK = 'app-a_default'
const HELD = { interfaces: { podman7: [ipv4(BRIDGE_IP, 8)] }, routes: '' }

/** Relays of one clone through a scripted rootless Podman to `ports` of 127.0.0.1. */
async function podmanRelays(t: TestContext, ports: readonly number[]) {
  const scope = testScope(t)
  const [socketBaseDir, overlayDir] = [scratch(scope, '/var/tmp'), scratch(scope, '/var/tmp')]
  const shim = podmanShim(t, () => null, HELD)
  const bridge = { podmanBinary: shim.binary, bridgeIf: 'podman7', bridgeMac: BRIDGE_MAC }
  const open = async (changed: Partial<typeof bridge & { gatewayIp: string }> = {}) => {
    const peerTransport: ClonePeerTransport = {
      ...{ kind: 'podman_rootless_netns', ...bridge, gatewayIp: BRIDGE_IP, ...changed },
    }
    const relays = await openCloneRelays({
      ...{ runId: RUN_ID, vm: copyOf('f1'), socketBaseDir, overlayDir },
      ...{ sinkholeIp: null, ext: null, emit: () => {} },
      ...{ peerTransports: new Map([[NETWORK, peerTransport]]) },
      env: { PATH: process.env.PATH, DOCKER_HOST: 'unix:///run/live.sock' },
      peers: ports.map(port => ({
        ...{ networkName: NETWORK, name: 'sidecar-mail', ip: '127.0.0.1', port },
      })),
    })
    scope.defer(() => relays.close())
    return relays
  }
  return { open, shim, scope, socketBaseDir }
}

/** What `path` answers to `payload` once this side has ended; an error reads as nothing. */
const halfOpen = (path: string, payload: string): Promise<string> =>
  new Promise(resolve => {
    let got = ''
    const client = connect({ path, allowHalfOpen: true }, () => client.end(payload))
    client.on('data', data => (got += data.toString()))
    client.on('error', () => {})
    client.on('close', () => resolve(got))
  })

test('peers on a rootless Podman bridge are dialed by one child per clone, from the bridge address', async t => {
  const tail = 'x'.repeat(1 << 20)
  const from: (string | undefined)[] = []
  const serve = (socket: Socket): void => {
    from.push(socket.remoteAddress)
    let asked = ''
    socket.on('error', () => {}).on('data', chunk => (asked += chunk.toString()))
    // Answers only after the asker's own side has ended.
    socket.on('end', () => socket.end(`${asked}:${tail}`))
  }
  const servers = [
    await listenDisposableStream(fromTest(t), serve, { allowHalfOpen: true }),
    await listenDisposableStream(fromTest(t), serve, { allowHalfOpen: true }),
  ]
  const ports = servers.map(server => (server.kind === 'tcp' ? server.port : assert.fail()))
  const { open, shim } = await podmanRelays(t, ports)
  const relays = await open()
  assert.deepEqual(
    relays.guestForwards.map(({ guestPort }) => guestPort),
    [8100, 8101],
  )
  for (const { socketPath } of relays.guestForwards) {
    assert.equal(statSync(socketPath).mode & 0o777, 0o600)
    assert.equal(await halfOpen(socketPath, 'hello'), `hello:${tail}`)
  }
  assert.deepEqual(from, [BRIDGE_IP, BRIDGE_IP])
  const [start, ...others] = shim.logged()
  assert.deepEqual([start?.verb, others], ['unshare', []])
  assert.ok(!start?.env?.includes('DOCKER_HOST'), 'never sent to another engine')

  await relays.endHelpers()
  assert.deepEqual(shim.logged().slice(1), [{ exit: 0 }], 'podman ended by itself, by no signal')
  for (const { socketPath } of relays.guestForwards)
    assert.equal(await halfOpen(socketPath, 'hello'), '')
  await relays.endHelpers()
  await relays.close()
  assert.equal(existsSync(relays.socketDir), false)
})

test('a relay on a rootless Podman bridge dials nothing once the bridge is another one', async t => {
  let dialed = 0
  const serve = (socket: Socket): void => {
    dialed += 1
    socket.on('error', () => {}).end('here')
  }
  const server = await listenDisposableStream(fromTest(t), serve, {})
  const { open, shim } = await podmanRelays(t, [server.kind === 'tcp' ? server.port : 0])
  const socketPath = (await open()).guestForwards[0]?.socketPath ?? assert.fail('no peer socket')
  const become = (interfaces: Parameters<typeof shim.become>[0]['interfaces']): void =>
    shim.become({ ...HELD, interfaces })
  const others: Readonly<Record<string, Parameters<typeof become>[0]>> = {
    'no bridge': {},
    'another MAC': { podman7: [ipv4(BRIDGE_IP, 8, 'd6:5e:f2:e8:11:a5')] },
    'another address': { podman7: [ipv4('127.0.0.3', 8)] },
    'another name': { podman8: [ipv4(BRIDGE_IP, 8)] },
  }
  for (const [what, interfaces] of Object.entries(others)) {
    become(interfaces)
    assert.equal(await halfOpen(socketPath, ''), '', what)
  }
  assert.equal(dialed, 0)
  become(HELD.interfaces)
  assert.equal(await halfOpen(socketPath, ''), 'here', 'the relay itself never stopped')
  assert.equal(dialed, 1)
})

test('a relay whose bridge address is not in its namespace reaches nothing (EADDRNOTAVAIL)', async t => {
  let dialed = 0
  const serve = (socket: Socket): void => {
    dialed += 1
    socket.on('error', () => {}).end('here')
  }
  const server = await listenDisposableStream(fromTest(t), serve, {})
  const { open, shim } = await podmanRelays(t, [server.kind === 'tcp' ? server.port : 0])
  // TEST-NET-1: the scripted interfaces claim it, the kernel does not have it.
  shim.become({ ...HELD, interfaces: { podman7: [ipv4('192.0.2.1', 24)] } })
  const relays = await open({ gatewayIp: '192.0.2.1' })
  assert.equal(await halfOpen(relays.guestForwards[0]?.socketPath ?? '', ''), '')
  assert.equal(dialed, 0)
})

test('a rootless relay that cannot start, or would be started wrongly, leaves nothing behind', async t => {
  const { open, shim, socketBaseDir } = await podmanRelays(t, [9])
  await assert.rejects(open({ podmanBinary: '/usr/bin/podman,x' }), /plain absolute host path/)
  await assert.rejects(open({ podmanBinary: 'podman' }), /plain absolute host path/)
  await assert.rejects(open({ bridgeIf: '../podman7' }), /Bad bridge name/)
  await assert.rejects(open({ bridgeMac: '00:00:00:00:00:00' }), /Bad bridge MAC/)
  await assert.rejects(open({ gatewayIp: 'localhost' }), /Bad bridge address/)
  assert.deepEqual(shim.logged(), [], 'none of them ran')
  const absent = join(socketBaseDir, 'absent')
  await assert.rejects(open({ podmanBinary: absent }), /ENOENT/)
  await assert.rejects(open({ podmanBinary: '/usr/bin/false' }), /the peer relay ended with 1/)
  assert.deepEqual(readdirSync(socketBaseDir), [])
  const { open: openBadPort, shim: unused } = await podmanRelays(t, [0])
  await assert.rejects(openBadPort(), /Bad peer port 0/)
  assert.deepEqual(unused.logged(), [])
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
    socket.write(encodeVmGuestFrame(Buffer.from(JSON.stringify({ v: 2, challenge }))))
    socket.once('data', (chunk: Buffer) => {
      const { body, mac } = openFrame(chunk.subarray(4))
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
      socket.write(sealedFrame(key, 'reply', [challenge, nonce], reply))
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
    guest.write(encodeVmGuestFrame(Buffer.from(JSON.stringify({ v: 2, challenge }))))
    guest.once('data', (chunk: Buffer) => {
      const { nonce } = JSON.parse(openFrame(chunk.subarray(4)).body) as { nonce: string }
      const body = JSON.stringify({ ok: true })
      guest.write(sealedFrame(key, 'reply', [challenge, nonce], body))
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
