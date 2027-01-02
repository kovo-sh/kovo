import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { connect } from 'node:net'
import type { Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import type { TestContext } from 'node:test'
import { labRunIds } from '../src/server/core/ids/lab-ids.ts'
import { LAB_PROXY_SCRIPT, buildLabProxyRunArgs } from '../src/server/lab-proxy.ts'
import {
  LAB_EGRESS_PREAMBLE_HOST,
  LAB_EGRESS_SINK_ALIAS,
  LAB_EGRESS_SINK_PORT,
  LAB_EGRESS_SINK_SOCKET_FILE,
  bindLabProxyEgressSink,
} from '../src/server/runtime/lab/lab-proxy-egress-sink.ts'
import { listenDisposable as listenOnHost } from '../src/server/runtime/disposable-handles.ts'
import { fromTest, listenDisposable, spawnDisposable } from './helpers/disposable.ts'
import { ROOTFUL_DOCKER_PLAN } from './helpers/relay-portability-plans.ts'

const RUN_ID = 'run-egress-a'
const NETWORK = 'kovo-lab-runegrss-0011aabb'
const FORK_BRIDGE = 'kovo-lab-forknet-0011aabb'
const PROXY = 'kovo-lab-proxy-0011aabb'
const OWN_IP = '172.30.0.5'
const FORK_IP = '10.220.0.3'
const COTENANT_IP = '172.30.0.9'

interface Emitted {
  kind: string
  detail: Record<string, unknown>
}

type Members = Record<string, { Name: string; IPv4Address: string }>

/**
 * Docker fake: one own-run container and one warm-farm co-tenant attached to the same network; the proxy container is
 * attached to `NETWORK` plus every network in `extra` (a fork bridge it was dual-homed onto).
 */
function fakeDocker(members: Members, calls: string[][] = [], extra: Record<string, Members> = {}) {
  const labels: Record<string, Record<string, string>> = {
    cidown: { 'dev.kovo.lab': '1', 'dev.kovo.run': RUN_ID },
    cidother: { 'dev.kovo.lab': '1', 'dev.kovo.run': 'run-egress-b' },
    cidfork: { 'dev.kovo.lab': '1', 'dev.kovo.run': RUN_ID },
  }
  const networks: Record<string, Members> = { [NETWORK]: members, ...extra }
  return async (args: string[]): Promise<string> => {
    calls.push(args)
    if (args[0] === 'network' && networks[args.at(-1) ?? ''])
      return JSON.stringify(networks[args.at(-1) ?? ''])
    if (args[0] === 'inspect' && args.at(-1) === PROXY)
      return JSON.stringify(Object.fromEntries(Object.keys(networks).map(n => [n, {}])))
    if (args[0] === 'inspect') return JSON.stringify(labels[args.at(-1) ?? ''] ?? null)
    throw new Error(`unexpected docker argv ${args.join(' ')}`)
  }
}

const DEFAULT_MEMBERS = {
  cidown: { Name: 'kovo-lab-app-own', IPv4Address: `${OWN_IP}/16` },
  cidother: { Name: 'kovo-lab-app-cotenant', IPv4Address: `${COTENANT_IP}/16` },
}

/** Canary relay stand-in: an HTTP server on an AF_UNIX path recording each request line it answers. */
async function startCanary(t: TestContext, socketPath: string): Promise<string[]> {
  const received: string[] = []
  await listenOnHost(
    fromTest(t),
    (req, res) => {
      received.push(`${req.method} ${req.url}`)
      res.end(`ACK ${req.method} ${req.url}`)
    },
    { socketPath },
  )
  return received
}

/** The trusted proxy's preamble for a peer (what `LAB_PROXY_SCRIPT` writes ahead of every relayed byte). */
function preamble(ip: string): string {
  return `CONNECT ${ip}:${LAB_EGRESS_SINK_PORT} HTTP/1.1\r\nHost: ${LAB_EGRESS_PREAMBLE_HOST}\r\n\r\n`
}

function exchange(
  target: { path: string } | { host: string; port: number },
  payload: string,
): Promise<string> {
  return new Promise(resolve => {
    let reply = ''
    const socket: Socket = connect(target, () => socket.write(payload))
    socket.on('data', chunk => (reply += chunk.toString('utf8')))
    socket.on('error', () => socket.destroy())
    socket.on('close', () => resolve(reply))
  })
}

async function setup(t: TestContext, docker = fakeDocker(DEFAULT_MEMBERS)) {
  const dir = mkdtempSync(join(tmpdir(), 'kes-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const canaryPath = join(dir, 'canary.sock')
  const received = await startCanary(t, canaryPath)
  const events: Emitted[] = []
  const binding = await bindLabProxyEgressSink({
    runId: labRunIds.of(RUN_ID),
    proxyContainer: PROXY,
    proxyDir: dir,
    env: { KOVO_CANARY_RELAY_SOCKET: canaryPath },
    docker,
    emit: (kind, _message, detail) => events.push({ kind, detail }),
  })
  assert.equal(binding.kind, 'bound')
  if (binding.kind !== 'bound') throw new Error('unreachable')
  t.after(() => binding.sink.close())
  return { dir, received, events, sink: binding.sink }
}

describe('lab proxy egress sink', () => {
  it('attributes an own-run peer to its container and splices only post-preamble bytes upstream', async t => {
    const { received, events, sink } = await setup(t)
    const reply = await exchange(
      { path: sink.socketPath },
      preamble(OWN_IP) + 'GET /cb HTTP/1.0\r\n\r\n',
    )
    assert.match(reply, /^HTTP\/1\.1 200 [\s\S]*\r\n\r\nACK GET \/cb$/)
    assert.deepEqual(received, ['GET /cb'])
    const attributed = events.find(e => e.kind === 'lab.egress_sink.attributed')
    assert.equal(attributed?.detail.containerName, 'kovo-lab-app-own')
    assert.equal(attributed?.detail.containerId, 'cidown')
    assert.equal(attributed?.detail.peerIp, OWN_IP)
  })

  it('attributes a fork primary reaching kovo-egress on a fork bridge the proxy was dual-homed onto', async t => {
    const fork = { cidfork: { Name: 'kovo-lab-fork-app', IPv4Address: `${FORK_IP}/18` } }
    const { received, events, sink } = await setup(
      t,
      fakeDocker(DEFAULT_MEMBERS, [], { [FORK_BRIDGE]: fork }),
    )
    const reply = await exchange(
      { path: sink.socketPath },
      preamble(FORK_IP) + 'GET /fork-cb HTTP/1.0\r\n\r\n',
    )
    assert.match(reply, /\r\n\r\nACK GET \/fork-cb$/)
    assert.deepEqual(received, ['GET /fork-cb'])
    const attributed = events.find(e => e.kind === 'lab.egress_sink.attributed')
    assert.equal(attributed?.detail.containerId, 'cidfork')
    assert.equal(attributed?.detail.containerName, 'kovo-lab-fork-app')
  })

  it('fails closed when one peer IP is held on two of the proxy networks', async t => {
    const clash = { cidfork: { Name: 'kovo-lab-fork-app', IPv4Address: `${OWN_IP}/18` } }
    const { received, events, sink } = await setup(
      t,
      fakeDocker(DEFAULT_MEMBERS, [], { [FORK_BRIDGE]: clash }),
    )
    assert.equal(
      await exchange({ path: sink.socketPath }, preamble(OWN_IP) + 'GET / HTTP/1.0\r\n\r\n'),
      '',
    )
    assert.deepEqual(received, [])
    const rejected = events.find(e => e.kind === 'lab.egress_sink.rejected')
    assert.equal(rejected?.detail.reason, 'peer_unattributed')
  })

  it('rejects a warm-farm co-tenant on the same network before any byte reaches the canary', async t => {
    const { received, events, sink } = await setup(t)
    const reply = await exchange(
      { path: sink.socketPath },
      preamble(COTENANT_IP) + 'GET /bleed HTTP/1.0\r\n\r\n',
    )
    assert.equal(reply, '')
    assert.deepEqual(received, [])
    const rejected = events.find(e => e.kind === 'lab.egress_sink.rejected')
    assert.equal(rejected?.detail.reason, 'peer_foreign_run')
    assert.match(String(rejected?.detail.detail), /run-egress-b/)
    assert.equal(
      events.some(e => e.kind === 'lab.egress_sink.attributed'),
      false,
    )
  })

  it('fails closed on unknown peers, forged/malformed preambles, and docker attestation errors', async t => {
    const { received, events, sink } = await setup(t)
    assert.equal(
      await exchange({ path: sink.socketPath }, preamble('10.9.9.9') + 'GET / HTTP/1.0\r\n\r\n'),
      '',
    )
    assert.equal(await exchange({ path: sink.socketPath }, 'GET / HTTP/1.0\r\n\r\n'), '')
    assert.equal(
      await exchange(
        { path: sink.socketPath },
        preamble('kovo-lab-app-own') + 'GET / HTTP/1.0\r\n\r\n',
      ),
      '',
    )
    const reasons = () =>
      events.filter(e => e.kind === 'lab.egress_sink.rejected').map(e => e.detail.reason)
    assert.equal(await exchange({ path: sink.socketPath }, '\u0000\u0001 not http\r\n\r\n'), '')
    assert.deepEqual(reasons(), [
      'peer_unattributed',
      'preamble_malformed',
      'preamble_malformed',
      'preamble_malformed',
    ])
    assert.deepEqual(received, [])

    const broken = await setup(t, async () => {
      throw new Error('docker daemon unavailable')
    })
    assert.equal(
      await exchange({ path: broken.sink.socketPath }, preamble(OWN_IP) + 'GET / HTTP/1.0\r\n\r\n'),
      '',
    )
    const failed = broken.events.find(e => e.kind === 'lab.egress_sink.rejected')
    assert.equal(failed?.detail.reason, 'attestation_failed')
    assert.match(String(failed?.detail.detail), /docker daemon unavailable/)
  })

  it('tears down live relays and unlinks the socket on close (idempotent)', async t => {
    const { dir, sink } = await setup(t)
    const socketPath = join(dir, LAB_EGRESS_SINK_SOCKET_FILE)
    assert.equal(sink.socketPath, socketPath)
    const held = connect({ path: socketPath })
    held.on('error', () => held.destroy())
    await new Promise<void>(resolve => held.once('connect', () => resolve()))
    held.write(preamble(OWN_IP) + 'GET /slow HTTP/1.0\r\n')
    const closed = new Promise<void>(resolve => held.once('close', () => resolve()))
    await Promise.all([sink.close(), sink.close()])
    await closed
    assert.equal(existsSync(socketPath), false)
  })

  it('binds nothing when no canary relay socket is configured', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kes-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const events: Emitted[] = []
    const binding = await bindLabProxyEgressSink({
      runId: labRunIds.of(RUN_ID),
      proxyContainer: PROXY,
      proxyDir: dir,
      env: {},
      docker: fakeDocker(DEFAULT_MEMBERS),
      emit: (kind, _message, detail) => events.push({ kind, detail }),
    })
    assert.deepEqual(binding, { kind: 'absent', reason: 'canary_relay_socket_unconfigured' })
    assert.equal(existsSync(join(dir, LAB_EGRESS_SINK_SOCKET_FILE)), false)
    assert.deepEqual(
      events.map(e => e.kind),
      ['lab.egress_sink.absent'],
    )
  })

  it('the real proxy script stamps the kernel-observed peer IP; the alias and port ride the proxy argv', async t => {
    const probe = await listenDisposable(t, (_req, res) => res.end())
    const port = probe.port
    await probe.close()
    const calls: string[][] = []
    const docker = fakeDocker(
      { cidown: { Name: 'kovo-lab-app-own', IPv4Address: '127.0.0.1/8' } },
      calls,
    )
    const { dir, received, events } = await setup(t, docker)
    const script = LAB_PROXY_SCRIPT.replace(
      "const dir='/kovo-proxy'",
      `const dir=${JSON.stringify(dir)}`,
    )
    assert.notEqual(script, LAB_PROXY_SCRIPT)
    spawnDisposable(t, process.execPath, ['-e', script], {
      stdio: 'ignore',
      env: { PATH: process.env.PATH ?? '', KOVO_PROXY_EGRESS_PORT: String(port) },
    })
    let reply = ''
    for (let attempt = 0; attempt < 80 && reply === ''; attempt += 1) {
      reply = await exchange({ host: '127.0.0.1', port }, 'GET /real HTTP/1.0\r\n\r\n')
      if (reply === '') await new Promise(resolve => setTimeout(resolve, 25))
    }
    assert.match(reply, /\r\n\r\nACK GET \/real$/)
    assert.deepEqual(received, ['GET /real'])
    assert.equal(
      events.find(e => e.kind === 'lab.egress_sink.attributed')?.detail.peerIp,
      '127.0.0.1',
    )
    assert.ok(calls.some(args => args[0] === 'network' && args.includes(NETWORK)))

    const args = buildLabProxyRunArgs({
      portability: ROOTFUL_DOCKER_PLAN,
      containerName: 'kovo-lab-proxy-0011aabb',
      networkName: NETWORK,
      runId: RUN_ID,
      proxyDir: dir,
      user: '1000:1000',
      ingress: { kind: 'live_and_forks', targetHost: 'kovo-lab-app-own', targetPort: 8080 },
      ownerLabels: { 'dev.kovo.owner-pid': '1' },
    })
    assert.equal(args[args.indexOf('--network-alias') + 1], LAB_EGRESS_SINK_ALIAS)
    assert.ok(args.includes(`KOVO_PROXY_EGRESS_PORT=${LAB_EGRESS_SINK_PORT}`))
  })
})
