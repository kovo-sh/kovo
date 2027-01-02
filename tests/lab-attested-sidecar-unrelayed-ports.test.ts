/**
 * An attested sidecar is relayed to a clone with every port a cold fork reaches it on, or the run stays on cold Docker:
 * the ports it really answers on count, not only those its image declares.
 *
 *   (1) `$0`, no Docker: what each kind of open port does to the plan.
 *   (2) with `KOVO_REQUIRE_DOCKER_TESTS=1`, a real sidecar on a real bridge, dialed through a clone's own relay sockets.
 *
 * @landing-docker-images node:24-bookworm-slim
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { request } from 'node:http'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import type { TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { promisify } from 'node:util'
import { labForkIds } from '../src/server/core/ids/lab-ids.ts'
import { runEngineArgv } from '../src/server/runtime/lab/container-engine-runner.ts'
import { containerOpenPorts } from '../src/server/runtime/lab/lab-container-processes.ts'
import type { ContainerOpenPorts } from '../src/server/runtime/lab/lab-container-processes.ts'
import { eligibleOn } from '../src/server/runtime/lab/lab-fork-snapshot-host.ts'
import type { LiveNetworkId } from '../src/server/runtime/lab/lab-fork-stack-closure.ts'
import type { SnapshotCandidate } from '../src/server/runtime/lab/lab-fork-snapshot.ts'
import { peerRoutesForStack } from '../src/server/runtime/lab/lab-podman-peer-route.ts'
import type { GuestPeerRoute } from '../src/server/runtime/lab/lab-podman-peer-route.ts'
import { openCloneRelays } from '../src/server/runtime/lab/vm/vm-clone-relays.ts'
import { attachedSqliteLab } from './helpers/attached-sqlite-lab.ts'
import { FRESH_STATE } from './helpers/fork-db-ports.ts'
import { strangerOwned } from './helpers/owner-labels.ts'
import { VM_HOST, scratch } from './helpers/scripted-qemu.ts'
import { NO_RUN_RELAYS, appNetworkOf, peerOn, routedBy } from './helpers/vm-host-artifacts.ts'

const HOST = { kind: 'cloning_host', vm: VM_HOST, agentKey: Buffer.alloc(32, 7) } as const
const NAME = 'app-a-policy-1'
const cold = (why: string) => ({
  kind: 'cold_docker_only',
  detail: `bridged_peer: ${NAME} (${why})`,
})

/** A real candidate of `app-a`, whose live engine is then `run`. */
async function candidateOf(
  t: TestContext,
  run: SnapshotCandidate['io']['live']['exec']['run'],
): Promise<SnapshotCandidate> {
  const seen: SnapshotCandidate[] = []
  const lab = await attachedSqliteLab(t, 'run-ports', (_req, res) => void res.end('ok'), {
    engine: { capture: () => assert.fail('no VM'), restore: () => assert.fail('no VM') },
    eligibilityOf: async candidate => {
      seen.push(candidate)
      return { kind: 'cold_docker_only', detail: 'scripted' }
    },
  })
  assert.equal((await lab.port.fork(AbortSignal.timeout(10_000), FRESH_STATE)).kind, 'forked')
  const candidate = seen[0] ?? assert.fail('the coordinator asked for no eligibility')
  const { io } = candidate
  return {
    ...{ ...candidate, env: {} },
    io: { ...io, live: { ...io.live, exec: { ...io.live.exec, run } } },
  }
}

describe('the open ports of an attested sidecar', () => {
  const ID = 'c'.repeat(64)
  const ROUTED: GuestPeerRoute = { kind: 'live_bridge_relay' }

  /** Asks for the plan of `app-a` beside a sidecar that declares 9000/tcp and answers on `open`. */
  async function sidecarLab(t: TestContext) {
    let network = ''
    const doc = () => ({
      ...{ Id: ID, Config: { ExposedPorts: { '9000/tcp': {} } } },
      NetworkSettings: { Networks: { app: { NetworkID: network, IPAddress: '10.89.0.7' } } },
    })
    const candidate = await candidateOf(t, async () => JSON.stringify(doc()))
    network = appNetworkOf(candidate)
    const peer = { container: ID, name: NAME, aliases: ['policy'] }
    const peers = [peerOn(candidate, { ...peer, attestedBy: 'sensors_descriptor' })]
    return (peerOpenPorts: typeof containerOpenPorts, route = ROUTED) =>
      eligibleOn(
        HOST,
        { ...candidate, peers },
        { ...NO_RUN_RELAYS, ...routedBy(candidate, route), peerOpenPorts },
      )
  }
  const answering = (open: ContainerOpenPorts) => async () => open

  it('are all relayed, declared or not, each once', async t => {
    const ask = await sidecarLab(t)
    const out = await ask(answering({ kind: 'read', tcp: [8081, 9000], udp: [] }))
    assert.ok(out.kind === 'eligible' && out.plan.relayed.kind === 'run_services')
    assert.deepEqual(
      out.plan.relayed.peers.map(({ port }) => port),
      [8081, 9000],
    )
  })

  it('keep the run cold when one is UDP, or when this host cannot read them', async t => {
    const ask = await sidecarLab(t)
    assert.deepEqual(
      await ask(answering({ kind: 'read', tcp: [9000], udp: [53, 5353] })),
      cold('UDP port 53, 5353 has no stream to a clone'),
    )
    assert.deepEqual(
      await ask(answering({ kind: 'unreadable', detail: 'scripted' })),
      cold('its open ports cannot be read: scripted'),
    )
  })

  it('are not asked for where no route leads to it: its engine may be on another host', async t => {
    const ask = await sidecarLab(t)
    const out = await ask(() => assert.fail('asked'), { kind: 'none' })
    assert.deepEqual(out, cold('no bridge route to guest'))
  })
})

const IMAGE = 'node:24-bookworm-slim'
/** Denies on the declared 8080 and on the undeclared 8081, and serves 8082 to itself alone; `udp` adds a UDP service. */
const POLICY_JS = `
const http = require('node:http')
const deny = port => (_req, res) => { res.statusCode = 403; res.end('denied by ' + port) }
for (const [port, host] of [[8080, '0.0.0.0'], [8081, '::'], [8082, '127.0.0.1']])
  http.createServer(deny(port)).listen(port, host)
if (process.argv[1] === 'udp') require('node:dgram').createSocket('udp4').bind(5353, '0.0.0.0')
`

/** What the HTTP server behind the socket at `socketPath` says. */
const askSocket = (socketPath: string): Promise<string> =>
  new Promise((resolve, reject) => {
    const asked = request({ socketPath, path: '/', agent: false }, res => {
      let body = ''
      res.on('data', chunk => (body += String(chunk)))
      res.on('end', () => resolve(`${res.statusCode} ${body}`))
    })
    asked.on('error', reject)
    asked.end()
  })

it(
  'a real sidecar answers a clone on its undeclared port as it answers a cold fork',
  {
    skip:
      process.env.KOVO_REQUIRE_DOCKER_TESTS === '1'
        ? false
        : 'live Docker contract: set KOVO_REQUIRE_DOCKER_TESTS=1 to run',
  },
  async t => {
    const signal = AbortSignal.any([t.signal, AbortSignal.timeout(120_000)])
    const docker = async (...args: string[]) =>
      (await promisify(execFile)('docker', args)).stdout.trim()
    const tag = `kovo-ports-${randomBytes(4).toString('hex')}`
    await using cleanup = new AsyncDisposableStack()
    const network = await docker('network', 'create', ...strangerOwned, tag)
    cleanup.defer(async () => void (await docker('network', 'rm', network)))
    const start = async (name: string, ...args: string[]) => {
      cleanup.defer(async () => void (await docker('rm', '--force', name)))
      return docker(
        ...['run', '--detach', ...strangerOwned, '--pull', 'never', '--name', name],
        ...['--network', tag, '--user', '1000:1000', '--cap-drop', 'ALL', '--memory', '256m'],
        ...['--security-opt', 'no-new-privileges', '--expose', '8080', IMAGE],
        ...['node', '-e', POLICY_JS, ...args],
      )
    }
    const [plain, udp] = [await start(`${tag}-plain`), await start(`${tag}-udp`, 'udp')]
    const live = await candidateOf(t, (argv, on) =>
      runEngineArgv([...argv], on, 'lab', process.env),
    )
    const { exec } = live.io.live
    const stack = { networkNames: [network], exec, env: process.env, signal }
    const relays = {
      ...{ ...NO_RUN_RELAYS, peerOpenPorts: containerOpenPorts },
      peerRoutes: await peerRoutesForStack(stack),
    }
    assert.deepEqual(relays.peerRoutes.get(network), { kind: 'live_bridge_relay' })
    const planBeside = (container: string) => {
      const endpoints = [{ network: network as LiveNetworkId, aliases: ['policy'] }]
      const peer = { container, name: NAME, aliases: ['policy'], endpoints }
      const peers = [{ ...peer, attestedBy: 'sensors_descriptor' as const }]
      return eligibleOn(HOST, { ...live, signal, peers }, relays)
    }
    const portsOf = (container: string) =>
      containerOpenPorts(
        (argv, on) => runEngineArgv(argv, on, 'lab', process.env),
        container,
        signal,
      )
    // Loopback alone, 8082 is no other container's to reach; nor is the engine's own resolver in there.
    for (const [container, open] of [
      [plain, { kind: 'read', tcp: [8080, 8081], udp: [] }],
      [udp, { kind: 'read', tcp: [8080, 8081], udp: [5353] }],
    ] as const) {
      let read = await portsOf(container)
      while (JSON.stringify(read) !== JSON.stringify(open)) {
        await delay(100, undefined, { signal })
        read = await portsOf(container)
      }
    }

    const out = await planBeside(plain)
    assert.ok(out.kind === 'eligible' && out.plan.relayed.kind === 'run_services')
    const { peers, peerTransports } = out.plan.relayed
    const base = scratch(t, '/var/tmp')
    const clone = await openCloneRelays({
      ...{ runId: 'run-ports', vm: { kind: 'copy', forkId: labForkIds.of('f1') } },
      ...{ socketBaseDir: base, env: {}, emit: () => undefined },
      ...{ overlayDir: join(scratch(t, '/var/tmp'), 'o'), sinkholeIp: null, ext: null },
      ...{ peers, peerTransports },
    })
    cleanup.defer(() => clone.close())
    const said = await Promise.all(clone.guestForwards.map(row => askSocket(row.socketPath)))
    assert.deepEqual(said, ['403 denied by 8080', '403 denied by 8081'])

    assert.deepEqual(await planBeside(udp), cold('UDP port 5353 has no stream to a clone'))
  },
)
