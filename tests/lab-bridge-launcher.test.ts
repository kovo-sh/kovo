/**
 * c58 lab bridge daemon + service launcher: owner-only control plane (`0700` dir, `0600` socket / token /
 * descriptor, bearer auth), `OPEN_EXT` + forwarder `OPEN_INGRESS` through the daemon-held bridge, and the launcher's
 * `0600` `--env-file` argv, image-volume tmpfs, write-ahead supervisor record, and `TCP_PROBE` readiness ordering.
 */
import assert from 'node:assert/strict'
import { subscribe, unsubscribe } from 'node:diagnostics_channel'
import { once } from 'node:events'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
} from 'node:fs'
import { request as httpRequest } from 'node:http'
import { connect, createServer } from 'node:net'
import type { AddressInfo, Server, Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { PassThrough } from 'node:stream'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { LabRelay, tcpRelayDial } from '../src/server/runtime/lab/lab-relay-script.ts'
import type { LabBootPlan } from '../src/server/runtime/lab/lab-boot-plan.ts'
import {
  labBridgeDescriptorPath,
  requestLabBridgeControl,
  startLabBridgeDaemon,
} from '../src/server/runtime/lab/lab-bridge-daemon.ts'
import type { LabBridgeDaemonEvent } from '../src/server/runtime/lab/lab-bridge-daemon.ts'
import type { LabExtTransport } from '../src/server/runtime/lab/lab-ext-transport.ts'
import type { LabServiceSpec } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import {
  labPlanContainerName,
  launchLabPlanServices,
  supervisorLaunchLedger,
} from '../src/server/runtime/lab/lab-service-launcher.ts'
import type { LabServiceLaunchInput } from '../src/server/runtime/lab/lab-service-launcher.ts'
import {
  LAB_STDIO_MUX_CEILINGS,
  LabStdioMuxBridge,
} from '../src/server/runtime/lab/lab-stdio-mux.ts'
import {
  ContainerSupervisor,
  readLabRunRecord,
} from '../src/server/runtime/sandbox/container-supervisor.ts'
import { fromTest } from './helpers/disposable.ts'

const LIVENESS = { heartbeatIntervalMs: 25, deadAfterMs: 4_000 }

function scratch(t: TestContext, prefix: string, base = tmpdir()): string {
  const dir = mkdtempSync(join(base, prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function mode(path: string): number {
  return statSync(path).mode & 0o777
}

function trackedTcpServer(
  onSocket?: (socket: Socket) => void,
): Server & { closeAllConnections(): void } {
  const sockets = new Set<Socket>()
  const server = createServer(socket => {
    sockets.add(socket)
    socket.on('close', () => sockets.delete(socket))
    onSocket?.(socket)
  })
  return Object.assign(server, { closeAllConnections: () => sockets.forEach(s => s.destroy()) })
}

async function listenLoopback(
  t: TestContext,
  server: Server & { closeAllConnections(): void },
): Promise<number> {
  t.after(async () => {
    server.closeAllConnections()
    if (server.listening) await new Promise<void>(done => server.close(() => done()))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  return (server.address() as AddressInfo).port
}

function echoServer(t: TestContext, prefix: string): Promise<number> {
  return listenLoopback(
    t,
    trackedTcpServer(socket =>
      socket.on('data', chunk => socket.write(`${prefix}${String(chunk)}`)),
    ),
  )
}

function roundTrip(port: number, text: string, expectedBytes: number): Promise<string> {
  return new Promise((resolve, reject) => {
    const socket = connect(port, '127.0.0.1')
    let got = ''
    socket.on('data', chunk => {
      got += String(chunk)
      if (got.length >= expectedBytes) {
        socket.destroy()
        resolve(got)
      }
    })
    socket.once('error', reject)
    socket.write(text)
  })
}

function captureDaemonEvents(t: TestContext): LabBridgeDaemonEvent[] {
  const events: LabBridgeDaemonEvent[] = []
  const onEvent = (message: unknown): void => void events.push(message as LabBridgeDaemonEvent)
  subscribe('lab.bridge_daemon.event', onEvent)
  t.after(() => unsubscribe('lab.bridge_daemon.event', onEvent))
  return events
}

test('bridge daemon: 0700 control dir, 0600 token auth, OPEN_EXT + forwarder ingress through the held bridge', async t => {
  const events = captureDaemonEvents(t)
  // A short base: AF_UNIX `sun_path` bounds the control socket path (a deep test TMPDIR would fail closed).
  const env = { KOVO_DATA_DIR: scratch(t, 'kbd-', '/tmp') }
  const extPort = await echoServer(t, 'EXT:')
  const targetPort = await echoServer(t, 'APP:')
  let extClosed = 0
  const ext: LabExtTransport = {
    openExtStream: async service => {
      assert.equal(service, 'oidc')
      const stream = connect(extPort, '127.0.0.1')
      await once(stream, 'connect')
      return { ok: true, stream }
    },
    describeEndpoint: service => ({
      ok: true,
      endpoint: {
        service,
        socketPath: `/ext/${service}.sock`,
        loopback: null,
        statePath: '/ext/state.json',
      },
    }),
    close: async () => void (extClosed += 1),
  }

  // In-process relay half on two "attach" pipes, with a runtime `oidc` ext listener.
  const toRelay = new PassThrough()
  const toHost = new PassThrough()
  const relay = new LabRelay(
    {
      listeners: { role: 'runtime', ext: [{ service: 'oidc', port: 0 }] },
      listenHost: '127.0.0.1',
      ceilings: LAB_STDIO_MUX_CEILINGS,
    },
    { input: toRelay, output: toHost },
    tcpRelayDial,
  )
  t.after(() => relay.close())
  const relayPorts = await relay.ready
  const bridge = new LabStdioMuxBridge({
    containerName: 'kbd-relay',
    spec: { role: 'runtime' },
    liveness: LIVENESS,
  })
  const attached = await bridge.attach(
    { input: toHost, output: toRelay },
    AbortSignal.timeout(3_000),
  )
  assert.equal(attached.ok, true)

  const forwarder = trackedTcpServer()
  const forwarderPort = await listenLoopback(t, forwarder)
  const daemon = await startLabBridgeDaemon({
    labId: 'lab-1',
    env,
    host: fromTest(t),
    parts: { bridge, ext, forwarder },
  })
  const { descriptor } = daemon
  assert.equal(descriptor.forwarderPort, forwarderPort)
  assert.equal(daemon.descriptorPath, labBridgeDescriptorPath(env, 'lab-1'))
  assert.equal(mode(join(env.KOVO_DATA_DIR, 'lab-bridge')), 0o700)
  assert.equal(mode(join(descriptor.socketPath, '..')), 0o700)
  assert.equal(mode(descriptor.socketPath), 0o600)
  assert.equal(mode(descriptor.tokenPath), 0o600)
  assert.equal(mode(daemon.descriptorPath), 0o600)
  assert.match(readFileSync(descriptor.tokenPath, 'utf8'), /^[0-9a-f]{64}$/, '256-bit token')

  // No / wrong bearer token: refused before any route runs.
  const raw = (authorization: string | null): Promise<number> =>
    new Promise((resolve, reject) => {
      const req = httpRequest(
        {
          socketPath: descriptor.socketPath,
          path: '/status',
          headers: authorization === null ? {} : { authorization },
        },
        res => {
          res.resume()
          res.once('end', () => resolve(res.statusCode ?? 0))
        },
      )
      req.once('error', reject)
      req.end()
    })
  assert.equal(await raw(null), 401)
  assert.equal(await raw(`Bearer ${'0'.repeat(64)}`), 401)
  assert.deepEqual(
    events.filter(e => e.kind === 'auth_refused').map(e => e.kind === 'auth_refused' && e.reason),
    ['missing', 'mismatch'],
  )

  const status = await requestLabBridgeControl({
    env,
    labId: 'lab-1',
    method: 'GET',
    path: '/status',
    body: null,
  })
  assert.equal(status.status, 200)
  assert.equal((status.body.bridge as { state: string }).state, 'ready')
  assert.deepEqual(Object.keys(status.body.ext as object), ['oidc', 'smtp', 'http'])

  // OPEN_EXT: a relay-side ext connection reaches the daemon-bound ext transport.
  assert.equal(await roundTrip(relayPorts.ext.oidc, 'hi', 6), 'EXT:hi')

  // Forwarder ingress rides OPEN_INGRESS to the target the control plane retargeted the relay at.
  const retarget = await requestLabBridgeControl({
    env,
    labId: 'lab-1',
    method: 'POST',
    path: '/retarget',
    body: { host: '127.0.0.1', port: targetPort },
  })
  assert.equal(retarget.status, 200)
  assert.equal(await roundTrip(forwarderPort, 'up', 6), 'APP:up')

  // Single owner: a second daemon for the same lab is refused while the control socket is live.
  await assert.rejects(
    startLabBridgeDaemon({
      labId: 'lab-1',
      env,
      host: fromTest(t),
      parts: { bridge, ext, forwarder },
    }),
    /already has a live daemon/,
  )

  const shutdown = await requestLabBridgeControl({
    env,
    labId: 'lab-1',
    method: 'POST',
    path: '/shutdown',
    body: null,
  })
  assert.equal(shutdown.status, 202)
  await daemon.closed
  assert.equal(existsSync(daemon.descriptorPath), false)
  assert.equal(existsSync(descriptor.socketPath), false)
  assert.equal(forwarder.listening, false)
  assert.equal(bridge.state, 'closed')
  assert.equal(extClosed, 1)
})

function service(name: string, extra: Partial<LabServiceSpec> = {}): LabServiceSpec {
  return { name, ...extra }
}

function planOf(services: LabServiceSpec[]): LabBootPlan {
  const primary = services.at(-1) as LabServiceSpec
  return {
    kind: 'compose',
    services,
    primaryService: primary,
    sidecarServices: services.filter(s => s !== primary),
    volumes: [],
    telemetry: [],
  }
}

function launchFixture(t: TestContext, runId: string) {
  const root = scratch(t, 'kls-')
  const stateDir = join(root, 'state')
  const runScratch = join(root, 'run')
  mkdirSync(runScratch, { mode: 0o700 })
  const supervisor = new ContainerSupervisor({ stateDir, docker: async () => '' })
  const calls: Array<{
    argv: string[]
    envFile?: { mode: number; body: string }
    recorded?: string[]
  }> = []
  const engine = async (argv: string[]): Promise<string> => {
    if (argv[0] === 'image') {
      calls.push({ argv })
      return argv.at(-1) === 'db:16' ? '{"/var/lib/db":{},"/tmp":{}}\n' : 'null\n'
    }
    // Early-exit check after an unanswered probe: the container is still running.
    if (argv[0] === 'inspect') return '{"Status":"running","ExitCode":0,"OOMKilled":false}\n'
    const envPath = argv[argv.indexOf('--env-file') + 1]
    calls.push({
      argv,
      envFile: { mode: mode(envPath), body: readFileSync(envPath, 'utf8') },
      recorded: readLabRunRecord(stateDir, runId)?.containerNames,
    })
    return `id-${calls.length}\n`
  }
  const probes: string[] = []
  const readiness = {
    tcpProbe: async (host: string, port: number) => {
      probes.push(`${host}:${port}`)
      return probes.length === 1
        ? { ok: true as const, reachable: false as const, code: 'ECONNREFUSED' }
        : { ok: true as const, reachable: true as const }
    },
  }
  const input: LabServiceLaunchInput = {
    runId,
    networkName: 'kovo-lab-net',
    plan: planOf([
      service('db', {
        internalPort: 5432,
        mounts: [{ kind: 'tmpfs', target: '/run/db', sizeBytes: null, mode: null }],
      }),
      service('app', { internalPort: 8080, dependsOn: ['db'], command: 'node server.js' }),
    ]),
    images: new Map([
      ['db', 'db:16'],
      ['app', 'app:local'],
    ]),
    env: new Map<string, Record<string, string>>([
      ['db', {}],
      ['app', { DATABASE_URL: 'postgres://db/app', SECRET_KEY: 's3cret' }],
    ]),
    user: '1000:1000',
    scratchDir: runScratch,
    resources: { memoryLimit: '512m', cpus: '1', pidsLimit: 256 },
    ownerLabels: supervisor.ownerExtraLabels(),
    signal: AbortSignal.timeout(3_000),
    probe: { intervalMs: 1, timeoutMs: 100 },
  }
  return { supervisor, stateDir, runScratch, calls, probes, readiness, engine, input }
}

test('service launcher: 0600 --env-file, image-volume tmpfs, write-ahead record, TCP_PROBE-gated topo order', async t => {
  const runId = 'run-launch-1'
  const f = launchFixture(t, runId)
  f.supervisor.markBooting(runId)
  const result = await launchLabPlanServices(
    { engine: f.engine, ledger: supervisorLaunchLedger(f.supervisor), readiness: f.readiness },
    f.input,
  )
  assert.equal(result.ok, true, JSON.stringify(result))
  if (!result.ok) return
  const dbName = labPlanContainerName(runId, 'db')
  const appName = labPlanContainerName(runId, 'app')
  assert.deepEqual(
    result.services.map(s => [s.service, s.containerName, s.containerId, s.readiness.kind]),
    [
      ['db', dbName, 'id-2', 'tcp_ready'],
      ['app', appName, 'id-4', 'tcp_ready'],
    ],
  )
  assert.deepEqual(
    f.probes,
    ['db:5432', 'db:5432', 'app:8080'],
    'app launched only after db answered',
  )

  const runs = f.calls.filter(c => c.argv[0] === 'run')
  assert.equal(runs.length, 2)
  for (const run of runs) {
    assert.equal(run.argv.includes('-e'), false, 'env never rides argv')
    assert.equal(run.argv.includes('--env'), false)
    assert.equal(run.envFile?.mode, 0o600)
    assert.equal(run.argv.join(' ').includes('s3cret'), false)
    assert.ok(run.argv.includes('--read-only') && run.argv.includes('--cap-drop'))
  }
  // Write-ahead: each container was already named in the owned crash record when the engine ran it.
  assert.deepEqual(runs[0]?.recorded, [dbName])
  assert.deepEqual(runs[1]?.recorded, [dbName, appName])
  assert.deepEqual(readLabRunRecord(f.stateDir, runId)?.containerNames, [dbName, appName])

  const dbArgv = runs[0]?.argv ?? []
  assert.ok(
    dbArgv.includes('/var/lib/db:rw,nosuid,nodev,uid=1000,gid=1000,mode=0700'),
    dbArgv.join(' '),
  )
  assert.equal(
    dbArgv.filter(a => a.startsWith('/tmp:')).length,
    1,
    'image /tmp volume stays covered by the lab /tmp',
  )
  assert.match(
    runs[1]?.envFile?.body ?? '',
    /^KOVO_LAB=1\nPORT=8080\nHOST=0\.0\.0\.0\nDATABASE_URL=postgres:\/\/db\/app\nSECRET_KEY=s3cret\n$/,
  )
  assert.deepEqual(runs[1]?.argv.slice(-4), ['app:local', 'sh', '-c', 'node server.js'])
  assert.equal(
    existsSync(join(f.runScratch, `${appName}.env`)),
    false,
    'env file unlinked after the run call',
  )
})

test('service launcher fails closed: no boot claim, loose scratch, multi-line env', async t => {
  const runId = 'run-launch-2'
  const f = launchFixture(t, runId)
  const ports = {
    engine: f.engine,
    ledger: supervisorLaunchLedger(f.supervisor),
    readiness: f.readiness,
  }

  const unclaimed = await launchLabPlanServices(ports, f.input)
  assert.equal(unclaimed.ok, false)
  if (!unclaimed.ok) assert.equal(unclaimed.error.kind, 'write_ahead_failed')
  assert.equal(
    f.calls.some(c => c.argv[0] === 'run'),
    false,
    'no container without a write-ahead record',
  )

  f.supervisor.markBooting(runId)
  const loose = scratch(t, 'kls-loose-')
  chmodSync(loose, 0o755)
  const looseResult = await launchLabPlanServices(ports, { ...f.input, scratchDir: loose })
  assert.equal(looseResult.ok, false)
  if (!looseResult.ok) assert.equal(looseResult.error.kind, 'scratch_untrusted')

  const smuggled = await launchLabPlanServices(ports, {
    ...f.input,
    env: new Map<string, Record<string, string>>([
      ['db', { POSTGRES_PASSWORD: 'x\nLD_PRELOAD=/evil.so' }],
      ['app', {}],
    ]),
  })
  assert.equal(smuggled.ok, false)
  if (!smuggled.ok)
    assert.deepEqual(smuggled.error, {
      kind: 'env_rejected',
      service: 'db',
      key: 'POSTGRES_PASSWORD',
      reason: 'value spans lines',
    })
  assert.equal(
    f.calls.some(c => c.argv[0] === 'run'),
    false,
  )
})
