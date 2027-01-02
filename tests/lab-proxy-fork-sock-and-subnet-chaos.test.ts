/**
 * Lab ingress mux, bridge subnet custody and liveness-raced readiness under chaos.
 *
 * - `waitForLabProxySocket` waits for real accepts on exactly the listeners a proxy serves.
 * - The REAL proxy script and the REAL host forwarder carry a `Connection: close` body and a half-closed request intact
 *   through both hops, for the live target, for forks on one `fork.sock`, and for a `forks_only` attach proxy.
 * - A bridge whose `network create` was aborted stays claimed until its ledger reaps it; Docker and Podman overlap
 *   rejections move the subnet probe on.
 * - `readyOrExit` rejects on the first failed probe of a stopped container, with its state and sanitized log tail.
 *
 * Only the engine CLI is scripted. The last case drives a real engine (attach proxy on its own `--internal` bridge,
 * connected to a fork's): with `KOVO_REQUIRE_DOCKER_TESTS=1` a missing daemon or image fails it, else it is skipped.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { createHash } from 'node:crypto'
import { subscribe, unsubscribe } from 'node:diagnostics_channel'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { connect } from 'node:net'
import type { Socket } from 'node:net'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { promisify } from 'node:util'
import { labForkIds } from '../src/server/core/ids/lab-ids.ts'
import {
  LAB_PROXY_IMAGE_DEFAULT,
  LAB_PROXY_SCRIPT,
  buildLabProxyRunArgs,
  createLabProxyDir,
} from '../src/server/lab-proxy.ts'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { ContainerSupervisor } from '../src/server/lab-runner.ts'
import { listenDisposableStream } from '../src/server/runtime/disposable-handles.ts'
import {
  startForkIsolation,
  stopForkIsolation,
} from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import type { ForkLedger } from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import { readyOrExit } from '../src/server/runtime/lab/lab-fork-ready.ts'
import {
  createLabNetworkOnSubnetSlot,
  releaseLabNetworkSubnet,
} from '../src/server/runtime/lab/lab-proxy-container-args.ts'
import {
  createForkLoopbackForwarder,
  createLoopbackSocketForwarder,
  removeLabForkTarget,
  waitForContainerPort,
  waitForLabProxySocket,
  writeLabForkTarget,
  writeLabProxyTarget,
} from '../src/server/runtime/lab/lab-proxy-relay.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { claimPort } from './helpers/claimed-port.ts'
import { fromTest, spawnDisposable } from './helpers/disposable.ts'
import { cachedWorkerPortabilityPlan } from '../src/server/runtime/sandbox/worker-backend-portability.ts'
import { hostForkIo } from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import { ROOTFUL_DOCKER_PLAN } from './helpers/relay-portability-plans.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { noSiblings } from './helpers/fork-db-ports.ts'
import { kovoOwned } from './helpers/owner-labels.ts'

const execFileAsync = promisify(execFile)
const MIB = 1024 * 1024
const OWNER = { 'dev.kovo.owner-pid': String(process.pid) }
const sha = (bytes: Buffer): string => createHash('sha256').update(bytes).digest('hex')

function scratchDir(t: TestContext, base = '/tmp'): string {
  mkdirSync(base, { recursive: true })
  const dir = mkdtempSync(join(base, 'kfs-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function patterned(bytes: number, seed: number): Buffer {
  const body = Buffer.alloc(bytes)
  for (let i = 0; i < bytes; i += 1) body[i] = (i * 31 + (i >> 8) + seed) & 255
  return body
}

/** The real proxy script on `dir`, in this host's Node instead of a container. */
function spawnProxy(t: TestContext, dir: string, env: Record<string, string>): void {
  const script = LAB_PROXY_SCRIPT.replace(
    "const dir='/kovo-proxy'",
    `const dir=${JSON.stringify(dir)}`,
  )
  assert.notEqual(script, LAB_PROXY_SCRIPT)
  spawnDisposable(t, process.execPath, ['-e', script], {
    stdio: 'ignore',
    env: { PATH: process.env.PATH ?? '', ...env },
  })
}

/** An upstream that answers only after the request's EOF: `<request bytes>\n` + `body`, then closes. */
async function eofUpstream(t: TestContext, body: Buffer): Promise<number> {
  const listener = await listenDisposableStream(
    fromTest(t),
    socket => {
      socket.allowHalfOpen = true
      let got = 0
      socket.on('data', chunk => (got += chunk.length))
      socket.on('error', () => undefined)
      socket.on('end', () => {
        socket.write(`${got}\n`)
        socket.end(body)
      })
    },
    { host: '127.0.0.1' },
  )
  return listener.kind === 'tcp' ? listener.port : assert.fail('tcp listener expected')
}

/** Send `request`, half-close, then read slowly to EOF, so both hops hold queued bytes when the upstream closes. */
async function halfCloseExchange(port: number, request: Buffer): Promise<Buffer> {
  const socket: Socket = connect({ host: '127.0.0.1', port, allowHalfOpen: true })
  socket.end(request)
  const chunks: Buffer[] = []
  for await (const chunk of socket) {
    chunks.push(chunk as Buffer)
    if (chunks.length % 16 === 1) await delay(1)
  }
  return Buffer.concat(chunks)
}

async function assertIntact(port: number, request: Buffer, body: Buffer): Promise<void> {
  const reply = await halfCloseExchange(port, request)
  const nl = reply.indexOf(10)
  assert.equal(
    reply.subarray(0, nl).toString(),
    String(request.length),
    'the whole request arrived',
  )
  assert.equal(reply.length - nl - 1, body.length, 'no truncated byte')
  assert.equal(sha(reply.subarray(nl + 1)), sha(body))
}

test('waitForLabProxySocket blocks until every named listener really accepts', async t => {
  const dir = scratchDir(t)
  const accept = (file: string) =>
    listenDisposableStream(fromTest(t), socket => socket.destroy(), { socketPath: join(dir, file) })
  await accept('proxy.sock')
  await waitForLabProxySocket(dir, ['proxy.sock'], 1_000)

  writeFileSync(join(dir, 'fork.sock'), '') // a path that exists but accepts nothing
  await assert.rejects(
    waitForLabProxySocket(dir, ['proxy.sock', 'fork.sock'], 120),
    /fork\.sock did not accept within 120ms/,
  )
  rmSync(join(dir, 'fork.sock'))
  let bound = false
  const waiting = waitForLabProxySocket(dir, ['proxy.sock', 'fork.sock'], 5_000).then(() => bound)
  await delay(120)
  bound = true
  await accept('fork.sock')
  assert.equal(await waiting, true, 'resolved only once fork.sock was bound')

  const cancel = new AbortController()
  const aborted = waitForLabProxySocket(scratchDir(t), ['fork.sock'], 5_000, cancel.signal)
  cancel.abort(new Error('boot cancelled'))
  await assert.rejects(aborted)
})

test('4 MiB Connection: close bodies survive both hops, live and concurrent forks on one fork.sock', async t => {
  const dir = scratchDir(t)
  spawnProxy(t, dir, {})
  await waitForLabProxySocket(dir, ['proxy.sock', 'fork.sock'], 5_000)
  const bodies = [1, 2, 3].map(seed => patterned(4 * MIB, seed))
  const [live, forkA, forkB] = await Promise.all(bodies.map(body => eofUpstream(t, body)))
  writeLabProxyTarget(dir, '127.0.0.1', live)
  writeLabForkTarget(dir, labForkIds.of('kovo_fork_a'), '127.0.0.1', forkA)
  writeLabForkTarget(dir, labForkIds.of('kovo_fork_b'), '127.0.0.1', forkB)
  const forwarders = await Promise.all([
    createLoopbackSocketForwarder(join(dir, 'proxy.sock'), t.signal),
    createForkLoopbackForwarder(dir, labForkIds.of('kovo_fork_a'), '127.0.0.1', t.signal),
    createForkLoopbackForwarder(dir, labForkIds.of('kovo_fork_b'), '127.0.0.1', t.signal),
  ])
  for (const { server } of forwarders) t.after(() => void server.close())
  const request = patterned(MIB, 9)
  await Promise.all(
    forwarders.flatMap(({ port }, i) =>
      [request, Buffer.from('GET / HTTP/1.0\r\n\r\n')].map(sent =>
        assertIntact(port, sent, bodies[i]),
      ),
    ),
  )
  removeLabForkTarget(dir, labForkIds.of('kovo_fork_a'))
  const refused = await halfCloseExchange(forwarders[1].port, Buffer.from('x')).catch(() => null)
  assert.ok(refused === null || refused.length === 0, 'a removed fork target is refused')
  await assertIntact(forwarders[2].port, request, bodies[2])
})

test('an attach proxy serves fork.sock alone: no live listener, no egress port, no published port', async t => {
  const dir = scratchDir(t)
  const argv = buildLabProxyRunArgs({
    portability: ROOTFUL_DOCKER_PLAN,
    containerName: 'kovo-lab-attachproxy-0011aabb',
    networkName: 'kovo-lab-attachhold-0011aabb',
    runId: 'run-attach',
    proxyDir: dir,
    user: '1000:1000',
    ingress: { kind: 'forks_only' },
    ownerLabels: OWNER,
  })
  assertSandboxRuleArgv(argv, 'relay')
  assert.ok(argv.includes('KOVO_PROXY_FORK_ONLY=1'))
  assert.ok(argv.includes('dev.kovo.role=attach-proxy'))
  assert.ok(!argv.some(a => /^(-p|-P|--publish.*|--network-alias)$/.test(a)))
  assert.ok(!argv.some(a => /^KOVO_PROXY_(TARGET|EGRESS)_/.test(a)))

  // Even a stray egress port in its env opens no TCP listener.
  const egressPort = await claimPort(t)
  spawnProxy(t, dir, { KOVO_PROXY_FORK_ONLY: '1', KOVO_PROXY_EGRESS_PORT: String(egressPort) })
  await waitForLabProxySocket(dir, ['fork.sock'], 5_000)
  assert.equal(existsSync(join(dir, 'proxy.sock')), false)
  await assert.rejects(
    waitForLabProxySocket(dir, ['proxy.sock'], 100),
    /proxy\.sock did not accept/,
  )
  await assert.rejects(halfCloseExchange(egressPort, Buffer.from('x')), /ECONNREFUSED/)

  const body = patterned(MIB, 5)
  writeLabForkTarget(dir, labForkIds.of('kovo_fork_c'), '127.0.0.1', await eofUpstream(t, body))
  const { server, port } = await createForkLoopbackForwarder(
    dir,
    labForkIds.of('kovo_fork_c'),
    '127.0.0.1',
    t.signal,
  )
  t.after(() => void server.close())
  await assertIntact(port, Buffer.from('GET / HTTP/1.0\r\nConnection: close\r\n\r\n'), body)
})

const subnetOf = (argv: readonly string[]): string => argv[argv.indexOf('--subnet') + 1] ?? ''

for (const [engine, overlap] of [
  ['Docker', () => 'invalid pool request: Pool overlaps with other one on this address space'],
  ['Podman', (s: string) => `subnet ${s} is already used on the host or by another config`],
] as const) {
  test(`a ${engine} subnet overlap moves the probe to the next block`, async t => {
    const networkName = `kovo-lab-overlap-${engine.toLowerCase()}`
    t.after(() => releaseLabNetworkSubnet(networkName))
    const tried: string[] = []
    const claim = await createLabNetworkOnSubnetSlot({
      docker: async args => {
        tried.push(subnetOf(args))
        if (tried.length <= 2)
          throw new Error(`Error response from daemon: ${overlap(subnetOf(args))}`)
        return ''
      },
      runId: 'run-overlap',
      networkName,
      serviceCount: 1,
      extraLabelArgs: [],
    })
    assert.equal(new Set(tried).size, 3)
    assert.equal(claim.attempts, 3)
    assert.equal(claim.subnet, tried[2])
  })
}

test('an aborted network create leaves the bridge ledgered and its block claimed until it is reaped', async t => {
  const bridges = new Set<string>()
  const cancel = new AbortController()
  let rmFails = true
  const docker: DockerRunner = async args => {
    const name = args.at(-1) ?? ''
    if (args[0] === 'network' && args[1] === 'create') {
      bridges.add(name) // the daemon created it, then the CLI was killed
      cancel.abort(new Error('caller aborted'))
      throw new Error('The operation was aborted')
    }
    if (args[0] === 'network' && args[1] === 'rm') {
      if (rmFails) throw new Error('Cannot connect to the Docker daemon')
      if (!bridges.delete(name)) throw new Error(`Error: No such network: ${name}`)
    }
    return ''
  }
  const supervisor = new ContainerSupervisor({
    docker,
    stateDir: scratchDir(t),
    ownerPid: process.pid,
  })
  const io = hostForkIo({
    docker,
    exec: { run: async () => '', listSqliteFiles: noSqliteSearch, readSession: HERMETIC_READS },
    supervisor,
  })
  const ledger: ForkLedger = { runId: 'run-abort', created: [] }
  await assert.rejects(
    startForkIsolation(
      io,
      {
        runId: 'run-abort',
        servers: [],
        peers: [],
        resolver: { kind: 'engine_internal' },
        ...noSiblings('app-a_default'),
        readyTimeoutMs: 1_000,
        signal: cancel.signal,
      },
      ledger,
    ),
    /aborted/,
  )
  const [network] = [...bridges]
  assert.deepEqual(ledger.created, [{ kind: 'network', name: network }])
  await assert.rejects(stopForkIsolation(io, ledger), /was not removed/)
  assert.equal(ledger.created.length, 1, 'a failed removal keeps the bridge for a retry')
  rmFails = false
  await stopForkIsolation(io, ledger)
  assert.deepEqual([bridges.size, ledger.created.length], [0, 0])
  assert.equal(releaseLabNetworkSubnet(network), false, 'the reaper already returned the block')

  // A create that failed before the daemon made anything: the absent bridge settles too.
  ledger.created.push({ kind: 'network', name: 'kovo-lab-forknet-never' })
  await stopForkIsolation(io, ledger)
  assert.deepEqual(ledger.created, [])
})

/** One container whose engine `State` and probe answer are scripted; records every argv. */
function container(state: () => string, probe: () => string) {
  const calls: string[][] = []
  const docker: DockerRunner = async args => {
    calls.push([...args])
    if (args[0] === 'exec') return probe()
    if (args[0] === 'logs') return 'boot\nFATAL: password "s3cr3t-value-0011" rejected\n'
    if (args.includes('{{json .State}}')) return state()
    if (args[0] === 'inspect') return JSON.stringify(['DB_PASSWORD=s3cr3t-value-0011'])
    return ''
  }
  return { docker, probes: () => calls.filter(a => a[0] === 'exec').length }
}
const stateJson = (Status: string, ExitCode = 0): string =>
  JSON.stringify({ Status, ExitCode, OOMKilled: false })
const refuse = (): never => {
  throw new Error('connection refused')
}
const wait = (timeoutMs: number, signal = new AbortController().signal) => ({
  containerName: 'kovo-lab-db',
  probeArgv: async () => ['exec', 'kovo-lab-db', 'pg_isready'],
  timeoutMs,
  attemptTimeoutMs: 1_000,
  signal,
})

test('readyOrExit rejects on the first failed probe of a stopped container, with state and scrubbed logs', async () => {
  const exited = container(() => stateJson('exited', 1), refuse)
  await assert.rejects(readyOrExit(exited.docker, wait(300_000)), (err: Error) => {
    assert.match(err.message, /stopped before it was ready \(status=exited exitCode=1\)/)
    assert.match(err.message, /FATAL/)
    assert.doesNotMatch(err.message, /s3cr3t-value-0011/)
    return true
  })
  assert.equal(exited.probes(), 1)

  const gone = container(() => {
    throw new Error('Error: No such container: kovo-lab-db')
  }, refuse)
  await assert.rejects(readyOrExit(gone.docker, wait(300_000)), /engine no longer holds it/)

  // The advisory port wait of a booted sidecar shares the poller: a dead one rejects, a slow live one does not.
  const port = { kind: 'postgres', timeoutMs: 300_000 } as const
  await assert.rejects(waitForContainerPort(exited.docker, 'kovo-lab-db', 5432, port), /exitCode=1/)
  const slow = container(() => stateJson('running'), refuse)
  await waitForContainerPort(slow.docker, 'kovo-lab-db', 5432, { ...port, timeoutMs: 1 })
})

test('readyOrExit outlives live and unreadable states, reports the deadline, and stops on abort', async t => {
  const attested: unknown[] = []
  const onAttested = (message: unknown): void => void attested.push(message)
  subscribe('lab.fork.ready_attested', onAttested)
  t.after(() => unsubscribe('lab.fork.ready_attested', onAttested))
  const states = ['', stateJson('created')]
  let failures = 2
  const booting = container(
    () => states.shift() ?? stateJson('running'),
    () => (failures-- > 0 ? refuse() : 'accepting connections'),
  )
  assert.deepEqual(await readyOrExit(booting.docker, wait(5_000)), { kind: 'ready' })
  assert.equal(booting.probes(), 3)
  assert.deepEqual(attested, [{ containerName: 'kovo-lab-db' }])

  const unreadable = container(() => 'not json', refuse)
  const late = await readyOrExit(unreadable.docker, wait(1))
  assert.equal(late.kind, 'timed_out')
  assert.ok(late.kind === 'timed_out' && late.lastError instanceof AggregateError)

  const cancel = new AbortController()
  const running = container(() => stateJson('running'), refuse)
  const pending = readyOrExit(running.docker, wait(300_000, cancel.signal))
  cancel.abort(new Error('caller aborted'))
  await assert.rejects(pending)
})

/** Why the default proxy image cannot run here, or `null` when it can. */
async function dockerGap(): Promise<string | null> {
  try {
    await execFileAsync('docker', ['image', 'inspect', LAB_PROXY_IMAGE_DEFAULT], {
      timeout: 10_000,
    })
    return null
  } catch (err) {
    return `no engine or cached proxy image (${(err as Error).message.split('\n')[0]})`
  }
}

test('real engine: an attach proxy joined to a fork bridge carries 1 MiB of Connection: close intact', async t => {
  const gap = await dockerGap()
  if (gap !== null) {
    assert.notEqual(process.env.KOVO_REQUIRE_DOCKER_TESTS, '1', gap)
    return t.skip(gap)
  }
  const docker: DockerRunner = async (args, signal, role) => {
    assertSandboxRuleArgv(args, role ?? 'lab')
    return (await execFileAsync('docker', [...args], { signal, maxBuffer: Infinity })).stdout
  }
  const uid = process.getuid?.() || 1000
  const user = `${uid}:${process.getgid?.() || 1000}`
  const id = `${process.pid}-${Date.now().toString(36)}`
  const proxyDir = createLabProxyDir(
    id,
    () => {},
    user,
    scratchDir(t, join(homedir(), '.cache/kovo/tmp')),
  )
  const [holder, fork] = [`kovo-lab-hold-${id}`, `kovo-lab-forknet-${id}`]
  const [proxy, app] = [`kovo-lab-attachproxy-${id}`, `kovo-lab-app-${id}`]
  t.after(async () => {
    await execFileAsync('docker', ['rm', '--force', proxy, app]).catch(() => undefined)
    for (const networkName of [holder, fork]) {
      await execFileAsync('docker', ['network', 'rm', networkName]).catch(() => undefined)
      releaseLabNetworkSubnet(networkName)
    }
  })
  const signal = AbortSignal.timeout(50_000)
  for (const networkName of [holder, fork])
    await createLabNetworkOnSubnetSlot({
      docker,
      runId: id,
      networkName,
      serviceCount: 1,
      extraLabelArgs: kovoOwned,
      signal,
    })
  const appJs =
    "require('http').createServer((q,r)=>{r.setHeader('Connection','close');" +
    "r.end(Buffer.alloc(1048576,'k'))}).listen(8080)"
  const hardened = ['--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--read-only']
  await docker(
    [
      ...['run', '-d', ...kovoOwned, '--pull=never', '--name', app],
      ...['--network', fork, '--user', user],
      ...[...hardened, '--log-driver', 'none', '--label', `dev.kovo.run=${id}`],
      ...['--', LAB_PROXY_IMAGE_DEFAULT, 'node', '-e', appJs],
    ],
    signal,
  )
  const ingress = { kind: 'forks_only' } as const
  const portability = cachedWorkerPortabilityPlan(process.env)
  const names = { containerName: proxy, networkName: holder, runId: id }
  const argv = { ...names, proxyDir, user, portability, ingress }
  await docker(buildLabProxyRunArgs({ ...argv, ownerLabels: OWNER }), signal, 'relay')
  await docker(['network', 'connect', fork, proxy], signal)
  await waitForLabProxySocket(proxyDir, ['fork.sock'], 15_000, signal)
  await waitForContainerPort(docker, app, 8080, { timeoutMs: 15_000, signal })
  const format = `{{(index .NetworkSettings.Networks "${fork}").IPAddress}}`
  const { stdout } = await execFileAsync('docker', ['inspect', '--format', format, app])
  writeLabForkTarget(proxyDir, labForkIds.of('kovo_fork_f3'), stdout.trim(), 8080)
  const { server, port } = await createForkLoopbackForwarder(
    proxyDir,
    labForkIds.of('kovo_fork_f3'),
    '127.0.0.1',
    t.signal,
  )
  t.after(() => void server.close())
  const response = await fetch(`http://127.0.0.1:${port}/`, { signal })
  assert.equal((await response.arrayBuffer()).byteLength, MIB)
})
