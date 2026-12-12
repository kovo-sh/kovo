/**
 * Lab stdio mux (`LabStdioMuxBridge` host half + `lab-relay-script.ts` relay half) over in-memory stdio pairs and
 * 127.0.0.1 loopback targets: ingress + atomic live RETARGET, 100+ concurrent streams bounded by the registered
 * whole-mux buffer, host-side ACL refusal of a non-conforming runtime relay's OPEN_EGRESS, HELLO epoch resync after a
 * torn attach, the heartbeat watchdog, the single-attacher lock, and the real relay script as a child process.
 */
import assert from 'node:assert/strict'
import { subscribe, unsubscribe } from 'node:diagnostics_channel'
import { once } from 'node:events'
import { connect, createServer } from 'node:net'
import type { AddressInfo, Server, Socket } from 'node:net'
import { Duplex, PassThrough } from 'node:stream'
import type { Readable } from 'node:stream'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import {
  LAB_STDIO_MUX_MAX_FRAME_BYTES,
  LAB_STDIO_MUX_TOTAL_BUFFER_BYTES,
  LAB_STDIO_MUX_WINDOW_BYTES,
} from '../src/server/run-safety-budgets.ts'
import {
  MUX_FRAME,
  LabRelay,
  MuxFrameDecoder,
  decodeHelloPayload,
  encodeHelloPayload,
  encodeMuxFrame,
  tcpRelayDial,
} from '../src/server/runtime/lab/lab-relay-script.ts'
import type { MuxFrame, RelayDial } from '../src/server/runtime/lab/lab-relay-script.ts'
import {
  LAB_RELAY_SCRIPT_HOST_PATH,
  LAB_STDIO_MUX_CEILINGS,
  LabStdioMuxBridge,
  labRelayCommand,
} from '../src/server/runtime/lab/lab-stdio-mux.ts'
import type {
  LabStdioMuxEvent,
  LabStdioMuxRoleSpec,
} from '../src/server/runtime/lab/lab-stdio-mux.ts'
import { spawnDisposable } from './helpers/disposable.ts'

const LIVENESS = { heartbeatIntervalMs: 25, deadAfterMs: 4_000 }
let containerSeq = 0

function captureEvents(t: TestContext): LabStdioMuxEvent[] {
  const events: LabStdioMuxEvent[] = []
  const onEvent = (message: unknown): void => void events.push(message as LabStdioMuxEvent)
  subscribe('lab.stdio_mux.event', onEvent)
  t.after(() => unsubscribe('lab.stdio_mux.event', onEvent))
  return events
}

/** Half-open TCP server whose `closeAllConnections()` (the `node:http` teardown contract) destroys live sockets. */
function trackedTcpServer(
  onSocket: (socket: Socket) => void,
): Server & { closeAllConnections(): void } {
  const sockets = new Set<Socket>()
  const server = createServer({ allowHalfOpen: true }, socket => {
    sockets.add(socket)
    socket.on('close', () => sockets.delete(socket))
    onSocket(socket)
  })
  return Object.assign(server, {
    closeAllConnections: () => sockets.forEach(socket => socket.destroy()),
  })
}

async function tcpListener(t: TestContext, onSocket: (socket: Socket) => void): Promise<number> {
  const server = trackedTcpServer(onSocket)
  t.after(async () => {
    server.closeAllConnections()
    await new Promise<void>(done => server.close(() => done()))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  return (server.address() as AddressInfo).port
}

async function echoServer(
  t: TestContext,
  tag: string,
): Promise<{ port: number; closes: () => number }> {
  let closed = 0
  const port = await tcpListener(t, socket => {
    socket.on('data', chunk => socket.write(`${tag}:${chunk.toString('utf8')}`))
    socket.on('end', () => socket.end())
    socket.on('close', () => (closed += 1))
  })
  return { port, closes: () => closed }
}

/** Read `bytes` characters without consuming the stream's lifetime (a broken `for await` would destroy it). */
function readText(stream: Readable, bytes: number): Promise<string> {
  return new Promise((resolve, reject) => {
    let text = ''
    const onData = (chunk: Buffer): void => {
      text += chunk.toString('utf8')
      if (text.length < bytes) return
      stream.off('data', onData)
      stream.off('error', reject)
      stream.pause()
      resolve(text)
    }
    stream.on('data', onData)
    stream.once('error', reject)
    stream.resume()
  })
}

async function until(predicate: () => boolean, what: string): Promise<void> {
  const deadline = Date.now() + 3_000
  while (!predicate()) {
    if (Date.now() > deadline) assert.fail(`timed out waiting for ${what}`)
    await new Promise(resolve => setTimeout(resolve, 5))
  }
}

/** Host + in-process relay over two PassThrough "attach" pipes. */
async function wireMux(
  t: TestContext,
  dial: RelayDial,
  spec: LabStdioMuxRoleSpec = { role: 'runtime' },
) {
  const toRelay = new PassThrough()
  const toHost = new PassThrough()
  const listeners =
    spec.role === 'runtime'
      ? { role: 'runtime' as const, ext: [] }
      : { role: 'build' as const, egressPort: 0 }
  const relay = new LabRelay(
    { listeners, listenHost: '127.0.0.1', ceilings: LAB_STDIO_MUX_CEILINGS },
    { input: toRelay, output: toHost },
    dial,
  )
  await relay.ready
  containerSeq += 1
  const bridge = new LabStdioMuxBridge({
    containerName: `relay-${containerSeq}`,
    spec,
    liveness: LIVENESS,
  })
  t.after(async () => {
    await bridge.close()
    await relay.close()
  })
  const attached = await bridge.attach(
    { input: toHost, output: toRelay },
    AbortSignal.timeout(3_000),
  )
  assert.deepEqual(attached, { ok: true, epoch: 1 })
  return { bridge, relay, toRelay, toHost }
}

test('ingress streams follow an atomic live RETARGET while existing streams keep their target', async t => {
  const a = await echoServer(t, 'A')
  const b = await echoServer(t, 'B')
  const { bridge } = await wireMux(t, tcpRelayDial)
  assert.deepEqual(await bridge.retarget('127.0.0.1', a.port), {
    ok: true,
    host: '127.0.0.1',
    port: a.port,
  })

  // The lab's 127.0.0.1 ingress forwarder hands each accepted socket to the mux.
  const port = await tcpListener(t, socket => void bridge.routeIngress(socket))
  const first: Socket = connect(port, '127.0.0.1')
  first.write('one')
  assert.equal(await readText(first, 5), 'A:one')

  // No await between RETARGET and OPEN_INGRESS: frame order alone makes the swap atomic.
  const retargeted = bridge.retarget('127.0.0.1', b.port)
  const opened = await bridge.openIngress()
  assert.equal(opened.ok, true)
  if (!opened.ok) return
  opened.stream.write('two')
  assert.equal(await readText(opened.stream, 5), 'B:two')
  assert.equal((await retargeted).ok, true)

  first.write('three')
  assert.equal(
    await readText(first, 7),
    'A:three',
    'pre-retarget stream stays on its original target',
  )
  first.end()
  opened.stream.end()

  assert.deepEqual(await bridge.tcpProbe('127.0.0.1', b.port, 1_000), { ok: true, reachable: true })
  const refused = await bridge.retarget('bad host!', 80)
  assert.deepEqual(refused, {
    ok: false,
    error: { kind: 'invalid_target', host: 'bad host!', port: 80 },
  })
})

test('120 concurrent streams stay bounded by LAB_STDIO_MUX_TOTAL_BUFFER_BYTES and drain intact', async t => {
  const perStreamBytes = LAB_STDIO_MUX_WINDOW_BYTES / 2
  const streamCount = 120
  assert.ok(
    perStreamBytes * streamCount > 2 * LAB_STDIO_MUX_TOTAL_BUFFER_BYTES,
    'load must exceed the ceiling',
  )
  let released = false
  const waiting: Array<() => void> = []
  const received: number[] = []
  const stalledDial: RelayDial = async () => {
    const index = received.push(0) - 1
    const target = new Duplex({
      read() {},
      write(chunk: Buffer, _encoding, callback) {
        received[index] = (received[index] ?? 0) + chunk.length
        if (released) callback()
        else waiting.push(() => callback())
      },
    })
    return { ok: true, socket: target }
  }
  const { bridge, relay } = await wireMux(t, stalledDial)
  assert.equal((await bridge.retarget('stalled-target', 8080)).ok, true)

  const payload = Buffer.alloc(perStreamBytes, 0x5a)
  const streams = await Promise.all(
    Array.from({ length: streamCount }, async () => {
      const opened = await bridge.openIngress()
      assert.equal(opened.ok, true)
      if (!opened.ok) throw new Error('open failed')
      opened.stream.end(payload)
      return opened.stream
    }),
  )
  assert.equal(streams.length, streamCount)
  await until(
    () =>
      relay.stats().inboundBufferedBytes >=
      LAB_STDIO_MUX_TOTAL_BUFFER_BYTES - LAB_STDIO_MUX_MAX_FRAME_BYTES,
    'relay buffer to fill',
  )
  await new Promise(resolve => setTimeout(resolve, 50))
  const stalled = relay.stats()
  assert.ok(
    stalled.peakInboundBufferedBytes <= LAB_STDIO_MUX_TOTAL_BUFFER_BYTES,
    `peak ${stalled.peakInboundBufferedBytes}`,
  )
  assert.ok(
    received.reduce((sum, n) => sum + n, 0) < perStreamBytes * streamCount,
    'backpressure held the rest',
  )

  released = true
  for (const flush of waiting.splice(0)) flush()
  await until(
    () => received.length === streamCount && received.every(n => n === perStreamBytes),
    'all bytes delivered',
  )
  assert.ok(relay.stats().peakInboundBufferedBytes <= LAB_STDIO_MUX_TOTAL_BUFFER_BYTES)
  assert.equal(bridge.stats().creditViolations, 0)
})

/** A hand-driven relay: decodes host frames and writes raw frames back (no conformance to the honest relay). */
function rawRelay(toRelay: PassThrough, toHost: PassThrough) {
  const decoder = new MuxFrameDecoder(LAB_STDIO_MUX_MAX_FRAME_BYTES, MUX_FRAME.HELLO)
  const frames: MuxFrame[] = []
  toRelay.on('data', (chunk: Buffer) => {
    decoder.push(chunk)
    for (let step = decoder.next(); step.kind !== 'need_more'; step = decoder.next()) {
      if (step.kind === 'frame')
        frames.push({ ...step.frame, payload: Buffer.from(step.frame.payload) })
    }
  })
  return {
    frames,
    send: (type: (typeof MUX_FRAME)[keyof typeof MUX_FRAME], id: number, payload?: Buffer) =>
      toHost.write(encodeMuxFrame(type, id, payload)),
    ackHello: (role: string) => {
      const hello = frames.findLast(frame => frame.type === MUX_FRAME.HELLO)
      const body = hello ? decodeHelloPayload(hello.payload) : null
      assert.ok(body, 'host sent HELLO')
      toHost.write(encodeMuxFrame(MUX_FRAME.HELLO_ACK, 0, encodeHelloPayload({ ...body, role })))
    },
  }
}

test('runtime bridge refuses a non-conforming relay OPEN_EGRESS on the host ACL; build bridge admits it', async t => {
  const events = captureEvents(t)
  const accepted: Duplex[] = []
  for (const spec of [
    { role: 'runtime' },
    { role: 'build', egress: { acceptStream: (stream: Duplex) => void accepted.push(stream) } },
  ] satisfies LabStdioMuxRoleSpec[]) {
    const toRelay = new PassThrough()
    const toHost = new PassThrough()
    const relay = rawRelay(toRelay, toHost)
    const bridge = new LabStdioMuxBridge({
      containerName: `raw-${spec.role}`,
      spec,
      liveness: LIVENESS,
    })
    t.after(() => bridge.close())
    const attaching = bridge.attach({ input: toHost, output: toRelay }, AbortSignal.timeout(3_000))
    await until(() => relay.frames.some(frame => frame.type === MUX_FRAME.HELLO), 'HELLO')
    relay.ackHello(spec.role)
    assert.equal((await attaching).ok, true)

    relay.send(MUX_FRAME.OPEN_EGRESS, 1)
    relay.send(MUX_FRAME.OPEN_EXT, 3, Buffer.from('oidc'))
    const reply = (id: number) => relay.frames.find(f => f.id === id && f.type !== MUX_FRAME.CREDIT)
    await until(() => reply(1) !== undefined && reply(3) !== undefined, 'host replies')
    if (spec.role === 'runtime') {
      assert.equal(reply(1)?.type, MUX_FRAME.RST)
      assert.equal(reply(1)?.payload.toString('utf8'), 'acl_denied')
      assert.equal(reply(3)?.payload.toString('utf8'), 'ext_host_unattached')
      assert.equal(bridge.stats().aclDenied, 1)
      assert.ok(
        events.some(
          e => e.kind === 'acl_denied' && e.open === 'OPEN_EGRESS' && e.role === 'runtime',
        ),
      )
      assert.equal(accepted.length, 0)
    } else {
      assert.equal(reply(1)?.type, MUX_FRAME.OPEN_OK)
      assert.equal(accepted.length, 1)
      assert.equal(
        reply(3)?.payload.toString('utf8'),
        'acl_denied',
        'build relays never reach ext services',
      )
      const ingress = await bridge.openIngress()
      assert.deepEqual(ingress, {
        ok: false,
        error: { kind: 'acl_denied', role: 'build', request: 'OPEN_INGRESS' },
      })
    }
  }
})

test('HELLO epoch resync recovers a torn attach: stale acks ignored, old-epoch streams reset', async t => {
  const echo = await echoServer(t, 'E')
  const relayIn = new PassThrough()
  const relayOut = new PassThrough()
  const relay = new LabRelay(
    {
      listeners: { role: 'runtime', ext: [] },
      listenHost: '127.0.0.1',
      ceilings: LAB_STDIO_MUX_CEILINGS,
    },
    { input: relayIn, output: relayOut },
    tcpRelayDial,
  )
  await relay.ready
  t.after(() => relay.close())
  const bridge = new LabStdioMuxBridge({
    containerName: 'resync-relay',
    spec: { role: 'runtime' },
    liveness: LIVENESS,
  })
  t.after(() => bridge.close())

  const attach1 = { host: new PassThrough(), out: new PassThrough() }
  attach1.out.pipe(relayIn, { end: false })
  relayOut.pipe(attach1.host)
  assert.deepEqual(
    await bridge.attach({ input: attach1.host, output: attach1.out }, AbortSignal.timeout(3_000)),
    {
      ok: true,
      epoch: 1,
    },
  )
  const epoch1Nonce = relay.stats().epochNonce
  assert.equal((await bridge.retarget('127.0.0.1', echo.port)).ok, true)
  const old = await bridge.openIngress()
  assert.equal(old.ok, true)
  if (!old.ok) return
  old.stream.write('x')
  assert.equal(await readText(old.stream, 3), 'E:x')

  // The attacher dies mid-frame: a DATA header promising 1000 bytes, only 10 delivered.
  attach1.out.write(
    Buffer.concat([encodeMuxFrame(MUX_FRAME.DATA, 999_998, Buffer.alloc(1_000)).subarray(0, 19)]),
  )
  await new Promise(resolve => setImmediate(resolve))
  bridge.detach('attach_process_exited')
  attach1.out.unpipe(relayIn)
  relayOut.unpipe(attach1.host)

  const attach2 = { host: new PassThrough(), out: new PassThrough() }
  attach2.out.pipe(relayIn, { end: false })
  relayOut.pipe(attach2.host)
  // A stale ack from a previous epoch lands first and must not complete the new handshake.
  attach2.host.write(
    encodeMuxFrame(
      MUX_FRAME.HELLO_ACK,
      0,
      encodeHelloPayload({ nonce: 'stale', epoch: 1, role: 'runtime' }),
    ),
  )
  const second = await bridge.attach(
    { input: attach2.host, output: attach2.out },
    AbortSignal.timeout(3_000),
  )
  assert.deepEqual(second, { ok: true, epoch: 2 })
  assert.ok(bridge.stats().staleAcks >= 1)
  assert.notEqual(relay.stats().epochNonce, epoch1Nonce)
  await until(() => echo.closes() >= 1, 'epoch-1 target connection reset')
  assert.equal(old.stream.destroyed, true, 'host-side epoch-1 stream reset')
  await until(() => relay.stats().target === `127.0.0.1:${echo.port}`, 'target replayed')

  const fresh = await bridge.openIngress()
  assert.equal(fresh.ok, true)
  if (!fresh.ok) return
  fresh.stream.write('y')
  assert.equal(await readText(fresh.stream, 3), 'E:y')
  fresh.stream.end()
})

test('heartbeat watchdog flags a silent relay and re-handshakes; single-attacher lock holds', async t => {
  const events = captureEvents(t)
  const toRelay = new PassThrough()
  const toHost = new PassThrough()
  const relay = rawRelay(toRelay, toHost)
  const liveness = { heartbeatIntervalMs: 10, deadAfterMs: 60 }
  const bridge = new LabStdioMuxBridge({
    containerName: 'silent-relay',
    spec: { role: 'runtime' },
    liveness,
  })
  const rival = new LabStdioMuxBridge({
    containerName: 'silent-relay',
    spec: { role: 'runtime' },
    liveness,
  })
  t.after(() => Promise.all([bridge.close(), rival.close()]))
  const attaching = bridge.attach({ input: toHost, output: toRelay }, AbortSignal.timeout(3_000))
  const busy = await rival.attach(
    { input: new PassThrough(), output: new PassThrough() },
    AbortSignal.timeout(1_000),
  )
  assert.deepEqual(busy, {
    ok: false,
    error: { kind: 'attacher_busy', containerName: 'silent-relay' },
  })
  await until(() => relay.frames.some(frame => frame.type === MUX_FRAME.HELLO), 'HELLO')
  relay.ackHello('runtime')
  assert.equal((await attaching).ok, true)

  await until(() => events.some(e => e.kind === 'relay_unresponsive'), 'watchdog expiry')
  await until(() => bridge.state === 'handshaking' && bridge.stats().epoch >= 2, 're-handshake')
  assert.equal(relay.frames.filter(frame => frame.type === MUX_FRAME.HELLO).length >= 2, true)

  await bridge.close()
  const reattached = rival.attach(
    { input: new PassThrough(), output: new PassThrough() },
    AbortSignal.timeout(50),
  )
  assert.deepEqual(
    await reattached,
    { ok: false, error: { kind: 'aborted' } },
    'lock released on close',
  )
})

test('real relay script process: registered ceilings on argv, HELLO, probe, ingress over stdio', async t => {
  const echo = await echoServer(t, 'P')
  const command = labRelayCommand(LAB_RELAY_SCRIPT_HOST_PATH, {
    listenHost: '127.0.0.1',
    listeners: { role: 'runtime', ext: [{ service: 'oidc', port: 0 }] },
  })
  assert.equal(command[0], 'node')
  assert.deepEqual(
    JSON.parse(command[2] ?? '{}').ceilings,
    LAB_STDIO_MUX_CEILINGS,
    'registered ceilings on argv',
  )
  assert.equal(LAB_STDIO_MUX_CEILINGS.totalBufferBytes, LAB_STDIO_MUX_TOTAL_BUFFER_BYTES)
  const { child } = spawnDisposable(t, process.execPath, command.slice(1), {
    stdio: ['pipe', 'pipe', 'pipe'],
  })
  assert.ok(child.stdin && child.stdout)
  const bridge = new LabStdioMuxBridge({
    containerName: 'process-relay',
    spec: { role: 'runtime' },
    liveness: LIVENESS,
  })
  t.after(() => bridge.close())
  assert.equal(
    (await bridge.attach({ input: child.stdout, output: child.stdin }, AbortSignal.timeout(4_000)))
      .ok,
    true,
  )
  assert.equal((await bridge.retarget('127.0.0.1', echo.port)).ok, true)
  assert.deepEqual(await bridge.tcpProbe('127.0.0.1', echo.port, 1_000), {
    ok: true,
    reachable: true,
  })
  const closedPort = await bridge.tcpProbe('127.0.0.1', 1, 1_000)
  assert.equal(closedPort.ok && !closedPort.reachable, true)
  const opened = await bridge.openIngress()
  assert.equal(opened.ok, true)
  if (!opened.ok) return
  opened.stream.write('ping')
  assert.equal(await readText(opened.stream, 6), 'P:ping')
  opened.stream.end()
  bridge.detach('test_done')
  child.stdin.end()
  const [code] = await once(child, 'exit')
  assert.equal(code, 0)
})
