/**
 * Canary listeners on a loopback port that is refused (`$0`, no Docker): every refusal here is the kernel's own, from a
 * real listener holding the port or an address no interface has.
 */
import assert from 'node:assert/strict'
import { Server } from 'node:net'
import { describe, it, type TestContext } from 'node:test'
import { setImmediate as nextTurn } from 'node:timers/promises'
// Composition: storage registers the canary broker's OOB relay module port when it loads.
import '../src/server/storage/oob-relay.ts'
import { loopbackBindFaultOf } from '../src/server/boundary/transport/loopback-bind-fault.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { LAB_LOOPBACK_BIND_RETRY_BACKOFF_MS } from '../src/server/run-safety-budgets.ts'
import { listenDisposableStream } from '../src/server/runtime/disposable-handles.ts'
import { claimPort } from './helpers/claimed-port.ts'
import { fromTest } from './helpers/disposable.ts'

const BINDS = LAB_LOOPBACK_BIND_RETRY_BACKOFF_MS.length + 1
const LISTENERS = ['http', 'https', 'imds', 'https', 'tcp_sentinel']

function brokerFor(t: TestContext): CanaryBroker {
  const broker = new CanaryBroker()
  t.after(async () => {
    await broker.stop()
    broker.closeOob()
  })
  return broker
}

const holdPort = (t: TestContext, port = 0) =>
  listenDisposableStream(fromTest(t), socket => socket.destroy(), { host: '127.0.0.1', port })

/** Every server that listens from here on, its requested port passed through `portOf`. */
function watchBinds(t: TestContext, portOf: (port: unknown, bind: number) => unknown = p => p) {
  const real = Server.prototype.listen as (this: Server, ...args: unknown[]) => Server
  const servers: Server[] = []
  const ports: unknown[] = []
  t.mock.method(Server.prototype, 'listen', function (this: Server, ...args: unknown[]) {
    servers.push(this)
    ports.push(args[0])
    return real.call(this, portOf(args[0], servers.length), ...args.slice(1))
  })
  return { servers, ports }
}

/** Collect the retry warnings; `onWarn` runs at each one. */
function watchWarnings(t: TestContext, onWarn: () => void = () => {}): string[] {
  const warnings: string[] = []
  t.mock.method(console, 'warn', (line: unknown) => {
    warnings.push(String(line))
    onWarn()
  })
  return warnings
}

const tcpServerHandles = (): number =>
  process.getActiveResourcesInfo().filter(kind => kind === 'TCPServerWrap').length

describe('a canary listener bind', () => {
  it('takes a requested port that frees up before the retries end, and serves on it', async t => {
    const port = await claimPort(t)
    const holder = await holdPort(t, port)
    const warnings = watchWarnings(t, () => void holder.close())
    const broker = brokerFor(t)
    const info = await broker.startListener({ host: '127.0.0.1', port })
    assert.equal(info.port, port)
    assert.ok(warnings.length >= 1 && warnings.length < BINDS)
    assert.match(
      warnings[0]!,
      /^\[canary\] canary http listener: bind 1 refused \(code=EADDRINUSE /,
    )
    assert.match(warnings[0]!, /tcp_states=\S+\); binding again$/)
    const canary = broker.mintCanary('run-bind-retry', 'callback')
    const response = await fetch(canary.httpUrl)
    assert.deepEqual([response.status, await response.text()], [200, 'kovo-canary-ok'])
    assert.equal(broker.checkCanary(canary.token).hits.length, 1)
  })

  it('fails closed on a requested port that stays held, and leaks no server', async t => {
    const holder = await holdPort(t)
    const held = holder.kind === 'tcp' ? holder.port : assert.fail('tcp listener expected')
    const warnings = watchWarnings(t)
    const { servers, ports } = watchBinds(t)
    const handles = tcpServerHandles()
    const broker = brokerFor(t)
    await assert.rejects(
      broker.startListener({ host: '127.0.0.1', port: held }),
      (error: Error) => {
        assert.match(
          error.message,
          new RegExp(`bind ${BINDS} refused \\(code=EADDRINUSE .*port=${held} `),
        )
        assert.match(error.message, /tcp_states=/)
        assert.equal(loopbackBindFaultOf(error)?.port, held)
        return true
      },
    )
    assert.deepEqual(ports, Array(BINDS).fill(held), 'no other port is ever tried')
    assert.equal(new Set(servers).size, BINDS, 'each attempt has its own server')
    assert.equal(
      servers.some(server => server.listening),
      false,
    )
    // The event loop drops a closed handle a few turns after its refusal.
    const signal = AbortSignal.timeout(5_000)
    while (tcpServerHandles() !== handles && !signal.aborted) await nextTurn()
    assert.equal(tcpServerHandles(), handles)
    assert.equal(warnings.length, BINDS - 1)
    assert.equal(broker.listenerInfo().running, false)
  })

  it('on port 0 binds every listener on the first attempt', async t => {
    const warnings = watchWarnings(t)
    const { servers } = watchBinds(t)
    const info = await brokerFor(t).startListener({ host: '127.0.0.1', port: 0 })
    assert.ok(info.port !== null && info.port > 0)
    assert.equal(servers.length, LISTENERS.length)
    assert.equal(
      servers.every(server => server.listening),
      true,
    )
    assert.deepEqual(warnings, [])
  })

  it('is retried for the TLS, internal and TCP sentinel listeners too', async t => {
    const holder = await holdPort(t)
    const held = holder.kind === 'tcp' ? holder.port : assert.fail('tcp listener expected')
    const warnings = watchWarnings(t)
    // Every listener's first port-0 bind meets a held port; its second one is free.
    const { servers } = watchBinds(t, (port, bind) => (bind % 2 === 1 ? held : port))
    const info = await brokerFor(t).startListener({ host: '127.0.0.1', port: 0 })
    assert.equal(info.internalSentinel.kind, 'bound')
    assert.deepEqual(
      warnings.map(line => /canary (\w+) listener: bind 1 /.exec(line)?.[1]),
      LISTENERS,
    )
    assert.deepEqual(
      servers.map(server => server.listening),
      LISTENERS.flatMap(() => [false, true]),
    )
  })

  it('retries an unavailable address, then fails closed naming it', async t => {
    watchWarnings(t)
    const { servers } = watchBinds(t)
    const elsewhere = '192.0.2.1' // TEST-NET-1: no interface here has it
    await assert.rejects(
      brokerFor(t).startListener({ host: elsewhere, port: 0 }),
      /code=EADDRNOTAVAIL .*address=192\.0\.2\.1 .*tcp_states=/,
    )
    assert.equal(servers.length, BINDS)
  })
})
