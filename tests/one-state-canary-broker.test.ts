/**
 * What the canary broker reports when a stop, a second start or a refusal lands while a listener is still binding, and
 * which public base it keeps across a stop. Every listener is a real loopback one; only the moment a bind begins is held.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { Server } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
// Composition: storage registers the canary broker's OOB relay module port when it loads.
import '../src/server/storage/oob-relay.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { hasActiveCanaryRelayBinding } from '../src/server/core/ports/canary-relay-binding.ts'

const LOOPBACK = { host: '127.0.0.1', port: 0 }
const NOT_BOUND = { kind: 'unavailable', reason: 'not_bound' }
const WILDCARD = { kind: 'unavailable', reason: 'wildcard_bind' }

function brokerFor(t: TestContext): CanaryBroker {
  const broker = new CanaryBroker()
  t.after(async () => {
    await broker.stop()
    broker.closeOob()
  })
  return broker
}

/** Hold the binds numbered in `held` (from 1, over all servers): `reached(n)` settles when bind n asks, `release(n)` lets it go on. */
function holdBinds(t: TestContext, ...held: number[]) {
  const real = Server.prototype.listen as (this: Server, ...args: unknown[]) => Server
  const servers: Server[] = []
  const gates = new Map(
    held.map(n => [n, { reached: Promise.withResolvers<void>(), go: () => {} }]),
  )
  t.mock.method(Server.prototype, 'listen', function (this: Server, ...args: unknown[]) {
    const gate = gates.get(servers.push(this))
    if (!gate) return real.call(this, ...args)
    gate.go = () => void real.call(this, ...args)
    gate.reached.resolve()
    return this
  })
  return {
    servers,
    reached: (n: number) => gates.get(n)!.reached.promise,
    release: (n: number) => gates.get(n)!.go(),
  }
}

test('a stop while the external TLS listener binds waits for it, and leaves neither listener', async t => {
  const binds = holdBinds(t, 2)
  const broker = brokerFor(t)
  const starting = broker.startListener(LOOPBACK)
  await binds.reached(2)
  const during = broker.listenerInfo()
  assert.equal(during.running, true)
  assert.equal(during.localBaseUrl, `http://127.0.0.1:${during.port}`)
  assert.equal(broker.httpsBaseUrl(), null)

  const stopping = broker.stopListener()
  assert.equal(broker.listenerInfo().running, false)
  binds.release(2)
  const info = await starting
  assert.deepEqual(
    [info.running, info.host, info.port, info.localBaseUrl, info.imdsRunning],
    [false, null, null, null, false],
  )
  await stopping
  assert.equal(broker.httpsBaseUrl(), null)
  assert.deepEqual(
    binds.servers.map(server => server.listening),
    [false, false],
    'nothing else was bound after the stop',
  )
})

test('an internal TLS bind that ends after a stop is not reported, and nobody has to close it', async t => {
  const binds = holdBinds(t, 2)
  const broker = brokerFor(t)
  const starting = broker.startImdsListener(LOOPBACK)
  await binds.reached(2)
  const during = broker.listenerInfo()
  assert.equal(during.imdsRunning, true)
  assert.equal(during.imdsBaseUrl, `http://127.0.0.1:${during.imdsPort}`)
  assert.equal(during.internalSentinel.kind === 'bound' && during.internalSentinel.tls, false)
  assert.equal(broker.internalHttpsBaseUrl(), null)

  const stopping = broker.stopImdsListener()
  binds.release(2)
  const info = await starting
  assert.deepEqual([info.imdsRunning, info.imdsPort, info.imdsBaseUrl], [false, null, null])
  assert.deepEqual(info.internalSentinel, NOT_BOUND)
  assert.equal(broker.internalHttpsBaseUrl(), null)
  await stopping
  assert.deepEqual(
    binds.servers.map(server => server.listening),
    [false, false],
  )
})

test('a new internal listener waits for the one that is being stopped, and reports only its own TLS one', async t => {
  const binds = holdBinds(t, 2, 4)
  const broker = brokerFor(t)
  const first = broker.startImdsListener(LOOPBACK)
  await binds.reached(2)
  const stopping = broker.stopImdsListener()
  const second = broker.startImdsListener(LOOPBACK)
  binds.release(2)
  await Promise.all([first, stopping])

  // Binds 1 and 2 were the first plain and TLS listeners; nothing of them is reported as the second one's.
  await binds.reached(4)
  assert.equal(broker.internalHttpsBaseUrl(), null)
  assert.equal(binds.servers[1]?.listening, false)
  binds.release(4)
  assert.equal((await second).imdsRunning, true)
  assert.ok(broker.internalHttpsBaseUrl())
})

test('two starts at once share one listener, and the stop leaves none', async t => {
  const binds = holdBinds(t)
  const broker = brokerFor(t)
  const [one, two] = await Promise.all([
    broker.startListener(LOOPBACK),
    broker.startListener(LOOPBACK),
  ])
  assert.equal(one.port, two.port)
  await broker.stopListener()
  // Words only: Node prints a whole server into the message of a failed check, and runs out of memory.
  assert.equal(
    binds.servers.some(server => server.listening),
    false,
  )
})

test('the relay socket is known before it is bound, and a close during the bind leaves none', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-relay-state-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const relaySocketPath = join(dir, 'relay.sock')
  // Binds 1 to 5 are the external, its TLS, the internal, its TLS and the TCP sentinel listener.
  const binds = holdBinds(t, 6)
  const broker = brokerFor(t)
  const starting = broker.startListener({ ...LOOPBACK, relaySocketPath })
  await binds.reached(6)
  assert.equal(hasActiveCanaryRelayBinding(), true)
  assert.equal(existsSync(relaySocketPath), false)
  await assert.rejects(
    broker.startListener({ ...LOOPBACK, relaySocketPath: join(dir, 'other.sock') }),
    /already bound to .*relay\.sock/,
  )

  broker.closeOob()
  assert.equal(hasActiveCanaryRelayBinding(), false)
  binds.release(6)
  assert.equal((await starting).running, true, 'the other listeners stay up')
  await broker.stopListener()
  while (binds.servers[5]?.listening) await new Promise(setImmediate)
  assert.equal(existsSync(relaySocketPath), false)
})

test('a stop while the TCP sentinel port binds leaves none', async t => {
  const binds = holdBinds(t, 3)
  const broker = brokerFor(t)
  const starting = broker.startImdsListener(LOOPBACK)
  await binds.reached(3)
  await broker.stopImdsListener()
  binds.release(3)
  assert.equal((await starting).imdsRunning, false)
  assert.equal(
    binds.servers.some(server => server.listening),
    false,
  )
})

test('a listener whose bind failed can be started again', async t => {
  const broker = brokerFor(t)
  const taken = brokerFor(t)
  await assert.rejects(broker.startDnsListener({ dnsHost: '203.0.113.1', dnsPort: 0 }), {
    code: 'EADDRNOTAVAIL',
  })
  assert.equal(broker.listenerInfo().dnsRunning, false)
  const { port } = await taken.startListener(LOOPBACK)
  await assert.rejects(broker.startListener({ ...LOOPBACK, port: port! }), /EADDRINUSE/)
  assert.equal(broker.listenerInfo().running, false)
  assert.equal((await broker.startListener(LOOPBACK)).running, true)
  assert.equal(
    (await broker.startDnsListener({ dnsHost: '127.0.0.1', dnsPort: 0 })).dnsRunning,
    true,
  )
})

test('a refused co-bind stays reported over a stop, and a kept bind clears it', async t => {
  const broker = brokerFor(t)
  const publicBaseUrl = 'https://relay.example.test/c'
  const refused = await broker.startListener({ host: '0.0.0.0', port: 0, publicBaseUrl })
  assert.deepEqual(refused.internalSentinel, WILDCARD)
  assert.equal(refused.imdsRunning, false)
  await broker.stopListener()
  assert.deepEqual(broker.internalSentinelPort(), WILDCARD)
  assert.equal((await broker.startImdsListener(LOOPBACK)).internalSentinel.kind, 'bound')
  await broker.stopImdsListener()
  assert.deepEqual(broker.internalSentinelPort(), NOT_BOUND)
})

test('a co-bind refused beside a kept internal listener is reported once that one stops', async t => {
  const binds = holdBinds(t, 2)
  const broker = brokerFor(t)
  const publicBaseUrl = 'https://relay.example.test/c'
  // Bind 1 is the external listener, bind 2 the co-bind on every interface.
  const starting = broker.startListener({ host: '0.0.0.0', port: 0, publicBaseUrl })
  await binds.reached(2)
  await broker.startImdsListener(LOOPBACK)
  binds.release(2)
  assert.equal((await starting).internalSentinel.kind, 'bound')
  await broker.stopImdsListener()
  assert.deepEqual(broker.internalSentinelPort(), WILDCARD)
})

test('a port template keeps its last base over stopListener, waits after stop, and takes the next port', async t => {
  const broker = brokerFor(t)
  const base = 'https://relay.example.test/c'
  const first = await broker.startListener({ ...LOOPBACK, publicBaseUrl: `${base}/{port}` })
  await broker.stopListener()
  assert.equal(broker.listenerInfo().effectiveBaseUrl, `${base}/${first.port}`)
  assert.throws(() => broker.mintCanary('run-a', 'callback'), /no HTTP listener port is bound/)
  assert.equal(broker.listenerInfo().publicBaseUrl, `${base}/${first.port}`)
  await broker.stop()
  assert.equal(broker.listenerInfo().effectiveBaseUrl, null)
  assert.throws(() => broker.mintCanary('run-a', 'callback'), /no HTTP listener port is bound/)
  const next = await broker.startListener(LOOPBACK)
  assert.equal(next.publicBaseUrl, `${base}/${next.port}`)
})

test('a static public base outlives stopListener and is dropped by stop', async t => {
  const broker = brokerFor(t)
  const publicBaseUrl = 'https://relay.example.test/c'
  await broker.startListener({ ...LOOPBACK, publicBaseUrl })
  await broker.stopListener()
  assert.equal(broker.listenerInfo().effectiveBaseUrl, publicBaseUrl)
  assert.equal(broker.mintCanary('run-a', 'callback').synthetic, false)
  await broker.stop()
  assert.equal(broker.listenerInfo().effectiveBaseUrl, null)
  assert.equal(broker.mintCanary('run-a', 'callback').synthetic, true)
})

test('a public base given to a bound broker applies at once and hides its TLS base', async t => {
  const broker = brokerFor(t)
  const { port } = await broker.startListener(LOOPBACK)
  assert.ok(broker.httpsBaseUrl())
  const publicBaseUrl = 'https://relay.example.test/c/{port}'
  const info = await broker.startListener({ ...LOOPBACK, publicBaseUrl })
  assert.equal(info.publicBaseUrl, `https://relay.example.test/c/${port}`)
  assert.equal(broker.httpsBaseUrl(), null)
})
