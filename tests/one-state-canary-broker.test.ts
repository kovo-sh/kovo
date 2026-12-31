/**
 * What the canary broker reports when a stop, a second start or a refusal lands while a listener is still binding, and
 * which public base it keeps across a stop. Every listener is a real loopback one; only the moment a bind begins is held.
 */
import assert from 'node:assert/strict'
import { Server } from 'node:net'
import { test, type TestContext } from 'node:test'
// Composition: storage registers the canary broker's OOB relay module port when it loads.
import '../src/server/storage/oob-relay.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'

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

test('while the external TLS listener binds, the plain one is reported; a stop then leaves only the late TLS one', async t => {
  const binds = holdBinds(t, 2)
  const broker = brokerFor(t)
  const starting = broker.startListener(LOOPBACK)
  await binds.reached(2)
  const during = broker.listenerInfo()
  assert.equal(during.running, true)
  assert.equal(during.localBaseUrl, `http://127.0.0.1:${during.port}`)
  assert.equal(broker.httpsBaseUrl(), null)

  await broker.stopListener()
  binds.release(2)
  const info = await starting
  assert.deepEqual(
    [info.running, info.host, info.port, info.localBaseUrl, info.imdsRunning],
    [false, null, null, null, false],
  )
  assert.match(broker.httpsBaseUrl() ?? '', /^https:\/\/127\.0\.0\.1:\d+$/)

  await broker.stopListener()
  assert.equal(broker.httpsBaseUrl(), null)
  assert.equal(binds.servers[1]?.listening, false)
})

test('an internal TLS bind that ends after a stop is not reported, and the next stop closes it', async t => {
  const binds = holdBinds(t, 2)
  const broker = brokerFor(t)
  const starting = broker.startImdsListener(LOOPBACK)
  await binds.reached(2)
  const during = broker.listenerInfo()
  assert.equal(during.imdsRunning, true)
  assert.equal(during.imdsBaseUrl, `http://127.0.0.1:${during.imdsPort}`)
  assert.equal(during.internalSentinel.kind === 'bound' && during.internalSentinel.tls, false)
  assert.equal(broker.internalHttpsBaseUrl(), null)

  await broker.stopImdsListener()
  binds.release(2)
  const info = await starting
  assert.deepEqual([info.imdsRunning, info.imdsPort, info.imdsBaseUrl], [false, null, null])
  assert.deepEqual(info.internalSentinel, NOT_BOUND)
  assert.equal(broker.internalHttpsBaseUrl(), null)
  assert.equal(binds.servers[1]?.listening, true)

  await broker.stopImdsListener()
  assert.equal(binds.servers[1]?.listening, false)
})

test('a new internal listener reports the late TLS one of the last start until its own is bound', async t => {
  const binds = holdBinds(t, 2, 5)
  const broker = brokerFor(t)
  const first = broker.startImdsListener(LOOPBACK)
  await binds.reached(2)
  await broker.stopImdsListener()
  binds.release(2)
  await first
  const late = binds.servers[1]!
  t.after(() => void late.close())
  const address = late.address()
  assert.ok(address && typeof address !== 'string')

  // Binds 1 to 3 were the first plain, TLS and TCP sentinel listeners.
  const second = broker.startImdsListener(LOOPBACK)
  await binds.reached(5)
  assert.equal(broker.internalHttpsBaseUrl(), `https://127.0.0.1:${address.port}`)
  binds.release(5)
  await second
  const own = broker.internalHttpsBaseUrl()
  assert.ok(own && own !== `https://127.0.0.1:${address.port}`)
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
