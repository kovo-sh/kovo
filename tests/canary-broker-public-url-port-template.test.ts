/**
 * `KOVO_CANARY_PUBLIC_URL` may carry a `{port}` template (percent-encoded to `%7Bport%7D` by URL
 * normalization) that names the ephemeral HTTP listener port. A real loopback broker must substitute the
 * bound port into the effective base and every minted callback URL, leave static bases untouched, and
 * fail closed — never minting a literal `{port}` / `%7Bport%7D` — while no HTTP port is bound.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
// Composition: storage registers the canary broker's OOB relay module port when it loads.
import '../src/server/storage/oob-relay.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'

const TEMPLATE_LEFTOVER = /\{port\}|%7bport%7d/i

function withPublicUrl(t: TestContext, value: string): void {
  const prior = process.env.KOVO_CANARY_PUBLIC_URL
  process.env.KOVO_CANARY_PUBLIC_URL = value
  t.after(() => {
    if (prior === undefined) delete process.env.KOVO_CANARY_PUBLIC_URL
    else process.env.KOVO_CANARY_PUBLIC_URL = prior
  })
}

function brokerFor(t: TestContext): CanaryBroker {
  const broker = new CanaryBroker()
  t.after(async () => {
    await broker.stopListener()
    broker.closeOob()
  })
  return broker
}

for (const template of [
  'http://oob-relay:8080/c/{port}',
  'http://oob-relay:8080/c/%7Bport%7D',
  'http://oob-relay:8080/c/%7bport%7d',
]) {
  test(`ephemeral bind resolves ${template} into the effective base and minted URLs`, async t => {
    withPublicUrl(t, template)
    const broker = brokerFor(t)
    const info = await broker.startListener({ host: '127.0.0.1', port: 0 })
    const port = info.port ?? 0
    assert.ok(port > 0, 'listener bound a concrete port')
    assert.equal(info.effectiveBaseUrl, `http://oob-relay:8080/c/${port}`)
    assert.doesNotMatch(String(info.publicBaseUrl), TEMPLATE_LEFTOVER)
    const canary = broker.mintCanary('run-port-template', 'blind-ssrf')
    assert.equal(canary.httpUrl, `http://oob-relay:8080/c/${port}/c/${canary.token}`)
    assert.equal(canary.synthetic, false)
    assert.doesNotMatch(canary.httpUrl, TEMPLATE_LEFTOVER)
  })
}

test('explicit publicBaseUrl option template resolves against the bound port', async t => {
  const broker = brokerFor(t)
  const info = await broker.startListener({
    host: '127.0.0.1',
    port: 0,
    publicBaseUrl: 'https://relay.example.test/c/{port}',
  })
  assert.equal(info.effectiveBaseUrl, `https://relay.example.test/c/${info.port}`)
})

test('static public URL stays unchanged', async t => {
  withPublicUrl(t, 'https://relay.example.test/c')
  const broker = brokerFor(t)
  const info = await broker.startListener({ host: '127.0.0.1', port: 0 })
  assert.equal(info.effectiveBaseUrl, 'https://relay.example.test/c')
  const canary = broker.mintCanary('run-port-static', 'blind-ssrf')
  assert.equal(canary.httpUrl, `https://relay.example.test/c/c/${canary.token}`)
})

test('unresolved template fails closed while no HTTP port is bound', async t => {
  withPublicUrl(t, 'http://oob-relay:8080/c/{port}')
  const broker = brokerFor(t)
  assert.equal(broker.listenerInfo().effectiveBaseUrl, null)
  assert.throws(
    () => broker.mintCanary('run-port-unbound', 'blind-ssrf'),
    /no HTTP listener port is bound/,
  )

  await broker.startListener({ host: '127.0.0.1', port: 0 })
  assert.doesNotMatch(
    broker.mintCanary('run-port-unbound', 'blind-ssrf').httpUrl,
    TEMPLATE_LEFTOVER,
  )
  await broker.stopListener()
  assert.throws(
    () => broker.mintCanary('run-port-unbound', 'blind-ssrf'),
    /no HTTP listener port is bound/,
  )
})
