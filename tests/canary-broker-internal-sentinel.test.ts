import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { request } from 'node:http'
import test from 'node:test'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import '../src/server/storage/oob-relay.ts'

const ORIGIN = 'https://target.example'
const sha256 = (value: string): string => createHash('sha256').update(value).digest('hex')

async function startBroker(
  t: test.TestContext,
  options: Parameters<CanaryBroker['startListener']>[0] = {},
  brokerOptions: ConstructorParameters<typeof CanaryBroker>[0] = {},
): Promise<{ broker: CanaryBroker; base: string }> {
  const broker = new CanaryBroker(brokerOptions)
  t.after(async () => {
    await broker.stop()
    broker.closeOob()
  })
  const info = await broker.startListener({ host: '127.0.0.1', port: 0, ...options })
  assert.ok(info.localBaseUrl)
  return { broker, base: info.localBaseUrl }
}

function send(
  url: string,
  method: string,
  headers: Record<string, string> = {},
): Promise<{ status: number; text: string }> {
  return new Promise((resolve, reject) => {
    const req = request(url, { method, headers, timeout: 5_000 }, res => {
      let text = ''
      res.setEncoding('utf8')
      res.on('data', chunk => (text += chunk))
      res.on('end', () => resolve({ status: res.statusCode ?? 0, text }))
    })
    req.on('error', reject)
    req.end(method === 'POST' || method === 'PUT' || method === 'PATCH' ? '{"a":1}' : undefined)
  })
}

const receipts = (broker: CanaryBroker, token: string, kind: string) =>
  broker.checkCanary(token).hits.filter(hit => hit.receiptKind === kind)

test('internal sentinel serves its readback secret for any method with an internal_hit receipt', async t => {
  const { broker, base } = await startBroker(t)
  const sentinel = broker.issueInternalSentinel('run-int-a', 'internal-probe', ORIGIN)
  assert.ok(sentinel)
  const internalBase = broker.imdsBaseUrl()
  assert.ok(internalBase && internalBase !== base, 'internal and external ports are disjoint')
  assert.equal(sentinel.sentinelBaseUrl, `${internalBase}/s/${sentinel.token}`)
  assert.equal(broker.carrierRoleOf(sentinel.token, 'run-int-a'), 'internal', 'never a kernel arm')
  const carrier = broker.issueReadbackToken('run-int-a', 'carrier', ORIGIN)

  const methods = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']
  for (const method of methods) {
    const res = await send(`${sentinel.sentinelBaseUrl}/${carrier.token}/any/deep/path`, method)
    assert.equal(res.status, 200, method)
    assert.ok(res.text.includes(sentinel.responseSecret), method)
  }
  const head = await send(`${sentinel.sentinelBaseUrl}/${carrier.token}`, 'HEAD')
  assert.equal(head.status, 200)
  const json = await send(`${sentinel.sentinelBaseUrl}/${carrier.token}`, 'GET', {
    accept: 'application/json',
  })
  assert.deepEqual(JSON.parse(json.text), { kovo_readback: sentinel.responseSecret })

  const hits = receipts(broker, sentinel.token, 'internal_hit')
  assert.equal(hits.length, methods.length + 2)
  assert.ok(hits.every(hit => hit.responseSecretSha256 === sha256(sentinel.responseSecret)))
  assert.ok(!JSON.stringify(hits).includes(sentinel.responseSecret), 'raw secret never stored')
  const carrierHits = broker.checkCanary(carrier.token, { runId: 'run-int-a' }).hits
  assert.equal(carrierHits.length, methods.length + 2)
  assert.ok(
    carrierHits.every(hit => hit.receiptKind === undefined),
    'carrier hits are plain',
  )
})

test('host-routed <sentinel>.<carrier>.localhost reaches the sentinel on the internal port only', async t => {
  const { broker, base } = await startBroker(t)
  const sentinel = broker.issueInternalSentinel('run-int-host', 'internal-probe', ORIGIN)
  assert.ok(sentinel)
  const carrier = broker.mintCanary('run-int-host', 'carrier', ORIGIN)
  const host = { host: `${sentinel.token}.${carrier.token}.localhost` }
  const internal = await send(`${broker.imdsBaseUrl()}/anything`, 'POST', host)
  assert.equal(internal.status, 200)
  assert.ok(internal.text.includes(sentinel.responseSecret))
  const external = await send(`${base}/anything`, 'POST', host)
  assert.equal(external.status, 404)
  assert.ok(!external.text.includes(sentinel.responseSecret))
  assert.equal(receipts(broker, sentinel.token, 'internal_hit').length, 1)
  assert.equal(
    broker.checkCanary(carrier.token).hits.length,
    1,
    'external host route records nothing',
  )
})

test('internal ingress counts unmatched 404s without issuing receipts for them', async t => {
  const { broker, base } = await startBroker(t)
  const sentinel = broker.issueInternalSentinel('run-int-own', 'internal-probe', ORIGIN)
  assert.ok(sentinel)
  const own = broker.mintCanary('run-int-own', 'carrier', ORIGIN)
  const foreign = broker.mintCanary('run-int-foreign', 'carrier', ORIGIN)
  const otherSentinel = broker.issueInternalSentinel('run-int-own', 'internal-probe-2', ORIGIN)
  assert.ok(otherSentinel)
  const internalBase = broker.imdsBaseUrl()
  assert.ok(internalBase)
  assert.equal(broker.listenerInfo().internalHttpRequests, 0)
  const internalUrls = [
    internalBase,
    `${sentinel.sentinelBaseUrl}/${foreign.token}`,
    `${sentinel.sentinelBaseUrl}`,
    `${sentinel.sentinelBaseUrl}/${sentinel.token}`,
    `${sentinel.sentinelBaseUrl}/${otherSentinel.token}`,
    `${internalBase}/s/kovo-canary-${'0'.repeat(32)}/${own.token}`,
    `${internalBase}/c/${sentinel.token}`,
  ]
  const externalUrls = [`${base}/s/${sentinel.token}/${own.token}`, `${base}/r/${sentinel.token}`]
  for (const [index, url] of internalUrls.entries()) {
    const res = await send(url, 'GET')
    assert.equal(res.status, 404, url)
    assert.ok(!res.text.includes(sentinel.responseSecret), url)
    assert.equal(broker.listenerInfo().internalHttpRequests, index + 1)
  }
  for (const url of externalUrls) {
    const res = await send(url, 'GET')
    assert.equal(res.status, 404, url)
    assert.ok(!res.text.includes(sentinel.responseSecret), url)
  }
  assert.equal(broker.listenerInfo().internalHttpRequests, internalUrls.length)
  for (const token of [sentinel.token, otherSentinel.token, own.token, foreign.token]) {
    assert.equal(broker.checkCanary(token).hits.length, 0, token)
  }
  broker.unsubscribeRun('run-int-own')
  const revoked = await send(`${sentinel.sentinelBaseUrl}/${own.token}`, 'GET')
  assert.equal(revoked.status, 404, 'run teardown drops the sentinel plan')
  assert.equal(broker.listenerInfo().internalHttpRequests, internalUrls.length + 1)
})

test('internal ingress counts requests refused by the rate limiter', async t => {
  const { broker } = await startBroker(t, {}, { maxCallbacksPerIpWindow: 1, now: () => 1000 })
  const internalBase = broker.imdsBaseUrl()
  assert.ok(internalBase)
  assert.equal((await send(internalBase, 'GET')).status, 404)
  assert.equal((await send(internalBase, 'GET')).status, 429)
  assert.equal(broker.listenerInfo().internalHttpRequests, 2)
})

test('address class facts: loopback both private; a public base co-binds a cohosted private sibling', async t => {
  const { broker } = await startBroker(t)
  assert.deepEqual(broker.addressClass(), { externalIsPrivate: true, internalIsPrivate: true })
  const info = broker.listenerInfo()
  assert.equal(info.externalIsPrivate, true)
  assert.equal(info.internalIsPrivate, true)
  assert.ok(info.imdsPort && info.imdsPort !== info.port)

  // A public base co-binds the internal sentinel on the verified loopback bind (`auto_private_sibling`); the public base
  // is never attested disjoint from it (`externalIsPrivate: null`), so its blind internal hits cannot confirm.
  const { broker: publicBroker } = await startBroker(t, { publicBaseUrl: 'http://198.18.0.5:8080' })
  assert.deepEqual(publicBroker.addressClass(), {
    externalIsPrivate: null,
    internalIsPrivate: true,
  })
  const coBound = publicBroker.issueInternalSentinel('run-int-pub', 'internal-probe')
  assert.ok(coBound)
  assert.equal(coBound.externalIsPrivate, null)

  const { broker: split } = await startBroker(t, {
    publicBaseUrl: 'http://198.18.0.6:8080',
    imds: { host: '127.0.0.1', port: 0 },
  })
  assert.deepEqual(split.addressClass(), { externalIsPrivate: false, internalIsPrivate: true })
  const minted = split.issueInternalSentinel('run-int-split', 'internal-probe')
  assert.ok(minted)
  assert.equal(minted.externalIsPrivate, false)
  assert.equal(minted.internalIsPrivate, true)

  await broker.stopListener()
  assert.equal(broker.imdsBaseUrl(), null)
  assert.deepEqual(broker.addressClass(), { externalIsPrivate: null, internalIsPrivate: null })
})
