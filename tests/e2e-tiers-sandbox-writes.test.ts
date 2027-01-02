/**
 * Writes below Tier 3 through the real `RequestBroker`: on a public target none; in a local lab a harmless POST,
 * and none that destroys or uploads. A failing target ends them.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  BrokerCircuitOpen,
  BrokerDenied,
  type BrokerHttpRequest,
} from '../src/server/boundary/transport/broker.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import {
  makeLabGrant,
  makePublicGrant,
  makeVirtualPublicBroker,
  startHttpFixture,
  withEnv,
} from './v4-tier-helpers.ts'

const ORIGIN = 'https://sandbox.example.invalid'
const EGRESS = {
  hopCustody: 'host_choreography',
  egress: { plane: 'script_http', roundId: null },
} as const satisfies Partial<BrokerHttpRequest>
const JSON_TYPE = { 'Content-Type': 'application/json' }

const WRITES: readonly Partial<BrokerHttpRequest>[] = [
  { method: 'DELETE' },
  { method: 'PUT', headers: JSON_TYPE, body: '{}' },
  {
    method: 'POST',
    multipartParts: [{ name: 'file', filename: 'a.txt', contentType: 'text/plain', content: 'hi' }],
  },
  {
    method: 'POST',
    headers: JSON_TYPE,
    body: JSON.stringify({ q: '1; DROP TABLE users;--' }),
  },
]

test('on a public target no write is sent, a harmless POST included', async () => {
  const sent: string[] = []
  const broker = makeVirtualPublicBroker(url => {
    sent.push(url.pathname)
    return { status: 200, headers: {}, body: '{"ok":true}' }
  })
  const harmless = { method: 'POST', headers: JSON_TYPE, body: '{"q":"test"}' } as const
  for (const write of [harmless, ...WRITES])
    await assert.rejects(
      broker.executeHttp(
        { ...EGRESS, origin: ORIGIN, method: 'POST', pathAndQuery: '/api/search', ...write },
        makePublicGrant(ORIGIN, { tier: 2 }),
        AbortSignal.timeout(5000),
      ),
      BrokerDenied,
    )
  assert.deepEqual(sent, [])
})

test('in a local lab a PUT, a DELETE, an upload and a destructive body are never sent', async t => {
  const { origin, requests } = await startHttpFixture(t, (_req, _body, res) => res.end('{}'))
  const broker = new SealedRunBroker({ rejectUnauthorized: false })
  await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
    for (const write of WRITES)
      await assert.rejects(
        broker.executeHttp(
          { ...EGRESS, origin, method: 'POST', pathAndQuery: '/api/items/1', ...write },
          makeLabGrant(origin, { tier: 2 }),
          AbortSignal.timeout(5000),
        ),
        BrokerDenied,
      )
  })
  assert.equal(requests.length, 0)
})

test('in a local lab a harmless POST is sent', async t => {
  const { origin } = await startHttpFixture(t, (_req, _body, res) => res.end('{"created":true}'))
  const broker = new SealedRunBroker({ rejectUnauthorized: false })
  const res = await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, () =>
    broker.executeHttp(
      {
        ...EGRESS,
        ...{ origin, method: 'POST', pathAndQuery: '/api/orders' },
        ...{ headers: JSON_TYPE, body: '{"item":1}' },
      },
      makeLabGrant(origin, { tier: 2 }),
      AbortSignal.timeout(5000),
    ),
  )
  assert.equal(res.status, 200)
})

test('repeated 503 answers open the circuit: later writes are refused before they are sent', async t => {
  const { origin, requests } = await startHttpFixture(t, (_req, _body, res) => {
    res.statusCode = 503
    res.end('unavailable')
  })
  const broker = new SealedRunBroker({ rejectUnauthorized: false, circuit5xxThreshold: 3 })
  const write = () =>
    withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, () =>
      broker.executeHttp(
        { ...EGRESS, origin, method: 'POST', pathAndQuery: '/api/search', body: '{}' },
        makeLabGrant(origin, { tier: 2 }),
        AbortSignal.timeout(5000),
      ),
    )
  assert.equal((await write()).status, 503)
  assert.equal((await write()).status, 503)
  await assert.rejects(write(), BrokerCircuitOpen)
  await assert.rejects(write(), BrokerCircuitOpen)
  assert.equal(requests.length, 3, 'the third answer opened it; the fourth write was never sent')
})
