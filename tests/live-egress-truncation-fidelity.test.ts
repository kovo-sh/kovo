/**
 * Live-engine truncation fidelity: a response body the broker cut at its response-size cap (`bodyTruncated`) must reach
 * every custody plane `recordV9Exchange` writes (host fact log, recorded exchange) marked with the reserved
 * `x-kovo-truncated` header, and must never be decoded as complete JSON. The sealed custody view then reads it as a
 * cut capture (`responseText === null`), so absence / equality checks never treat the clipped prefix as the whole body.
 * A clean twin (same fixture, no cap hit) proves the mark is not stamped on whole bodies (0 FP).
 *
 * Real loopback: a production `RequestBroker` behind `createV9BrokerTransport` against one host-owned HTTP fixture, whose
 * long answer crosses the broker's own body ceiling. Defensive QA verification only.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, test, type TestContext } from 'node:test'

import { defaultMaxBodyBytes } from '../src/server/boundary/transport/broker-types.ts'
import { createV9BrokerTransport, type V9EgressCtx } from '../src/server/engine/live-egress.ts'
import { sealFactCustodyView } from '../src/server/kernel/evidence-view/custody-view.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import { watchedRun } from './helpers/watched-run.ts'
import { answering } from './helpers/result-arms.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

// Whitespace-padded JSON: its clipped prefix still parses, so only the truncation flag stops a "complete" decode.
const WHOLE = `[1,2,3]${' '.repeat(24)}`
const LONG = WHOLE.padEnd(defaultMaxBodyBytes + 24)

/** A find-or-create answer: the broker keeps it whole. */
const FOUND = '{"id":7}'

const server = createServer((req, res) => {
  res.writeHead(200, { 'content-type': 'application/json' })
  res.end(req.method === 'POST' ? FOUND : answer)
})
let origin = ''
/** What the app answers a read with. */
let answer = WHOLE

before(async () => {
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})
after(async () => {
  server.closeAllConnections()
  await new Promise<void>(resolve => server.close(() => resolve()))
})

/** A run whose target answers a read with `body`; only of a body it cut may the broker report a cut token scan. */
function runAgainst(t: TestContext, body: string) {
  answer = body
  const reports = body === LONG ? ['broker.ephemeral_tokens.truncated'] : []
  return watchedRun(t, { origins: [origin] }, { reports })
}

async function sendOnce(t: TestContext, body: string) {
  const { egress: ctx } = runAgainst(t, body)
  const res = await answering(createV9BrokerTransport(ctx))({
    round: { kind: 'no_round', reason: 'test' },
    hopCustody: 'isolated_prove',
    origin,
    method: 'GET',
    path: '/items/1',
    headers: {},
  })
  const fact = ctx.factLog.getExchange(res.exchangeId)
  assert.ok(fact, 'the exchange reached the host fact log')
  const recordedExchanges: V9EgressCtx['recordedExchanges'] = ctx.recordedExchanges
  const recorded = recordedExchanges.at(-1)
  assert.ok(recorded, 'the exchange reached the recorded-exchange plane')
  const graph = buildEvidenceFactGraph({
    exchanges: [
      {
        exchangeId: fact.exchangeId,
        seq: 1,
        origin: fact.origin,
        method: fact.method,
        pathAndQuery: fact.pathAndQuery,
        status: fact.status,
        requestHeaders: fact.requestHeaders,
        responseHeaders: fact.responseHeaders,
        responseBody: fact.rawResponseBody,
      },
    ],
  })
  const view = sealFactCustodyView(graph.exchanges)
  assert.ok(view, 'the custody view sealed')
  const sealedText = view.responseText(graph.exchanges[0]!)
  return { res, fact, recorded, sealedText }
}

test('a broker-truncated body is marked x-kovo-truncated on every custody plane and seals as cut', async t => {
  const { res, fact, recorded, sealedText } = await sendOnce(t, LONG)
  // Precondition: the broker really cut the body, and the clipped prefix is itself parseable JSON.
  assert.equal(res.bodyTruncated, true)
  assert.ok(fact.rawResponseBody === LONG.slice(0, defaultMaxBodyBytes))
  assert.doesNotThrow(() => JSON.parse(LONG.slice(0, defaultMaxBodyBytes)))

  assert.equal(fact.responseHeaders['x-kovo-truncated'], '1')
  assert.equal(recorded.responseHeaders?.['x-kovo-truncated'], '1')
  assert.equal(
    Object.hasOwn(recorded, 'responseJson'),
    false,
    'a clipped body is never decoded as complete JSON',
  )
  assert.equal(sealedText, null, 'the sealed view reads a cut capture, never a complete body')
})

test('clean twin: a whole body carries no truncation mark and seals as complete', async t => {
  const { res, fact, recorded, sealedText } = await sendOnce(t, WHOLE)
  assert.equal(res.bodyTruncated, false)
  assert.equal(Object.hasOwn(fact.responseHeaders, 'x-kovo-truncated'), false)
  assert.equal(Object.hasOwn(recorded.responseHeaders ?? {}, 'x-kovo-truncated'), false)
  assert.deepEqual(recorded.responseJson, [1, 2, 3])
  assert.equal(sealedText, WHOLE)
})

test('a cut list read stops a later 200 find-or-create from binding a row as run-created', async t => {
  const attest = async (body: string) => {
    const { run, egress } = runAgainst(t, body)
    const send = answering(createV9BrokerTransport(egress))
    const hop = {
      round: { kind: 'no_round', reason: 'test' },
      hopCustody: 'isolated_prove',
      origin,
      path: '/items',
    } as const
    await send({ ...hop, method: 'GET', headers: {} })
    const headers = { 'content-type': 'application/json' }
    const found = await send({ ...hop, method: 'POST', headers, body: '{}' })
    assert.deepEqual([found.status, found.bodyTruncated ?? false], [200, false])
    assert.ok(run.disposableObjects.kind === 'tracked')
    return run.disposableObjects.ledger.lookup(origin, '/items/7').kind
  }
  assert.equal(await attest(LONG), 'not_disposable')
  assert.equal(
    await attest(WHOLE),
    'disposable_run_created',
    'a whole read (clean twin) still binds',
  )
})
