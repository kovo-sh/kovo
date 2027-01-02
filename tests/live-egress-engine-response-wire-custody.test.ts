/**
 * Engine response contract over broker wire custody (post-merge reviews `pmr-bae8c08802db` and `pmr-04b261406639`).
 *
 * The broker attests binary body custody (`rawResponseBodyBase64`), raw `Location` line counts and the header-ceiling
 * signal on `BrokerExchangeResult`. Binary body custody belongs to the host fact log (c54 Wave 2), so the engine
 * response never carries it. The header custody DOES have a prove reader (`adoptRecordedValue(..., { from: 'location' })`
 * and the PRG victim binding): a repeated `Location` reaches the parsed header map as ONE value, so only the
 * reader-attested line count can show the duplicate. `createV9BrokerTransport` therefore projects it as
 * `headerCustody`, and the seam's prove send keeps it on the `RuntimeHttpResponse` the prove host records.
 *
 * Real loopback: a production `RequestBroker` behind `createV9BrokerTransport` (and `createSeamSend`) against one
 * host-owned HTTP fixture. Defensive QA verification only: one benign GET to a loopback fixture.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, test } from 'node:test'

import type { BrokerExchangeResult } from '../src/server/boundary/transport/broker.ts'
import { createSeamSend } from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import { realSeamRun } from './helpers/real-seam-run.ts'
import { watchedRun } from './helpers/watched-run.ts'
import { answering } from './helpers/result-arms.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PNG = Buffer.from([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0xff, 0xfe, 0x80, 0xc3,
])
const LONG_HEADER = 'v'.repeat(4096)

const server = createServer((_req, res) => {
  // Two raw `Location` lines (the parser dedupes them) plus one header value past the broker ceiling.
  res.setHeader('location', ['/first', '/second'])
  res.setHeader('x-fixture-long', LONG_HEADER)
  res.writeHead(200, { 'content-type': 'image/png' })
  res.end(PNG)
})
let origin = ''

before(async () => {
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})
after(async () => {
  server.closeAllConnections()
  await new Promise<void>(resolve => server.close(() => resolve()))
})

/** What the broker reports of a binary body it keeps. */
const reports = ['broker.response.binary_secret_scrub_checked', 'broker.response.binary_preserved']

test('engine response projects broker header custody and never the binary body custody', async t => {
  const watched = watchedRun(t, { origins: [origin] }, { reports })
  const { run } = watched
  const { broker: sender } = run
  // Reads along what the real broker returned; every request still goes through it unchanged.
  const seen: BrokerExchangeResult[] = []
  const executeHttp = sender.executeHttp.bind(sender)
  sender.executeHttp = async (...args: Parameters<typeof executeHttp>) => {
    const res = await executeHttp(...args)
    seen.push(res)
    return res
  }
  const { transport } = realSeamRun(watched)
  const res = await answering(transport)({
    round: { kind: 'no_round', reason: 'test' },
    hopCustody: 'isolated_prove',
    origin,
    method: 'GET',
    path: '/asset.png',
    headers: {},
  })

  // Precondition: the broker really attested all three custody fields for this exchange.
  assert.equal(seen.length, 1)
  const broker = seen[0]!
  assert.equal(broker.rawResponseBodyBase64, PNG.toString('base64'))
  assert.equal(broker.locationCount, 2)
  assert.equal(broker.headerTruncated, true)

  assert.equal(res.status, 200)
  assert.equal(run.stored.store.getExchange(run.run.id, res.exchangeId).pathAndQuery, '/asset.png')
  assert.deepEqual(res.headerCustody, { locationCount: 2, headerTruncated: true })
  for (const key of ['rawResponseBodyBase64', 'locationCount', 'headerTruncated']) {
    assert.equal(Object.hasOwn(res, key), false, `engine response must not carry ${key}`)
  }
})

test("the seam's prove send keeps the header custody on the runtime response", async t => {
  const { transport, st } = realSeamRun(watchedRun(t, { origins: [origin] }, { reports }))
  const { proveSend } = createSeamSend(st, new Set(), () => {}, transport)
  const res = await proveSend(
    'anonymous',
    {
      method: 'GET',
      url: `${origin}/asset.png`,
      hopCustody: 'isolated_prove',
      round: { kind: 'no_round', reason: 'test' },
    },
    AbortSignal.timeout(5_000),
  )
  assert.equal(res.status, 200)
  // Node's parser keeps one of the two raw lines: the parsed map alone cannot show the duplicate.
  assert.equal(res.headers['location'], '/first')
  assert.deepEqual(res.headerCustody, { locationCount: 2, headerTruncated: true })
})
