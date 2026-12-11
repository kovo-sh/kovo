/**
 * Engine response contract over broker wire custody (post-merge review `pmr-bae8c08802db`, rule R1).
 *
 * The broker attests binary body custody (`rawResponseBodyBase64`), raw `Location` line counts and the header-ceiling
 * signal on `BrokerExchangeResult`. Their consumer is the host fact log (c54 Wave 2, `plans/C54-K1-WIRE-SEAL.md`),
 * NOT the agent-facing engine response: the only production reader of `EngineHttpResponse`
 * (`seam-runtime-assembly.toRuntimeResponse`) projects status, headers, the body-truncation mark, the exchange id and
 * the body text. So `createV9BrokerTransport` must not stamp fields that the seam then drops.
 *
 * Real loopback: a production `RequestBroker` behind `createV9BrokerTransport` against one host-owned HTTP fixture.
 * Defensive QA verification only: one benign GET to a loopback fixture.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, test } from 'node:test'

import {
  RequestBroker,
  type BrokerExchangeResult,
  type Grant,
} from '../src/server/boundary/transport/broker.ts'
import {
  OriginBudgetBreaker,
  resolveHostTimeoutConfig,
} from '../src/server/boundary/transport/origin-budget-breaker.ts'
import { createV9BrokerTransport, type V9EgressCtx } from '../src/server/engine/live-egress.ts'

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

function egressCtx(seen: BrokerExchangeResult[]): V9EgressCtx {
  const grant: Grant = {
    origin,
    tier: 3,
    maxRpsPerOrigin: 300,
    allowLocalLab: true,
    canRead: o => o === origin,
    isStateChangeApproved: () => true,
    audit: () => {},
    personas: new Map(),
  }
  const broker = new RequestBroker({
    rejectUnauthorized: false,
    storage: { event: () => {} } as never,
  })
  const executeHttp = broker.executeHttp.bind(broker)
  broker.executeHttp = async (...args: Parameters<typeof executeHttp>) => {
    const res = await executeHttp(...args)
    seen.push(res)
    return res
  }
  let n = 0
  return {
    host: {
      signal: new AbortController().signal,
      broker,
      storage: { checkBudgetExceeded: () => false, noteEndpointProbe: () => {}, event: () => {} },
      exchangeRecorder: { record: () => ({ id: `bx-${++n}` }) },
      trace: { count: () => {} },
    },
    run: { id: 'run-engine-wire-custody', scopeRevision: 1 },
    assignmentId: 'asg-engine-wire-custody',
    grant,
    secrets: [],
    metrics: { terminationReason: 'completed', probesSent: 0 },
    recordedExchanges: [],
    exchangeMeta: new Map(),
    principalTiers: new Map(),
    deadlineMs: Date.now() + 60_000,
    breaker: new OriginBudgetBreaker(resolveHostTimeoutConfig()),
  } as unknown as V9EgressCtx
}

test('engine response carries no broker wire-custody field the seam projection drops', async () => {
  const seen: BrokerExchangeResult[] = []
  const transport = createV9BrokerTransport(egressCtx(seen))
  const res = await transport({ origin, method: 'GET', path: '/asset.png', headers: {} })

  // Precondition: the broker really attested all three custody fields for this exchange.
  assert.equal(seen.length, 1)
  const broker = seen[0]!
  assert.equal(broker.rawResponseBodyBase64, PNG.toString('base64'))
  assert.equal(broker.locationCount, 2)
  assert.equal(broker.headerTruncated, true)

  // The engine response stays the agent wire view: no hollow custody fields ride it to a reader that drops them.
  assert.equal(res.status, 200)
  assert.equal(res.exchangeId, 'bx-1')
  for (const key of ['rawResponseBodyBase64', 'locationCount', 'headerTruncated']) {
    assert.equal(Object.hasOwn(res, key), false, `engine response must not carry ${key}`)
  }
})
