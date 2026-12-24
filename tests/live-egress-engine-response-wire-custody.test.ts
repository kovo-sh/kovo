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
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { UNTRACKED_DISPOSABLE_OBJECTS } from '../src/server/boundary/transport/run-disposable-objects.ts'
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, test } from 'node:test'

import type { BrokerExchangeResult, Grant } from '../src/server/boundary/transport/broker.ts'
import {
  OriginBudgetBreaker,
  resolveHostTimeoutConfig,
} from '../src/server/boundary/transport/origin-budget-breaker.ts'
import {
  createSeamSend,
  type SeamBridgeState,
} from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import { createV9BrokerTransport, type V9EgressCtx } from '../src/server/engine/live-egress.ts'
import { primedEventStore } from './helpers/primed-event-store.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

const brokerStore = primedEventStore('live-egress-engine-response-wire-custody', after)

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
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    audit: () => {},
    personas: new Map(),
  }
  const broker = new SealedRunBroker({
    rejectUnauthorized: false,
    storage: brokerStore,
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
      runtime: liveHostRuntime,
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
    disposableObjects: UNTRACKED_DISPOSABLE_OBJECTS,
    principalTiers: new Map(),
    deadlineMs: Date.now() + 60_000,
    breaker: new OriginBudgetBreaker(resolveHostTimeoutConfig()),
  } as unknown as V9EgressCtx
}

test('engine response projects broker header custody and never the binary body custody', async () => {
  const seen: BrokerExchangeResult[] = []
  const transport = createV9BrokerTransport(egressCtx(seen))
  const res = await transport({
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
  assert.equal(res.exchangeId, 'bx-1')
  assert.deepEqual(res.headerCustody, { locationCount: 2, headerTruncated: true })
  for (const key of ['rawResponseBodyBase64', 'locationCount', 'headerTruncated']) {
    assert.equal(Object.hasOwn(res, key), false, `engine response must not carry ${key}`)
  }
})

test("the seam's prove send keeps the header custody on the runtime response", async () => {
  const counters = new Map<string, number>()
  const st: SeamBridgeState = {
    runId: 'run-engine-wire-custody',
    seam: {
      hostRuntime: liveHostRuntime,
      v9Transport: createV9BrokerTransport(egressCtx([])),
    } as unknown as V9Option7ExecutionSeam,
    counters,
    refusals: new Map(),
    visited: new Set(),
    bump: (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
  }
  const { proveSend } = createSeamSend(st, new Set(), () => {}, st.seam.v9Transport!)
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
