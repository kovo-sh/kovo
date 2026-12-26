/**
 * Live-engine truncation fidelity: a response body the broker cut at its response-size cap (`bodyTruncated`) must reach
 * every custody plane `recordV9Exchange` writes (host fact log, recorded exchange) marked with the reserved
 * `x-kovo-truncated` header, and must never be decoded as complete JSON. The sealed custody view then reads it as a
 * cut capture (`responseText === null`), so absence / equality checks never treat the clipped prefix as the whole body.
 * A clean twin (same fixture, no cap hit) proves the mark is not stamped on whole bodies (0 FP).
 *
 * Real loopback: a production `RequestBroker` behind `createV9BrokerTransport` against one host-owned HTTP fixture; the
 * only shim lowers the per-exchange body ceiling so a tiny body crosses it. Defensive QA verification only.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import {
  RunDisposableObjectLedger,
  UNTRACKED_DISPOSABLE_OBJECTS,
} from '../src/server/boundary/transport/run-disposable-objects.ts'
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, test } from 'node:test'

import type { Grant } from '../src/server/boundary/transport/broker.ts'
import {
  OriginBudgetBreaker,
  resolveHostTimeoutConfig,
} from '../src/server/boundary/transport/origin-budget-breaker.ts'
import { createV9BrokerTransport, type V9EgressCtx } from '../src/server/engine/live-egress.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { sealFactCustodyView } from '../src/server/kernel/evidence-view/custody-view.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import { primedEventStore } from './helpers/primed-event-store.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

const brokerStore = primedEventStore('live-egress-truncation-fidelity', after)

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

// Whitespace-padded JSON: its clipped prefix still parses, so only the truncation flag stops a "complete" decode.
const BODY = `[1,2,3]${' '.repeat(24)}`
const CUT_CAP_BYTES = 8

/** A find-or-create answer that fits `CUT_CAP_BYTES` whole. */
const FOUND = '{"id":7}'

const server = createServer((req, res) => {
  res.writeHead(200, { 'content-type': 'application/json' })
  res.end(req.method === 'POST' ? FOUND : BODY)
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

function egressCtx(maxBodyBytes: number | null, factLog: HostFactLog): V9EgressCtx {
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
  broker.executeHttp = (req, g, signal) =>
    executeHttp(maxBodyBytes === null ? req : { ...req, maxBodyBytes }, g, signal)
  let n = 0
  return {
    host: {
      runtime: liveHostRuntime,
      signal: new AbortController().signal,
      broker,
      storage: { checkBudgetExceeded: () => false, noteEndpointProbe: () => {}, event: () => {} },
      exchangeRecorder: { record: () => ({ id: `bx-trunc-${++n}` }) },
      trace: { count: () => {} },
    },
    run: { id: 'run-live-egress-truncation', scopeRevision: 1 },
    assignmentId: 'asg-live-egress-truncation',
    grant,
    secrets: [],
    metrics: { terminationReason: 'completed', probesSent: 0 },
    recordedExchanges: [],
    exchangeMeta: new Map(),
    disposableObjects: UNTRACKED_DISPOSABLE_OBJECTS,
    principalTiers: new Map(),
    deadlineMs: Date.now() + 60_000,
    breaker: new OriginBudgetBreaker(resolveHostTimeoutConfig()),
    factLog,
  } as unknown as V9EgressCtx
}

async function sendOnce(maxBodyBytes: number | null) {
  const factLog = new HostFactLog()
  const ctx = egressCtx(maxBodyBytes, factLog)
  const res = await createV9BrokerTransport(ctx)({
    round: { kind: 'no_round', reason: 'test' },
    hopCustody: 'isolated_prove',
    origin,
    method: 'GET',
    path: '/items/1',
    headers: {},
  })
  const fact = factLog.getExchange(res.exchangeId)
  assert.ok(fact, 'the exchange reached the host fact log')
  const recorded = ctx.recordedExchanges.at(-1)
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

test('a broker-truncated body is marked x-kovo-truncated on every custody plane and seals as cut', async () => {
  const { res, fact, recorded, sealedText } = await sendOnce(CUT_CAP_BYTES)
  // Precondition: the broker really cut the body, and the clipped prefix is itself parseable JSON.
  assert.equal(res.bodyTruncated, true)
  assert.equal(fact.rawResponseBody, BODY.slice(0, CUT_CAP_BYTES))
  assert.doesNotThrow(() => JSON.parse(BODY.slice(0, CUT_CAP_BYTES)))

  assert.equal(fact.responseHeaders['x-kovo-truncated'], '1')
  assert.equal(recorded.responseHeaders?.['x-kovo-truncated'], '1')
  assert.equal(
    Object.hasOwn(recorded, 'responseJson'),
    false,
    'a clipped body is never decoded as complete JSON',
  )
  assert.equal(sealedText, null, 'the sealed view reads a cut capture, never a complete body')
})

test('clean twin: a whole body carries no truncation mark and seals as complete', async () => {
  const { res, fact, recorded, sealedText } = await sendOnce(null)
  assert.equal(res.bodyTruncated, false)
  assert.equal(Object.hasOwn(fact.responseHeaders, 'x-kovo-truncated'), false)
  assert.equal(Object.hasOwn(recorded.responseHeaders ?? {}, 'x-kovo-truncated'), false)
  assert.deepEqual(recorded.responseJson, [1, 2, 3])
  assert.equal(sealedText, BODY)
})

test('a cut list read stops a later 200 find-or-create from binding a row as run-created', async () => {
  const attest = async (maxBodyBytes: number | null) => {
    const ledger = new RunDisposableObjectLedger()
    const send = createV9BrokerTransport({
      ...egressCtx(maxBodyBytes, new HostFactLog()),
      disposableObjects: { kind: 'tracked', ledger },
    })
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
    return ledger.lookup(origin, '/items/7').kind
  }
  assert.equal(await attest(CUT_CAP_BYTES), 'not_disposable')
  assert.equal(
    await attest(null),
    'disposable_run_created',
    'a whole read (clean twin) still binds',
  )
})
