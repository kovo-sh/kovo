/**
 * Host custody gaps (non-kernel), each over the production primitive:
 *  1. live egress stamps the host clock (`timestampMs`, the hop start) on every fact-log exchange it records, the stamp
 *     rate-limit custody (`prove-xff-ratelimit-route.ts`) re-reads verbatim — real loopback, real broker;
 *  2. a `2xx` GraphQL typed-envelope `forbidden` is a host read-premise denial leg, fail closed on partial data,
 *     repeated keys, a broker-cut body or a non-typed transport;
 * Defensive QA verification only: benign loopback GETs and synthetic recorded exchanges.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { UNTRACKED_DISPOSABLE_OBJECTS } from '../src/server/boundary/transport/run-disposable-objects.ts'
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'

import type { Grant } from '../src/server/boundary/transport/broker.ts'
import {
  OriginBudgetBreaker,
  resolveHostTimeoutConfig,
} from '../src/server/boundary/transport/origin-budget-breaker.ts'
import { createV9BrokerTransport, type V9EgressCtx } from '../src/server/engine/live-egress.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { isWireAuthzDenial } from '../src/server/verify/inline/live-dynamic-role-premises.ts'
import { isWireTypedEnvelopeDenial } from '../src/server/verify/inline/live-wire-typed-denial.ts'
import { primedEventStore } from './helpers/primed-event-store.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

const brokerStore = primedEventStore('live-host-clock-typed-denial-anon-canary', after)

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

describe('live egress fact-log host clock stamp', () => {
  const server = createServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end('{"ok":true}')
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

  test('every recorded exchange carries a positive, monotonic timestampMs equal to its hop start', async () => {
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
    const factLog = new HostFactLog()
    let n = 0
    const ctx = {
      host: {
        runtime: liveHostRuntime,
        signal: new AbortController().signal,
        broker,
        storage: { checkBudgetExceeded: () => false, noteEndpointProbe: () => {}, event: () => {} },
        exchangeRecorder: { record: () => ({ id: `ts-${++n}` }) },
        trace: { count: () => {} },
      },
      run: { id: 'run-egress-ts', scopeRevision: 1 },
      assignmentId: 'asg-egress-ts',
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
    const transport = createV9BrokerTransport(ctx)
    for (let i = 0; i < 3; i += 1)
      await transport({
        round: { kind: 'no_round', reason: 'test' },
        hopCustody: 'isolated_prove',
        origin,
        method: 'GET',
        path: `/r/${i}`,
        headers: {},
      })
    const stamps = ['ts-1', 'ts-2', 'ts-3'].map(id => {
      const fact = factLog.getExchange(id)
      assert.ok(fact, `${id} recorded on the fact log`)
      assert.ok(Number.isSafeInteger(fact.timestampMs) && fact.timestampMs! > 0)
      assert.equal(fact.timestampMs, fact.startedAt)
      return fact.timestampMs!
    })
    for (let i = 1; i < stamps.length; i += 1) assert.ok(stamps[i]! >= stamps[i - 1]!)
  })
})

describe('GraphQL 2xx typed-envelope denial leg', () => {
  const gql = decodeProtocolRequest({
    origin: 'http://127.0.0.1:4412',
    method: 'POST',
    path: '/graphql',
    headers: { 'content-type': 'application/json' },
    body: { query: 'query Doc { doc(id: "d_1") { id title } }' },
  })
  const rest = decodeProtocolRequest({
    origin: 'http://127.0.0.1:4412',
    method: 'GET',
    path: '/api/doc/1',
  })
  const DENIED =
    '{"data":null,"errors":[{"message":"Forbidden","extensions":{"code":"FORBIDDEN"}}]}'
  const ex = (responseBody: string, headers: Record<string, string> = {}, status = 200) => ({
    status,
    responseHeaders: { 'content-type': 'application/json', ...headers },
    responseBody,
  })

  test('a clean typed forbidden envelope with null data is a denial (host leg and isWireAuthzDenial)', () => {
    assert.equal(isWireTypedEnvelopeDenial(ex(DENIED), gql), true)
    assert.equal(isWireAuthzDenial(ex(DENIED), gql), true)
  })

  test('fail closed: surviving data, repeated key, broker cut, no body, non-typed transport, non-2xx', () => {
    const partial =
      '{"data":{"doc":{"id":"d_1","title":"t"}},"errors":[{"message":"Forbidden","extensions":{"code":"FORBIDDEN"}}]}'
    const dup =
      '{"data":null,"data":{"doc":{"id":"d_1"}},"errors":[{"extensions":{"code":"FORBIDDEN"}}]}'
    assert.equal(isWireAuthzDenial(ex(partial), gql), false)
    assert.equal(isWireAuthzDenial(ex(dup), gql), false)
    assert.equal(isWireAuthzDenial(ex(DENIED, { 'x-kovo-truncated': '1' }), gql), false)
    assert.equal(isWireAuthzDenial({ status: 200, responseHeaders: {} }, gql), false)
    assert.equal(isWireAuthzDenial(ex(DENIED), rest), false)
    assert.equal(isWireTypedEnvelopeDenial(ex(DENIED, {}, 500), gql), false)
  })
})
