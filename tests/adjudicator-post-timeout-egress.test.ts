/**
 * P0-2: the post-worker adjudicator runs on its OWN egress run limit (the Tier 2 pass deadline), never Phase 1's.
 *
 * Phase 1 ends at its wall deadline: the scan's egress latches `terminationReason === 'timed_out'`, so every hop over
 * `seam.v9Transport` throws. The Tier 2 Defense-Attorney must still reach the live target read-only:
 *   1. after Phase 1 timed out, an adjudicator `GET` reaches the loopback target (200) and is recorded as a host fact;
 *   2. an adjudicator `POST` still fails closed with `ADJUDICATOR_READ_ONLY` (the target never sees it);
 *   3. past the adjudicator's own pass deadline, the hop fails with the typed `run_duration_limit` code (and an
 *      exhausted run budget with `run_budget_limit`), never a generic `transport_error`.
 *
 * Real loopback: a production `RequestBroker` behind `createV9BrokerTransport` (fresh adjudicator run limit, as
 * `buildV9LiveSeam` wires `v9AdjudicatorTransportOf`) against one
 * host-owned 127.0.0.1 HTTP fixture. Defensive QA verification only.
 */
import { livePhase2Signal } from './helpers/branded-seams.ts'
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
import type { PostWorkerAdjudicator } from '../src/server/core/ports/post-worker-adjudicator.ts'
import { createPostWorkerAdjudicator } from '../src/server/engine/coding-swarm/post-worker-adjudicator.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import { createV9BrokerTransport, type V9EgressCtx } from '../src/server/engine/live-egress.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { transportReasonCodeOf } from '../src/server/verify/coding-prove/prove-transport-error.ts'
import { primedEventStore } from './helpers/primed-event-store.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

const brokerStore = primedEventStore('adjudicator-post-timeout-egress', after)

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const hits: { method: string; path: string }[] = []
const server = createServer((req, res) => {
  hits.push({ method: req.method ?? '', path: req.url ?? '' })
  res.writeHead(200, { 'content-type': 'application/json' })
  res.end(req.method === 'HEAD' ? undefined : JSON.stringify({ ok: true }))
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

interface Fixture {
  readonly egress: V9EgressCtx
  readonly factLog: HostFactLog
  readonly budget: { exceeded: boolean }
  readonly adjudicator: Extract<PostWorkerAdjudicator, { kind: 'live' }>
}

/** A live seam whose Phase 1 egress already reached its wall deadline (`timed_out`). */
function phase1TimedOut(): Fixture {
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
  const budget = { exceeded: false }
  let n = 0
  const egress = {
    host: {
      runtime: liveHostRuntime,
      signal: new AbortController().signal,
      broker,
      storage: {
        checkBudgetExceeded: () => budget.exceeded,
        noteEndpointProbe: () => {},
        event: () => {},
      },
      exchangeRecorder: { record: () => ({ id: `bx-adj-${++n}` }) },
      trace: { count: () => {} },
    },
    run: { id: 'run-adj-post-timeout', scopeRevision: 1 },
    assignmentId: 'asg-adj-post-timeout',
    grant,
    secrets: [],
    metrics: { terminationReason: 'timed_out', probesSent: 0 }, // Phase 1 ended at its wall
    recordedExchanges: [],
    exchangeMeta: new Map(),
    disposableObjects: UNTRACKED_DISPOSABLE_OBJECTS,
    principalTiers: new Map(),
    deadlineMs: Date.now() - 1, // Phase 1's wall already passed
    breaker: new OriginBudgetBreaker(resolveHostTimeoutConfig()),
    factLog,
  } as unknown as V9EgressCtx
  const seam = {
    hostRuntime: liveHostRuntime,
    storage: { event: () => {}, run: (id: string) => ({ id, approvedPersonaIds: [] }) },
    v9Transport: createV9BrokerTransport(egress),
    v9AdjudicatorTransportOf: (deadline, signal) =>
      createV9BrokerTransport({
        ...egress,
        host: { ...egress.host, signal },
        metrics: { ...egress.metrics, probesSent: 0, terminationReason: 'completed' },
        deadlineMs: deadline,
      }),
    allowedOrigins: [origin],
    swarmRuntime: { persistSwarmLead: () => {}, factLog, personas: new Map() },
  } as Partial<V9Option7ExecutionSeam> as V9Option7ExecutionSeam
  const adjudicator = createPostWorkerAdjudicator({
    seam,
    runId: 'run-adj-post-timeout',
    allowedOrigins: [origin],
    personas: [],
  })
  assert.equal(adjudicator.kind, 'live')
  if (adjudicator.kind !== 'live') throw new Error('unreachable')
  return { egress, factLog, budget, adjudicator }
}

async function explore(f: Fixture, script: string, passDeadlineMs: number): Promise<string[]> {
  const res = await f.adjudicator.explore({
    script,
    args: null,
    leadId: 'lead-1',
    signal: new AbortController().signal,
    timeoutMs: 3_000,
    passDeadlineMs,
    passSignal: livePhase2Signal(),
  })
  assert.equal(res.kind, 'ran')
  if (res.kind !== 'ran') throw new Error('unreachable')
  return [...res.outcome.consoleLines]
}

const TRY_GET = (method: string): string =>
  "try { const r = await kovo.http('anonymous', '/api/status', { method: '" +
  method +
  "' }); console.log('status', r.status) } catch (e) { console.log('code', e.reasonCode) }"

describe('post-worker adjudicator egress after Phase 1 timed out', () => {
  test('Phase 1 egress is latched timed_out and refuses with the typed run_duration_limit code', async () => {
    const f = phase1TimedOut()
    hits.length = 0
    const phase1 = createV9BrokerTransport(f.egress)
    const err: unknown = await phase1({
      round: { kind: 'no_round', reason: 'test' },
      hopCustody: 'isolated_prove',
      origin,
      method: 'GET',
      path: '/api/status',
      headers: {},
    }).then(
      () => null,
      (e: unknown) => e,
    )
    assert.equal(f.egress.metrics.terminationReason, 'timed_out')
    assert.equal(transportReasonCodeOf(err), 'run_duration_limit')
    assert.deepEqual(hits, [], 'the expired Phase 1 egress never reaches the wire')
    f.adjudicator.dispose()
  })

  test('a read-only GET reaches the target (200) and is recorded; a POST fails closed before the wire', async () => {
    const f = phase1TimedOut()
    hits.length = 0
    const passDeadlineMs = Date.now() + 30_000
    const got = await explore(f, TRY_GET('GET'), passDeadlineMs)
    assert.deepEqual(got, ['status 200'])
    assert.deepEqual(hits, [{ method: 'GET', path: '/api/status' }])
    assert.equal(f.egress.recordedExchanges.length, 1, 'the exchange is recorded on the run plane')
    assert.equal(f.egress.recordedExchanges[0]?.status, 200)
    assert.equal(f.egress.metrics.terminationReason, 'timed_out', "Phase 1's latch is untouched")

    hits.length = 0
    const posted = await explore(f, TRY_GET('POST'), passDeadlineMs)
    assert.deepEqual(posted, ['code ADJUDICATOR_READ_ONLY'])
    assert.deepEqual(hits, [], 'the target never saw the mutating request')
    assert.equal(f.egress.recordedExchanges.length, 1)
    f.adjudicator.dispose()
  })

  test('past the Tier 2 pass deadline the hop surfaces run_duration_limit (never transport_error)', async () => {
    const f = phase1TimedOut()
    hits.length = 0
    const got = await explore(f, TRY_GET('GET'), Date.now() - 1)
    assert.deepEqual(got, ['code run_duration_limit'])
    assert.deepEqual(hits, [])
    assert.equal(f.egress.recordedExchanges.length, 0)
    f.adjudicator.dispose()
  })

  test('an exhausted run budget still binds the adjudicator egress (run_budget_limit)', async () => {
    const f = phase1TimedOut()
    hits.length = 0
    f.budget.exceeded = true
    const got = await explore(f, TRY_GET('GET'), Date.now() + 30_000)
    assert.deepEqual(got, ['code run_budget_limit'])
    assert.deepEqual(hits, [])
    f.adjudicator.dispose()
  })
})
