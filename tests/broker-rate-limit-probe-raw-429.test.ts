/**
 * Rate-limit probe hops get the target's raw 429 (<5s, real `RequestBroker` + 127.0.0.1 twin, no live targets).
 *
 * A `xff_ratelimit_bypass` / `anti_abuse_parity` proof round measures the target's own limiter: honoring a declared
 * `Retry-After: 20` between its arms would refill the bucket and exhaust the round clock before the varied arm runs.
 * Those rounds send every hop as a broker `rawRateLimitProbe` (prove host `RoundState.retryAfter` -> runtime request ->
 * engine egress shaper -> broker), so the sequence `[200, 200, 429 (Retry-After: 20), 200]` runs back-to-back, while
 * ordinary traffic on the same origin still honors the declared reset (typed `BrokerThrottled` deferral).
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { test, type TestContext } from 'node:test'
import { BrokerThrottled, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { brokerThrottleOf } from '../src/server/boundary/transport/broker-types.ts'
import { toBrokerRequest, type V9EgressCtx } from '../src/server/engine/live-egress.ts'
import {
  retryAfterWireOf,
  roundRetryAfterPolicyOf,
} from '../src/server/verify/coding-prove/prove-rate-limit-probe.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

const PATH = '/fixture-a/search'
const SEQUENCE: ReadonlyArray<{ status: number; headers: Record<string, string> }> = [
  { status: 200, headers: {} },
  { status: 200, headers: {} },
  { status: 429, headers: { 'retry-after': '20' } },
  { status: 200, headers: {} },
]

/** Loopback limiter twin answering {@link SEQUENCE} in order (then 200s). */
async function startLimiterTwin(t: TestContext): Promise<string> {
  let served = 0
  const server = createServer((_req, res) => {
    const step = SEQUENCE[served] ?? { status: 200, headers: {} }
    served += 1
    res.writeHead(step.status, { 'content-type': 'text/plain', ...step.headers })
    res.end(step.status === 429 ? 'slow down' : 'ok')
  })
  t.after(
    () =>
      new Promise<void>(resolve => {
        server.closeAllConnections()
        server.close(() => resolve())
      }),
  )
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`
}

async function harness(t: TestContext, runId: string) {
  const origin = await startLimiterTwin(t)
  const grant = makeLabGrant(origin, { tier: 3 })
  const e = {
    run: { id: runId, scopeRevision: 1 },
    assignmentId: `${runId}-a1`,
    grant,
    secrets: [],
  } as unknown as Pick<V9EgressCtx, 'run' | 'assignmentId' | 'grant' | 'secrets' | 'wireCatalog'>
  const broker = new RequestBroker({ rejectUnauthorized: false })
  const send = (rawRateLimitProbe: boolean) => {
    const { brokerReq } = toBrokerRequest(
      e,
      {
        origin,
        method: 'GET',
        path: PATH,
        headers: {},
        ...(rawRateLimitProbe ? { rawRateLimitProbe: true as const } : {}),
      },
      () => {},
    )
    return broker.executeHttp({ ...brokerReq, timeoutMs: 1_000 }, grant, AbortSignal.timeout(3_000))
  }
  return { send }
}

test('rawRateLimitProbe: [200, 200, 429 (Retry-After: 20), 200] runs back-to-back with the raw 429', async t => {
  const { send } = await harness(t, 'run-raw-429')
  const started = performance.now()
  const statuses: number[] = []
  for (let i = 0; i < SEQUENCE.length; i += 1) statuses.push((await send(true)).status)
  const elapsed = performance.now() - started
  assert.deepEqual(statuses, [200, 200, 429, 200])
  // Behaviour: a honored Retry-After would defer the 4th arm (typed BrokerThrottled), so the statuses above pin it.
  checkPerfBudget({
    file: import.meta.filename,
    name: 'raw-429-probe-arms',
    ms: elapsed,
    budgetMs: 500,
  })
  // The declared reset still binds every NON-probe hop on the origin (the probe never erased it).
  await assert.rejects(send(false), (err: unknown) => {
    assert.ok(err instanceof BrokerThrottled, String(err))
    assert.ok((brokerThrottleOf(err)?.retryAfterMs ?? 0) > 10_000)
    return true
  })
})

test('clean twin: ordinary traffic honors the declared Retry-After after the 429 (typed deferral)', async t => {
  const { send } = await harness(t, 'run-honor-429')
  const statuses: number[] = []
  for (let i = 0; i < 3; i += 1) statuses.push((await send(false)).status)
  assert.deepEqual(statuses, [200, 200, 429])
  const started = performance.now()
  await assert.rejects(send(false), (err: unknown) => {
    assert.ok(err instanceof BrokerThrottled, String(err))
    assert.ok((brokerThrottleOf(err)?.retryAfterMs ?? 0) > 10_000, 'the 20s reset is honored')
    return true
  })
  checkPerfBudget({
    file: import.meta.filename,
    name: 'honor-429-deferral',
    ms: performance.now() - started,
    budgetMs: 500,
  })
})

test('roundRetryAfterPolicyOf: only rate-limit route proof rounds send raw 429 probe hops', () => {
  assert.equal(roundRetryAfterPolicyOf(1, { oracle: 'xff_ratelimit_bypass' }), 'raw_429')
  assert.equal(roundRetryAfterPolicyOf(2, { oracle: 'anti_abuse_parity' }), 'raw_429')
  assert.equal(roundRetryAfterPolicyOf(0, { oracle: 'xff_ratelimit_bypass' }), 'honor', 'explore')
  assert.equal(roundRetryAfterPolicyOf(1, { oracle: 'tenancy_canary' }), 'honor')
  assert.equal(roundRetryAfterPolicyOf(1, { oracle: 'missing_authentication' }), 'honor')
  assert.equal(roundRetryAfterPolicyOf(1, {}), 'honor')
  assert.deepEqual(retryAfterWireOf('raw_429'), { rawRateLimitProbe: true })
  assert.deepEqual(retryAfterWireOf('honor'), {})
})
