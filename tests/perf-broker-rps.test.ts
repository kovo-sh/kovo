import assert from 'node:assert/strict'
import test from 'node:test'
import { defaultMaxRpsPerOrigin, maxRpsPerOriginCeiling } from '../src/domain.ts'
import {
  BrokerCircuitOpen,
  LOOPBACK_ORIGIN_MAX_IN_FLIGHT,
  LOOPBACK_ORIGIN_MAX_RPS_CAP,
} from '../src/server/boundary/transport/broker.ts'
import type { Grant, Transport } from '../src/server/boundary/transport/broker.ts'
import {
  resolveBrokerPerOriginConcurrencyCap,
  resolveBrokerPerOriginRpsCap,
} from '../src/server/target-load-policy.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

function makeExternalGrant(origins: readonly string[], opts: Partial<Grant> = {}): Grant {
  const allowed = new Set(origins)
  return {
    origin: origins[0],
    tier: 1,
    allowLocalLab: false,
    canRead: o => allowed.has(o),
    audit: () => undefined,
    ...opts,
  }
}

test('default RPS and concurrency constants are raised safely while keeping ceilings and 429 backoff intact', async () => {
  assert.equal(defaultMaxRpsPerOrigin, 10)
  assert.equal(maxRpsPerOriginCeiling, 200)
  assert.equal(LOOPBACK_ORIGIN_MAX_IN_FLIGHT, 24)
  assert.equal(LOOPBACK_ORIGIN_MAX_RPS_CAP, 200)
  assert.equal(resolveBrokerPerOriginConcurrencyCap({}), 24)
  assert.equal(resolveBrokerPerOriginRpsCap(50), 50)

  // One origin gets 24 concurrent in-flight requests, and strictly no more.
  let active = 0
  let peak = 0
  const origin = 'https://concurrency.example.test'
  const transport: Transport = async () => {
    active += 1
    if (active > peak) peak = active
    await new Promise(resolve => setTimeout(resolve, 60))
    active -= 1
    return { status: 200, headers: { 'content-type': 'text/plain' }, body: 'ok' }
  }
  const broker = new SealedRunBroker({
    resolve: async () => [{ address: '93.184.216.34', family: 4 }],
    transport,
  })
  const grant = makeExternalGrant([origin], { maxRpsPerOrigin: 200 })
  await Promise.all(
    Array.from({ length: 40 }, (_, i) =>
      broker.executeHttp({
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin, method: 'GET', pathAndQuery: `/slot/${i}` }, grant, AbortSignal.timeout(5_000)),
    ),
  )
  assert.equal(peak, 24, `expected the origin's peak in-flight to be 24, got ${peak}`)

  // Verify 429 adaptive RPS halving still backs down smoothly (10 -> 5 -> 2) once throttling escalates origin-wide:
  // the first single-route 429 cools only `/a`; >= 2 distinct throttled templates escalate (W0-S4 route-scoped 429).
  let rateLimitedCalls = 0
  const rlOrigin = 'https://ratelimit.example.test'
  const rlBroker = new SealedRunBroker({
    resolve: async () => [{ address: '93.184.216.34', family: 4 }],
    transport: async () => {
      rateLimitedCalls += 1
      return { status: 429, headers: { 'content-type': 'text/plain' }, body: 'slow down' }
    },
    circuit429Threshold: 10,
  })
  const rlGrant = makeExternalGrant([rlOrigin])
  await rlBroker.executeHttp({
    hopCustody: 'host_choreography',
    egress: { plane: 'script_http', roundId: null },
    origin: rlOrigin, method: 'GET', pathAndQuery: '/a' }, rlGrant, AbortSignal.timeout(5_000))
  assert.equal(rlBroker.getCircuitState(rlOrigin).adaptiveRps, null, 'a single throttled route never halves origin RPS')
  await rlBroker.executeHttp({
    hopCustody: 'host_choreography',
    egress: { plane: 'script_http', roundId: null },
    origin: rlOrigin, method: 'GET', pathAndQuery: '/b' }, rlGrant, AbortSignal.timeout(5_000))
  assert.equal(rlBroker.getCircuitState(rlOrigin).adaptiveRps, 5)
  await rlBroker.executeHttp({
    hopCustody: 'host_choreography',
    egress: { plane: 'script_http', roundId: null },
    origin: rlOrigin, method: 'GET', pathAndQuery: '/c' }, rlGrant, AbortSignal.timeout(5_000))
  assert.equal(rlBroker.getCircuitState(rlOrigin).adaptiveRps, 2)
  assert.equal(rateLimitedCalls, 3)
})

test('per-request AbortSignal.timeout trips origin circuit when run signal is active, while run-level abort does not', async () => {
  const origin = 'https://timeout.example.test'
  let transportCalls = 0
  const auditEvents: Array<{ action: string; origin: string }> = []
  const hangingTransport: Transport = async (_url, _addr, signal) => {
    transportCalls += 1
    await new Promise<never>((_resolve, reject) => {
      if (signal.aborted) return reject(signal.reason)
      signal.addEventListener('abort', () => reject(signal.reason), { once: true })
    })
    throw new Error('unreachable')
  }

  const broker = new SealedRunBroker({
    resolve: async () => [{ address: '93.184.216.34', family: 4 }],
    transport: hangingTransport,
    circuit5xxThreshold: 3,
    circuitWindowMs: 30_000,
  })
  const grant = makeExternalGrant([origin], {
    maxRpsPerOrigin: 10,
    audit: (action, o) => { auditEvents.push({ action, origin: o }) },
  })

  // 1. Run-level signal abort MUST NOT increment transport failures or trip the circuit.
  const runAbort = new AbortController()
  const abortedPromises = Array.from({ length: 3 }, (_, i) =>
    broker.executeHttp(
      { hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null },
        origin, method: 'GET', pathAndQuery: `/cancel/${i}`, timeoutMs: 10_000 },
      grant,
      runAbort.signal,
    ),
  )
  setTimeout(() => runAbort.abort(new Error('run cancelled by operator')), 50)
  const abortedResults = await Promise.allSettled(abortedPromises)
  assert.equal(abortedResults.every(r => r.status === 'rejected'), true)
  assert.equal(broker.getCircuitState(origin).failures5xx, 0, 'run-level abort must not record transport failures')
  assert.equal(broker.isCircuitOpen(origin), false, 'run-level abort must not open circuit')
  assert.equal(auditEvents.some(e => e.action === 'circuit_open'), false)

  // 2. Per-request timeouts (run signal NOT aborted) MUST increment transport failures and open the circuit.
  const runActive = new AbortController()
  const callsBeforeTimeouts = transportCalls
  const timeoutPromises = Array.from({ length: 3 }, (_, i) =>
    broker.executeHttp(
      { hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null },
        origin, method: 'GET', pathAndQuery: `/hang/${i}`, timeoutMs: 1_000 },
      grant,
      runActive.signal,
    ),
  )
  const timeoutResults = await Promise.allSettled(timeoutPromises)
  assert.equal(timeoutResults.every(r => r.status === 'rejected'), true)
  assert.equal(runActive.signal.aborted, false)
  assert.equal(transportCalls - callsBeforeTimeouts, 3)
  assert.equal(
    timeoutResults.some(r => r.status === 'rejected' && r.reason instanceof BrokerCircuitOpen),
    true,
    '3rd per-request timeout should throw BrokerCircuitOpen',
  )
  assert.equal(broker.isCircuitOpen(origin), true, 'origin circuit must open after threshold per-request timeouts')
  assert.equal(auditEvents.some(e => e.action === 'circuit_open' && e.origin === origin), true)

  // 3. Subsequent request fails fast without hitting transport.
  const callsWhenOpen = transportCalls
  await assert.rejects(
    broker.executeHttp({
      hopCustody: 'host_choreography',
      egress: { plane: 'script_http', roundId: null },
      origin, method: 'GET', pathAndQuery: '/after-open', timeoutMs: 1_000 }, grant, runActive.signal),
    err => err instanceof BrokerCircuitOpen,
  )
  assert.equal(transportCalls, callsWhenOpen, 'open circuit must fail fast before transport')
})

test('Cloudflare/origin-down 520-526 responses across distinct path templates open the origin-wide circuit breaker', async () => {
  // 1. Repeated HTTP 525 (SSL Handshake Failed) across 5 distinct path templates opens origin-wide circuit.
  const origin525 = 'https://tls-broken.example.test'
  let calls525 = 0
  const broker525 = new SealedRunBroker({
    resolve: async () => [{ address: '93.184.216.34', family: 4 }],
    transport: async () => {
      calls525 += 1
      return { status: 525, headers: { 'content-type': 'text/html' }, body: 'SSL Handshake Failed' }
    },
    circuit5xxThreshold: 5,
    circuitWindowMs: 30_000,
  })
  const grant525 = makeExternalGrant([origin525], { maxRpsPerOrigin: 20 })
  const distinctPaths = ['/', '/robots.txt', '/sitemap.xml', '/api/status', '/login']
  for (let i = 0; i < 4; i += 1) {
    const res = await broker525.executeHttp(
      { hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null },
        origin: origin525, method: 'GET', pathAndQuery: distinctPaths[i] },
      grant525,
      AbortSignal.timeout(5_000),
    )
    assert.equal(res.status, 525)
    assert.equal(broker525.isCircuitOpen(origin525), false)
  }
  await assert.rejects(
    broker525.executeHttp(
      { hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null },
        origin: origin525, method: 'GET', pathAndQuery: distinctPaths[4] },
      grant525,
      AbortSignal.timeout(5_000),
    ),
    err => err instanceof BrokerCircuitOpen,
  )
  assert.equal(broker525.isCircuitOpen(origin525), true)
  assert.equal(calls525, 5)
  // Yet another distinct path fails fast without touching transport.
  await assert.rejects(
    broker525.executeHttp(
      { hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null },
        origin: origin525, method: 'GET', pathAndQuery: '/pricing' },
      grant525,
      AbortSignal.timeout(5_000),
    ),
    err => err instanceof BrokerCircuitOpen,
  )
  assert.equal(calls525, 5)

  // 2. Mixed 521/522/524/520/526 across distinct paths also trip the origin-wide circuit,
  // while ordinary HTTP 500 across distinct paths remains route-scoped.
  const originMixed = 'https://cf-down.example.test'
  const statuses = [521, 522, 524, 526]
  let idx = 0
  const brokerMixed = new SealedRunBroker({
    resolve: async () => [{ address: '93.184.216.34', family: 4 }],
    transport: async () => ({
      status: statuses[Math.min(idx++, statuses.length - 1)],
      headers: { 'content-type': 'text/plain' },
      body: 'edge origin error',
    }),
    circuit5xxThreshold: 4,
    circuitWindowMs: 30_000,
  })
  const grantMixed = makeExternalGrant([originMixed], { maxRpsPerOrigin: 20 })
  for (let i = 0; i < 3; i += 1) {
    await brokerMixed.executeHttp(
      { hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null },
        origin: originMixed, method: 'GET', pathAndQuery: `/distinct-${i}` },
      grantMixed,
      AbortSignal.timeout(5_000),
    )
  }
  await assert.rejects(
    brokerMixed.executeHttp(
      { hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null },
        origin: originMixed, method: 'GET', pathAndQuery: '/distinct-3' },
      grantMixed,
      AbortSignal.timeout(5_000),
    ),
    err => err instanceof BrokerCircuitOpen,
  )
  assert.equal(brokerMixed.isCircuitOpen(originMixed), true)

  const origin500 = 'https://app-error.example.test'
  const broker500 = new SealedRunBroker({
    resolve: async () => [{ address: '93.184.216.34', family: 4 }],
    transport: async () => ({ status: 500, headers: { 'content-type': 'text/plain' }, body: 'boom' }),
    circuit5xxThreshold: 4,
  })
  const grant500 = makeExternalGrant([origin500], { maxRpsPerOrigin: 20 })
  for (let i = 0; i < 4; i += 1) {
    const res = await broker500.executeHttp(
      { hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null },
        origin: origin500, method: 'GET', pathAndQuery: `/route-${i}` },
      grant500,
      AbortSignal.timeout(5_000),
    )
    assert.equal(res.status, 500)
  }
  assert.equal(broker500.isCircuitOpen(origin500), false, 'ordinary 500 across distinct paths stays route-scoped')
})

test('each origin is paced by its own bucket, siblings of one domain included', async () => {
  const originA = 'https://per-origin-a.example.test'
  const originB = 'https://per-origin-b.example.test'
  const broker = new SealedRunBroker({
    resolve: async () => [{ address: '93.184.216.34', family: 4 }],
    transport: async () => ({ status: 200, headers: { 'content-type': 'text/plain' }, body: 'ok' }),
  })
  const grant = makeExternalGrant([originA, originB], { maxRpsPerOrigin: 3 })

  // 7 requests to originA at 3 req/s (burst 3) must pace >= ~1.0s (4 / 3 = 1.33s),
  // while 3 requests to sibling originB finish immediately on originB's own bucket.
  const startA = Date.now()
  const promiseA = Promise.all(
    Array.from({ length: 7 }, (_, i) =>
      broker.executeHttp({
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin: originA, method: 'GET', pathAndQuery: `/a/${i}` }, grant, AbortSignal.timeout(8_000)),
    ),
  )
  const startB = Date.now()
  await Promise.all(
    Array.from({ length: 3 }, (_, i) =>
      broker.executeHttp({
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin: originB, method: 'GET', pathAndQuery: `/b/${i}` }, grant, AbortSignal.timeout(5_000)),
    ),
  )
  const elapsedB = Date.now() - startB
  await promiseA
  const elapsedA = Date.now() - startA

  checkPerfBudget({
    file: import.meta.filename,
    name: 'sibling-origin-bucket',
    ms: elapsedB,
    budgetMs: 500,
  })
  assert.ok(elapsedA >= 1_000, `originA per-origin cap (3 req/s) must still pace 7 requests >= 1000ms, got ${elapsedA}ms`)
})
