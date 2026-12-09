/**
 * W0-S4 Rung-1 (<3s, in-process fake transport): route-scoped 429 isolation, >= 2-template origin escalation,
 * self-induced exclusive-holder 429 attribution (no global RPS cliff), half-open tarpit recovery
 * (30s -> 60s -> 120s), and the invariant that a long intentional delay (timing dose) never quarantines an origin.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  type BrokerLoadEvent,
  BrokerCircuitOpen,
  BrokerThrottled,
  type Grant,
  RequestBroker,
} from '../src/server/boundary/transport/broker.ts'
import * as transportBreaker from '../src/server/boundary/transport/origin-budget-breaker.ts'
import { OriginBudgetBreaker } from '../src/server/boundary/transport/origin-budget-breaker.ts'
import * as engineBreaker from '../src/server/engine/host-timeout-breaker.ts'
import { resolveThrottleScope } from '../src/server/target-load-policy.ts'

const ORIGIN = 'https://throttle.example.test'

function grantFor(origin: string): Grant {
  return {
    origin,
    tier: 2,
    allowLocalLab: false,
    canRead: o => o === origin,
    audit: () => undefined,
  }
}

/** Fake wire: paths listed in `limited` answer 429 with the given Retry-After header (omit = none); others 200. */
function makeBroker(limited: Record<string, string | null>, threshold429 = 8) {
  const events: BrokerLoadEvent[] = []
  const hits: string[] = []
  const broker = new RequestBroker({
    resolve: async () => [{ address: '93.184.216.34', family: 4 }],
    transport: async url => {
      hits.push(url.pathname)
      const ra = limited[url.pathname]
      if (ra === undefined)
        return { status: 200, headers: { 'content-type': 'text/plain' }, body: 'ok' }
      await new Promise(resolve => setTimeout(resolve, 5)) // let a synchronized burst all dial before the first 429 lands
      return {
        status: 429,
        headers: { 'content-type': 'text/plain', ...(ra === null ? {} : { 'retry-after': ra }) },
        body: 'slow',
      }
    },
    circuit429Threshold: threshold429,
    onLoadEvent: e => events.push(e),
  })
  const send = (path: string) =>
    broker.executeHttp(
      { origin: ORIGIN, method: 'GET', pathAndQuery: path, runId: 'run-w0s4', timeoutMs: 2_000 },
      grantFor(ORIGIN),
      AbortSignal.timeout(2_500),
    )
  return { broker, events, hits, send }
}

test('resolveThrottleScope: exclusive holder > unknown route > >= 2 templates > single route', () => {
  assert.equal(
    resolveThrottleScope({
      exclusiveHolder: true,
      routeKnown: true,
      distinctThrottledTemplates: 5,
    }),
    'self_induced',
  )
  assert.equal(
    resolveThrottleScope({
      exclusiveHolder: false,
      routeKnown: false,
      distinctThrottledTemplates: 0,
    }),
    'origin',
  )
  assert.equal(
    resolveThrottleScope({
      exclusiveHolder: false,
      routeKnown: true,
      distinctThrottledTemplates: 1,
    }),
    'route',
  )
  assert.equal(
    resolveThrottleScope({
      exclusiveHolder: false,
      routeKnown: true,
      distinctThrottledTemplates: 2,
    }),
    'origin',
  )
})

test('a single throttled route cools down alone; sibling routes and origin RPS are untouched', async () => {
  const { broker, events, hits, send } = makeBroker({ '/limited': '60' })
  assert.equal((await send('/limited')).status, 429)
  const st = broker.getCircuitState(ORIGIN)
  assert.equal(st.adaptiveRps, null, 'single-route 429 must not halve origin adaptiveRps')
  assert.equal(st.retryAfterUntil, null, 'single-route Retry-After must not block the whole origin')
  assert.equal(st.open, false)
  const ev = events.find(e => e.kind === 'broker.target_throttled')
  assert.equal(ev?.routeTemplate, '/limited')
  assert.equal(ev?.retryAfterSec, 60)

  const started = Date.now()
  assert.equal((await send('/other')).status, 200)
  assert.ok(
    Date.now() - started < 500,
    'sibling route must not wait out the throttled route Retry-After',
  )
  await assert.rejects(
    send('/limited'),
    (err: unknown) => err instanceof BrokerThrottled,
    'throttled route defers pre-dial',
  )
  assert.deepEqual(hits, ['/limited', '/other'], 'the cooling route never re-dials the wire')
})

test('>= 2 distinct throttled templates escalate origin-wide: RPS halves and the 429 origin breaker trips', async () => {
  const { broker, events, send } = makeBroker({ '/a': '0', '/b': '0' }, 3)
  assert.equal((await send('/a')).status, 429)
  assert.equal(broker.getCircuitState(ORIGIN).adaptiveRps, null)
  assert.equal((await send('/b')).status, 429)
  assert.equal(
    broker.getCircuitState(ORIGIN).adaptiveRps,
    5,
    'escalation halves configured RPS (10 -> 5)',
  )
  const escalated = events.filter(e => e.kind === 'broker.target_throttled').at(-1)
  assert.equal(
    escalated?.routeTemplate,
    undefined,
    'origin-scoped throttle event carries no route template',
  )
  await assert.rejects(
    send('/a'),
    (err: unknown) => err instanceof BrokerCircuitOpen && !(err instanceof BrokerThrottled),
  )
  assert.equal(broker.isCircuitOpen(ORIGIN), true)
  assert.ok(events.some(e => e.kind === 'broker.origin_breaker_open' && e.status === 429))
})

test('a repeated 429 on ONE route never escalates origin-wide, it backs off that route only', async () => {
  const { broker, send } = makeBroker({ '/a': '0' }, 2)
  for (let i = 0; i < 4; i += 1) assert.equal((await send('/a')).status, 429)
  const st = broker.getCircuitState(ORIGIN)
  assert.equal(st.open, false, 'single-route 429 storm never opens the origin breaker')
  assert.equal(st.adaptiveRps, null)
  assert.equal(st.errors429, 4, 'route 429s stay visible in origin telemetry')
})

test('self-induced exclusive-holder 429 honors Retry-After on that route without a global RPS cliff', async () => {
  const { broker, events, send } = makeBroker({ '/burst': '60', '/x': '0' }, 2)
  const burstReq = {
    origin: ORIGIN,
    method: 'GET' as const,
    pathAndQuery: '/burst',
    runId: 'run-w0s4',
    timeoutMs: 2_000,
  }
  const burst = await broker.executeBatch(
    [burstReq, burstReq],
    grantFor(ORIGIN),
    AbortSignal.timeout(2_500),
  )
  assert.deepEqual(
    burst.map(r => r.status),
    [429, 429],
  )
  const st = broker.getCircuitState(ORIGIN)
  assert.equal(
    st.adaptiveRps,
    null,
    'exclusive-holder 429 must not halve the shared origin adaptiveRps',
  )
  assert.equal(st.errors429, 0, 'self-induced 429 never feeds the origin 429 window')
  assert.match(
    events.find(e => e.kind === 'broker.target_throttled')?.reason ?? '',
    /exclusive burst holder/,
  )
  assert.equal((await send('/other')).status, 200, 'unrelated routes keep flowing')
  await assert.rejects(
    send('/burst'),
    (err: unknown) => err instanceof BrokerThrottled,
    'Retry-After honored on that route',
  )
  assert.equal((await send('/x')).status, 429)
  assert.equal(
    broker.getCircuitState(ORIGIN).adaptiveRps,
    null,
    'the self-induced template never counts toward escalation',
  )
})

test('tarpit quarantine recovers via half-open cooldown 30s -> 60s -> 120s, and a probe completion heals it', () => {
  let now = 1_000_000
  const b = new OriginBudgetBreaker({ tarpitConsecutiveTimeouts: 2, now: () => now })
  const o = 'https://slow.example.test'
  b.recordTimeout(o)
  assert.equal(b.recordTimeout(o).newlyQuarantined, true)
  for (const cooldownMs of [30_000, 60_000, 120_000]) {
    assert.deepEqual(b.tryAcquireWirePermit(o), {
      ok: false,
      reason: 'origin_quarantined',
      firstDenial: false,
    })
    now += cooldownMs - 1
    assert.equal(b.isQuarantined(o), true, `still cooling at ${cooldownMs - 1}ms`)
    now += 1
    assert.equal(b.tryAcquireWirePermit(o).ok, true, `one half-open probe after ${cooldownMs}ms`)
    assert.equal(
      b.tryAcquireWirePermit(o).ok,
      false,
      'concurrent dials fail fast while the probe is in flight',
    )
    if (cooldownMs < 120_000)
      assert.equal(b.recordTimeout(o).newlyQuarantined, true, 'probe timeout re-trips')
  }
  now += 10
  b.recordLatency(o, 5)
  assert.equal(b.isQuarantined(o), false, 'probe completion closes the quarantine')
  assert.equal(b.tryAcquireWirePermit(o).ok, true)
  assert.ok((b.snapshot()[0]?.remaining ?? 0) > 0, 'recovery never zeroes the wire budget')
})

test('a 30s intentional delay (timing dose) never trips the 15s latency EWMA into a quarantine', () => {
  let now = 5_000_000
  const b = new OriginBudgetBreaker({ now: () => now })
  const o = 'https://dose.example.test'
  for (let i = 0; i < 6; i += 1) {
    assert.equal(b.tryAcquireWirePermit(o).ok, true)
    now += 30_000
    assert.equal(b.recordLatency(o, 30_000).newlyQuarantined, false)
  }
  const [snap] = b.snapshot()
  assert.equal(snap?.quarantined, false)
  assert.equal(snap?.consecutiveTimeouts, 0)
  assert.equal(snap?.slow, true, 'EWMA is telemetry only')
})

test('host-breaker URL/outcome classifiers are one implementation, re-exported by the engine module', () => {
  assert.equal(engineBreaker.normalizeBreakerOrigin, transportBreaker.normalizeBreakerOrigin)
  assert.equal(engineBreaker.isTimeoutError, transportBreaker.isTimeoutError)
  assert.equal(engineBreaker.isThrottleError, transportBreaker.isThrottleError)
  assert.equal(
    transportBreaker.normalizeBreakerOrigin('HTTPS://A.Example.test:443/x?y'),
    'https://a.example.test',
  )
  assert.equal(transportBreaker.isThrottleError(new BrokerThrottled(ORIGIN, 1_000, 't')), true)
  assert.equal(
    transportBreaker.isTimeoutError(new BrokerThrottled(ORIGIN, 1_000, 'timeout')),
    false,
  )
  assert.equal(
    transportBreaker.isTimeoutError({ name: 'Error', cause: { code: 'UND_ERR_HEADERS_TIMEOUT' } }),
    true,
  )
})
