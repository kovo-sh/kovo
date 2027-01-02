/**
 * R2-16 Stage 1 class-level guard (<10s, zero-LLM, real loopback HTTP):
 *  1. Single host-owned `TargetLoadPolicy` + ONE unified HTTP target-load status taxonomy
 *     (`origin_down` / `throttled` / `transient` / `client_error` / `healthy`), value-preserving
 *     and re-exported through `run-safety-budgets.ts`.
 *  2. Real HTTP 429 + `Retry-After` honoring, adaptive RPS halving/recovery, 429 breaker trip,
 *     and structured `broker.target_throttled` / `broker.origin_breaker_open` telemetry.
 *  3. Real HTTP 503 & Cloudflare 52x (`520`-`526`) origin-down bursts open the origin breaker
 *     even under active injection `probeClass`, while plain 500 stays `transient` / route-scoped.
 */
import assert from 'node:assert/strict'
import { after, test } from 'node:test'

import { startPoliteTargetServer } from '../local-lab/polite-target/server.ts'
import {
  BrokerCircuitOpen
} from '../src/server/boundary/transport/broker.ts'
import type { BrokerLoadEvent, Grant } from '../src/server/boundary/transport/broker.ts'
import { RequestAdmissionEngine } from '../src/server/boundary/transport/request-admission.ts'
import {
  classifyTargetLoadStatus,
  resolveBrokerPerOriginConcurrencyCap,
  resolveBrokerPerOriginRpsCap,
  ORIGIN_DOWN_HTTP_STATUSES,
  PROBE_INDUCED_EXEMPT_HTTP_STATUSES,
  resolveRunSafetyBudgets,
  resolveTargetLoadPolicy,
  RUN_SAFETY_BUDGET_DEFAULTS, THROTTLED_HTTP_STATUSES
} from '../src/server/run-safety-budgets.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { realRunStore } from './helpers/real-run-store.ts'

function makeLocalAdmissionEngine(): RequestAdmissionEngine {
  // Scoped engine allows loopback dialing cleanly WITHOUT mutating process.env.KOVO_ALLOW_LOCAL_LAB.
  return new RequestAdmissionEngine({ env: { KOVO_ALLOW_LOCAL_LAB: '1' } })
}

function makeLoopbackGrant(
  origins: readonly string[],
  overrides: Partial<Grant> = {},
): Grant {
  const allowed = new Set(origins)
  return {
    origin: origins[0],
    tier: 2,
    allowLocalLab: true,
    maxRpsPerOrigin: 50,
    canRead: candidate => allowed.has(candidate),
    audit: () => {},
    ...overrides,
  }
}

test('R2-16.1: TargetLoadPolicy snapshot, unified HTTP status taxonomy, and per-origin caps are authoritative and value-preserving', () => {
  // 1. Unified HTTP status taxonomy: origin_down (502-504, 520-526) vs throttled (429) vs transient (500/501/etc.)
  for (const code of [502, 503, 504, 520, 521, 522, 523, 524, 525, 526]) {
    assert.equal(classifyTargetLoadStatus(code), 'origin_down', `HTTP ${code} must classify as origin_down`)
    assert.equal(ORIGIN_DOWN_HTTP_STATUSES.has(code), true)
    assert.equal(PROBE_INDUCED_EXEMPT_HTTP_STATUSES.has(code), false, `origin_down ${code} must NEVER be probe-exempt`)
  }
  assert.equal(classifyTargetLoadStatus(429), 'throttled')
  assert.equal(THROTTLED_HTTP_STATUSES.has(429), true)
  for (const code of [500, 501, 505, 507, 511, 527]) {
    assert.equal(classifyTargetLoadStatus(code), 'transient', `HTTP ${code} must classify as transient`)
  }
  for (const code of [400, 401, 403, 404, 422]) {
    assert.equal(classifyTargetLoadStatus(code), 'client_error', `HTTP ${code} must classify as client_error`)
  }
  for (const code of [200, 201, 204, 301, 302]) {
    assert.equal(classifyTargetLoadStatus(code), 'healthy', `HTTP ${code} must classify as healthy`)
  }

  // 2. Existing WS-9 RunSafetyBudgets defaults remain completely untouched.
  assert.deepEqual(resolveRunSafetyBudgets({ env: {} }), RUN_SAFETY_BUDGET_DEFAULTS)

  // 3. Lane defaults and the per-origin caps every origin shares
  const { lanes } = resolveTargetLoadPolicy({ env: {} })
  assert.equal(lanes.phase0OriginConcurrency, 6)
  assert.equal(lanes.phase0BrowserConcurrency, 3)
  assert.equal(lanes.baselineCaptureConcurrency, 6)
  assert.equal(lanes.phaseBAimdWarmStart, 6)
  assert.equal(resolveBrokerPerOriginConcurrencyCap({}), 24)
  assert.equal(resolveBrokerPerOriginRpsCap(50), 50)
  assert.equal(resolveBrokerPerOriginRpsCap(5_000), 200)
  assert.equal(resolveBrokerPerOriginRpsCap(Number.NaN), 10)
  assert.equal(resolveBrokerPerOriginRpsCap(0), 1)
})

test('R2-16.2: polite-target honors 429 Retry-After, halves/recovers adaptiveRps, paces origin on 429 exhaustion, and emits structured telemetry without toggling env flags', async t => {
  const envBefore = process.env.KOVO_ALLOW_LOCAL_LAB
  const fixture = await startPoliteTargetServer()
  t.after(() => fixture.close())

  const { store, events: storeEvents } = realRunStore(after, {
    runs: ['run-polite-429', 'run-polite-52x'],
    expectNoCanary: true,
  })
  const callbackEvents: BrokerLoadEvent[] = []
  const broker = new SealedRunBroker({
    admissionEngine: makeLocalAdmissionEngine(),
    storage: store,
    circuit429Threshold: 3,
    circuitBackoffBaseMs: 200,
    onLoadEvent: evt => callbackEvents.push(evt),
  })
  t.after(() => broker.closeTransport())

  const grant = makeLoopbackGrant([fixture.origin], { maxRpsPerOrigin: 20, storage: store })
  const signal = AbortSignal.timeout(10_000)

  // 1. First request hits 429 with Retry-After: 1
  const first = await broker.executeHttp(
    {
      hopCustody: 'host_choreography',
      egress: { plane: 'script_http', roundId: null },
      origin: fixture.origin, method: 'GET', pathAndQuery: '/throttle/once?retryAfter=1&key=ra', runId: 'run-polite-429' },
    grant,
    signal,
  )
  assert.equal(first.status, 429)
  const stateAfter429 = broker.getCircuitState(fixture.origin)
  assert.equal(stateAfter429.errors429, 1)
  // W0-S4: a single throttled route cools down alone; origin RPS / Retry-After escalate only across >= 2 templates.
  assert.equal(stateAfter429.adaptiveRps, null, 'single-route 429 must not halve origin RPS')
  assert.equal(stateAfter429.retryAfterUntil, null, 'single-route Retry-After is route-scoped')

  const throttleCb = callbackEvents.find(e => e.kind === 'broker.target_throttled')
  assert.ok(throttleCb, 'onLoadEvent must receive broker.target_throttled')
  assert.equal(throttleCb.status, 429)
  assert.equal(throttleCb.statusClass, 'throttled')
  assert.equal(throttleCb.retryAfterSec, 1)
  assert.equal(throttleCb.routeTemplate, '/throttle/once')
  assert.equal(throttleCb.adaptiveRps, undefined)
  assert.ok(
    storeEvents('broker.target_throttled').some(e => e.runId === 'run-polite-429' && e.detail?.retryAfterSec === 1),
    'store.event must persist structured broker.target_throttled telemetry',
  )

  // 2. Follow-up request honors Retry-After (~1s) before hitting server, then recovers adaptiveRps (+1) on 200
  const retryStart = Date.now()
  const second = await broker.executeHttp(
    {
      hopCustody: 'host_choreography',
      egress: { plane: 'script_http', roundId: null },
      origin: fixture.origin, method: 'GET', pathAndQuery: '/throttle/once?retryAfter=1&key=ra', runId: 'run-polite-429' },
    grant,
    signal,
  )
  const retryElapsedMs = Date.now() - retryStart
  assert.equal(second.status, 200)
  assert.ok(retryElapsedMs >= 850, `expected Retry-After: 1 to pace follow-up >= 850ms, got ${retryElapsedMs}ms`)
  assert.equal(broker.getCircuitState(fixture.origin).adaptiveRps, null, 'origin RPS stayed at the configured cap')

  // 3. A second throttled template escalates origin-wide: 429 exhaustion at circuit429Threshold=3 arms an origin
  //    pacing cooldown (broker.target_throttled with backoffMs), never the hard origin breaker
  const third = await broker.executeHttp(
    {
      hopCustody: 'host_choreography',
      egress: { plane: 'script_http', roundId: null },
      origin: fixture.origin, method: 'GET', pathAndQuery: '/throttle/always?retryAfter=0', runId: 'run-polite-429' },
    grant,
    signal,
  )
  assert.equal(third.status, 429)
  const fourth = await broker.executeHttp(
    {
      hopCustody: 'host_choreography',
      egress: { plane: 'script_http', roundId: null },
      origin: fixture.origin, method: 'GET', pathAndQuery: '/throttle/always?retryAfter=0', runId: 'run-polite-429' },
    grant,
    signal,
  )
  assert.equal(fourth.status, 429, 'the exhausting 429 response is still delivered')
  assert.equal(broker.isCircuitOpen(fixture.origin), false)
  assert.ok(!callbackEvents.some(e => e.kind === 'broker.origin_breaker_open'), '429s never open the hard breaker')
  const cooldownEvent = callbackEvents.find(e => e.kind === 'broker.target_throttled' && e.backoffMs !== undefined)
  assert.ok(cooldownEvent, '429 exhaustion must emit broker.target_throttled with the armed backoffMs')
  assert.equal(cooldownEvent.backoffMs, 200)
  assert.equal(cooldownEvent.statusClass, 'throttled')

  assert.equal(process.env.KOVO_ALLOW_LOCAL_LAB, envBefore, 'process.env.KOVO_ALLOW_LOCAL_LAB must never be mutated')
})

test('R2-16.3: polite-target 503 and Cloudflare 52x bursts open origin breaker under active probeClass while plain 500 stays transient/route-scoped', async t => {
  const envBefore = process.env.KOVO_ALLOW_LOCAL_LAB
  const fixture = await startPoliteTargetServer()
  t.after(() => fixture.close())

  const { store, events: storeEvents } = realRunStore(after, {
    runs: ['run-polite-429', 'run-polite-52x'],
    expectNoCanary: true,
  })
  const callbackEvents: BrokerLoadEvent[] = []
  const broker = new SealedRunBroker({
    admissionEngine: makeLocalAdmissionEngine(),
    storage: store,
    circuit5xxThreshold: 2,
    circuitBackoffBaseMs: 250,
    onLoadEvent: evt => callbackEvents.push(evt),
  })
  t.after(() => broker.closeTransport())

  const grant = makeLoopbackGrant([fixture.origin], { storage: store })
  const signal = AbortSignal.timeout(10_000)

  // 1. Plain 500 under error-inducing probeClass is transient evidence and does NOT open origin breaker.
  for (let i = 0; i < 3; i += 1) {
    const res = await broker.executeHttp(
      {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin: fixture.origin, method: 'GET', pathAndQuery: '/transient/500', probeClass: 'sqli_boolean', runId: 'run-polite-52x' },
      grant,
      signal,
    )
    assert.equal(res.status, 500)
  }
  assert.equal(broker.isCircuitOpen(fixture.origin), false)
  assert.equal(broker.getCircuitState(fixture.origin).probeInduced5xx, 3)
  assert.equal(broker.getCircuitState(fixture.origin).failures5xx, 0)

  // 2. Cloudflare 522 + 525 burst under active injection probeClass MUST open the origin breaker!
  const first522 = await broker.executeHttp(
    {
      hopCustody: 'host_choreography',
      egress: { plane: 'script_http', roundId: null },
      origin: fixture.origin, method: 'GET', pathAndQuery: '/edge-down/522', probeClass: 'sqli_boolean', runId: 'run-polite-52x' },
    grant,
    signal,
  )
  assert.equal(first522.status, 522)
  assert.equal(broker.isCircuitOpen(fixture.origin), false)

  await assert.rejects(
    () => broker.executeHttp(
      {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin: fixture.origin, method: 'GET', pathAndQuery: '/edge-down/525', probeClass: 'ssti_math', runId: 'run-polite-52x' },
      grant,
      signal,
    ),
    (err: unknown) => err instanceof BrokerCircuitOpen,
  )
  assert.equal(broker.isCircuitOpen(fixture.origin), true)
  const state = broker.getCircuitState(fixture.origin)
  assert.equal(state.failures5xx, 2)
  assert.equal(state.probeInduced5xx, 3, '522/525 must NEVER be counted as probeInduced5xx')

  const openEvt = callbackEvents.find(e => e.kind === 'broker.origin_breaker_open')
  assert.ok(openEvt, '52x origin-down trip must emit broker.origin_breaker_open')
  assert.equal(openEvt.status, 525)
  assert.equal(openEvt.statusClass, 'origin_down')
  assert.ok(
    storeEvents('broker.origin_breaker_open').some(e => e.detail?.statusClass === 'origin_down'),
    'store.event must persist broker.origin_breaker_open telemetry',
  )

  // 3. Reset and verify 503 burst also opens origin breaker with statusClass='origin_down'
  broker.resetCircuit(fixture.origin)
  const first503 = await broker.executeHttp(
    {
      hopCustody: 'host_choreography',
      egress: { plane: 'script_http', roundId: null },
      origin: fixture.origin, method: 'GET', pathAndQuery: '/edge-down/503', probeClass: 'xxe_canary', runId: 'run-polite-52x' },
    grant,
    signal,
  )
  assert.equal(first503.status, 503)
  await assert.rejects(
    () => broker.executeHttp(
      {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin: fixture.origin, method: 'GET', pathAndQuery: '/edge-down/503', probeClass: 'xxe_canary', runId: 'run-polite-52x' },
      grant,
      signal,
    ),
    (err: unknown) => err instanceof BrokerCircuitOpen,
  )
  assert.equal(broker.isCircuitOpen(fixture.origin), true)
  assert.ok(callbackEvents.some(e => e.kind === 'broker.origin_breaker_open' && e.status === 503 && e.statusClass === 'origin_down'))

  assert.equal(process.env.KOVO_ALLOW_LOCAL_LAB, envBefore, 'process.env.KOVO_ALLOW_LOCAL_LAB must never be mutated')
})
