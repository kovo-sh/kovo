/**
 * Server-declared rate limits drive broker pacing (<5s, fake clock, no wire):
 *   (a) `parseRateLimitHeaders` reads Retry-After, the `RateLimit` field (`t=` / `reset=`), `RateLimit-Reset` and
 *       `X-RateLimit-Reset` (delta, epoch seconds, epoch ms) and the most restrictive windowed quota policy;
 *   (b) a declared reset is the authoritative origin cooldown — never the doubling backoff on top (no overshoot);
 *   (c) AIMD recovery steps `+1 req/s` once per window (never per response), capped by a declared `quota / window`;
 *   (d) `retryAfterMs` survives from the `BROKER_THROTTLED` deferral into the script-visible prove error.
 */
import { heldBackError } from '../src/server/boundary/transport/broker-errors.ts'
import { unwrapOrThrow } from '../src/server/core/fx/result.ts'
import { liveRuntimeAtWall } from './helpers/virtual-host-runtime.ts'
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  BrokerThrottled,
  type Grant,
  RequestBroker,
} from '../src/server/boundary/transport/broker.ts'
import { parseRateLimitHeaders } from '../src/server/boundary/transport/rate-limit-headers.ts'
import {
  resolveThrottleCooldownMs,
  stepThrottleRecovery,
} from '../src/server/target-load-policy.ts'
import {
  noAnswerError,
  ProveHttpTransportError,
  proveSendFailureOf,
  settlementTransportRejection,
} from '../src/server/verify/coding-prove/prove-transport-error.ts'

const ORIGIN = 'https://ratelimit-headers.example.test'
const NOW = 1_800_000_000_000
const audit: Grant['audit'] = () => undefined

class ClockBroker extends RequestBroker {
  status(status: number, headers?: Record<string, string>): void {
    this.recordStatus(ORIGIN, status, audit, {
      lane: ORIGIN,
      configuredRps: 10,
      ...(headers ? { headers } : {}),
    })
  }
  async slot(admissionBudgetMs: number): Promise<() => void> {
    const signal = AbortSignal.timeout(2_000)
    const slot = await this.acquireSlot(ORIGIN, 10, signal, false, undefined, undefined, {
      admissionBudgetMs,
    })
    return unwrapOrThrow(slot, refusal => heldBackError({ refusal, wire: 'unsent' }))
  }
}

function clockBroker(clock: { t: number }): ClockBroker {
  return new ClockBroker({
    resolve: async () => [{ address: '93.184.216.34', family: 4 }],
    transport: async () => ({ status: 200, headers: {}, body: '' }),
    circuit429Threshold: 3,
    circuitWindowMs: 10_000,
    circuitBackoffBaseMs: 1_000,
    circuitBackoffMaxMs: 30_000,
    runtime: liveRuntimeAtWall(() => clock.t),
  })
}

test('(a) parseRateLimitHeaders: reset forms, precedence, clamp, and windowed quota policy', () => {
  const p = (h: Record<string, string> | undefined) => parseRateLimitHeaders(h, NOW)
  assert.deepEqual(p(undefined), { resetSec: null, resetClamped: false, policy: null })
  assert.equal(p({ 'retry-after': '4' }).resetSec, 4)
  assert.equal(p({ 'retry-after': new Date(NOW + 9_000).toUTCString() }).resetSec, 9)
  assert.equal(p({ 'x-retry-after': '10' }).resetSec, 10, 'the name some sign-in libraries send')
  assert.equal(p({ 'x-retry-after': new Date(NOW + 9_000).toUTCString() }).resetSec, 9)
  assert.equal(
    p({ 'x-retry-after': '10', 'retry-after': '4' }).resetSec,
    4,
    'the standard name first',
  )
  assert.equal(p({ 'x-retry-after': '10', 'retry-after': 'soon' }).resetSec, 10)
  assert.equal(p({ 'x-retry-after': '10', 'ratelimit-reset': '30' }).resetSec, 10)
  assert.equal(p({ 'content-type': 'text/plain' }).resetSec, null, 'neither name: no wait')
  assert.equal(p({ 'ratelimit-reset': '6' }).resetSec, 6, 'delta seconds')
  assert.equal(p({ 'x-ratelimit-reset': String(NOW / 1000 + 12) }).resetSec, 12, 'epoch seconds')
  assert.equal(p({ 'x-ratelimit-reset': String(NOW + 2_500) }).resetSec, 2.5, 'epoch milliseconds')
  assert.equal(
    p({ 'x-ratelimit-reset': String(NOW / 1000 - 5) }).resetSec,
    0,
    'a past epoch is now',
  )
  assert.equal(p({ ratelimit: '"default";r=0;t=12' }).resetSec, 12, 'list-item t= param')
  assert.equal(p({ ratelimit: 'limit=100, remaining=0, reset=7' }).resetSec, 7, 'dictionary reset=')
  assert.equal(
    p({ ratelimit: '"burst";r=5;t=2, "day";r=0;t=40, "hour";r=0;t=30' }).resetSec,
    40,
    'every exhausted quota must reset: the latest exhausted reset wins',
  )
  assert.equal(
    p({ ratelimit: '"a";r=3;t=9, "b";r=2;t=4' }).resetSec,
    4,
    'no exhausted quota: earliest',
  )
  assert.equal(
    p({ 'retry-after': '3', 'ratelimit-reset': '30', 'x-ratelimit-reset': '60' }).resetSec,
    3,
    'Retry-After outranks the RateLimit fields',
  )
  assert.equal(p({ 'ratelimit-reset': '8', 'x-ratelimit-reset': '60' }).resetSec, 8)
  assert.deepEqual(p({ 'ratelimit-reset': '9000' }), {
    resetSec: 300,
    resetClamped: true,
    policy: null,
  })
  assert.equal(
    p({ 'ratelimit-reset': 'soon' }).resetSec,
    null,
    'unparseable fails closed to undeclared',
  )

  assert.deepEqual(p({ 'ratelimit-policy': '"burst";q=100;w=60, "sec";q=10;w=1' }).policy, {
    quota: 100,
    windowSec: 60,
  })
  assert.deepEqual(p({ 'ratelimit-limit': '10, 10;w=1, 50;w=60' }).policy, {
    quota: 50,
    windowSec: 60,
  })
  assert.equal(
    p({ 'ratelimit-limit': '100' }).policy,
    null,
    'a quota without a window declares no rate',
  )
})

test('(b) a declared reset is the authoritative origin cooldown, never the doubling backoff on top', async () => {
  assert.equal(resolveThrottleCooldownMs({ backoffMs: 4_000, declaredResetSec: 1 }), 1_000)
  assert.equal(resolveThrottleCooldownMs({ backoffMs: 2_000, declaredResetSec: 5 }), 5_000)
  assert.equal(resolveThrottleCooldownMs({ backoffMs: 2_000, declaredResetSec: 0 }), 2_000)
  assert.equal(resolveThrottleCooldownMs({ backoffMs: 2_000, declaredResetSec: null }), 2_000)

  const clock = { t: NOW }
  const broker = clockBroker(clock)
  const exhaust = (headers?: Record<string, string>) => {
    for (let i = 0; i < 3; i += 1) broker.status(429, headers)
  }
  // Undeclared: the doubling backoff applies (1s, then 2s on the consecutive exhaustion).
  exhaust()
  assert.equal(broker.getCircuitState(ORIGIN).retryAfterUntil! - clock.t, 1_000)
  clock.t += 20_000
  // Consecutive exhaustion would back off 2s; the target declares an epoch reset 700ms out: exactly that.
  exhaust({ 'x-ratelimit-reset': String(clock.t + 700) })
  assert.equal(broker.getCircuitState(ORIGIN).retryAfterUntil! - clock.t, 700)
  // (d) the admission deferral carries that exact declared wait.
  await assert.rejects(broker.slot(10), (err: unknown) => {
    assert.ok(err instanceof BrokerThrottled)
    assert.equal(err.retryAfterMs, 700)
    return true
  })
  clock.t += 20_000
  exhaust({ ratelimit: '"default";r=0;t=12' })
  assert.equal(broker.getCircuitState(ORIGIN).retryAfterUntil! - clock.t, 12_000)
})

test('(c) AIMD recovery: +1 req/s per window, never per response, capped by the declared quota rate', () => {
  const clock = { t: NOW }
  const broker = clockBroker(clock)
  const rps = () => broker.getCircuitState(ORIGIN).adaptiveRps
  broker.status(429)
  assert.equal(rps(), 5, 'one pace step halves 10 -> 5')
  for (let i = 0; i < 20; i += 1) broker.status(200)
  assert.equal(rps(), 5, 'a burst of healthy replies inside one window never recovers the rate')
  clock.t += 999
  broker.status(200)
  assert.equal(rps(), 5)
  clock.t += 1
  for (let i = 0; i < 5; i += 1) broker.status(200)
  assert.equal(rps(), 6, 'exactly one +1 step per elapsed window')
  for (let step = 7; step <= 9; step += 1) {
    clock.t += 1_000
    broker.status(200)
    assert.equal(rps(), step)
  }
  clock.t += 1_000
  broker.status(200)
  assert.equal(rps(), null, 'back at the configured cap')

  // A declared 14 req / 2s policy (7 req/s) sets a 2s recovery window and caps recovery below the configured 10.
  const capped = clockBroker(clock)
  const cappedRps = () => capped.getCircuitState(ORIGIN).adaptiveRps
  capped.status(429, { 'ratelimit-policy': '14;w=2' })
  assert.equal(cappedRps(), 5)
  clock.t += 1_000
  capped.status(200)
  assert.equal(cappedRps(), 5, 'the declared 2s window, not the 1s default')
  clock.t += 1_000
  capped.status(200)
  assert.equal(cappedRps(), 6)
  for (let i = 0; i < 3; i += 1) {
    clock.t += 2_000
    capped.status(200)
  }
  assert.equal(cappedRps(), 7, 'recovery never exceeds the declared quota / window rate')

  assert.deepEqual(
    stepThrottleRecovery({
      adaptiveRps: 3,
      configuredRps: 10,
      lastStepAt: NOW,
      now: NOW + 60_000,
      declaredPolicy: { quota: 120, windowSec: 60 },
    }),
    { adaptiveRps: 2 + 1, stepAt: NOW },
    'already at the declared 2 req/s ceiling or above: no step',
  )
})

test('(d) BROKER_THROTTLED retryAfterMs surfaces on the script-visible prove error', () => {
  assert.equal(new BrokerThrottled(ORIGIN, -5, 'x').retryAfterMs, 0, 'negative waits clamp to 0')
  assert.equal(new BrokerThrottled(ORIGIN, 12.2, 'x').retryAfterMs, 13, 'fractional waits round up')
  assert.equal(new BrokerThrottled(ORIGIN, Number.NaN, 'x').retryAfterMs, 0)

  const direct = proveSendFailureOf(new BrokerThrottled(ORIGIN, 1_500, 'cooldown'), 'http')
  assert.equal(direct.reasonCode, 'BROKER_THROTTLED')
  assert.equal(direct.retryAfterMs, 1_500)
  const wrapped = new Error('send failed', { cause: new BrokerThrottled(ORIGIN, 900, 'cooldown') })
  const ws = proveSendFailureOf(wrapped, 'ws')
  assert.equal(ws.reasonCode, 'ws_BROKER_THROTTLED', 'a throttle on the cause chain keeps its code')
  assert.equal(ws.retryAfterMs, 900)
  assert.match(ws.message, /^kovo\.ws: /)
  const plain = proveSendFailureOf(new Error('socket hang up'), 'http')
  assert.equal(plain.reasonCode, 'transport_error')
  assert.equal(plain.retryAfterMs, null, 'only a throttle deferral declares a wait')

  const rejection = settlementTransportRejection(noAnswerError(direct), '/api/items', undefined)
  assert.match(rejection.hint, /retryAfterMs=1500/)
  assert.ok(new ProveHttpTransportError('off scope', 'off_scope_origin').retryAfterMs === null)
})
