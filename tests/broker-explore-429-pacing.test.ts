/**
 * Gate-2 explore 429 pacing guard (<5s, in-process fake transport, no live targets):
 *   (a) an origin-wide 429 pace step takes effect on the very next dispatch (the burst allowance banked at the old
 *       rate is dropped), so requests queued behind an explore burst never each land as a fresh pace step;
 *   (b) the first 429-exhaustion trip defers admissions as typed `BROKER_THROTTLED` (zero wire bytes, `retryAfterMs`
 *       = remaining cooldown) instead of the hard `BROKER_CIRCUIT_OPEN`; a healthy recovery keeps a re-trip soft;
 *   (c) clean twin: an origin still saturated after a full half-open backoff (no recovery) answers the hard
 *       `BROKER_CIRCUIT_OPEN`, and non-429 (gateway 502) opens never soften.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  BrokerCircuitOpen,
  BrokerThrottled,
  type Grant,
  RequestBroker,
} from '../src/server/boundary/transport/broker.ts'
import { brokerThrottleOf } from '../src/server/boundary/transport/broker-types.ts'
import { isThrottleError } from '../src/server/boundary/transport/origin-budget-breaker.ts'
import { resolveThrottleTripAdmission } from '../src/server/target-load-policy.ts'

const ORIGIN = 'https://explore-429.example.test'
const BACKOFF_MS = 120

function grantFor(origin: string): Grant {
  return {
    origin,
    tier: 2,
    allowLocalLab: false,
    canRead: o => o === origin,
    audit: () => undefined,
  }
}

/** Fake wire: `/ok*` answers 200, `/down*` answers 502, every other path answers 429 (no Retry-After). */
function exploreBroker(threshold429: number) {
  const dials: Array<{ path: string; at: number }> = []
  const broker = new RequestBroker({
    resolve: async () => [{ address: '93.184.216.34', family: 4 }],
    transport: async url => {
      dials.push({ path: url.pathname, at: performance.now() })
      if (url.pathname.startsWith('/ok'))
        return { status: 200, headers: { 'content-type': 'text/plain' }, body: 'ok' }
      if (url.pathname.startsWith('/down'))
        return { status: 502, headers: { 'content-type': 'text/plain' }, body: 'bad gateway' }
      return { status: 429, headers: { 'content-type': 'text/plain' }, body: 'slow down' }
    },
    circuit429Threshold: threshold429,
    circuit5xxThreshold: 1,
    circuitBackoffBaseMs: BACKOFF_MS,
  })
  const send = (path: string) =>
    broker.executeHttp(
      {
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery: path,
        runId: 'run-g2-explore',
        timeoutMs: 2_000,
      },
      { ...grantFor(ORIGIN), maxRpsPerOrigin: 10 },
      AbortSignal.timeout(2_500),
    )
  return { broker, send, dials }
}

const isHardOpen = (err: unknown) =>
  err instanceof BrokerCircuitOpen &&
  !(err instanceof BrokerThrottled) &&
  brokerThrottleOf(err) === null

const waitPastCooldown = () => new Promise(resolve => setTimeout(resolve, BACKOFF_MS + 40))

test('resolveThrottleTripAdmission: a first (or recovered) 429 trip defers; a no-recovery re-trip is hard', () => {
  assert.equal(resolveThrottleTripAdmission({ consecutiveOpens: 1 }), 'throttled')
  assert.equal(resolveThrottleTripAdmission({ consecutiveOpens: 2 }), 'circuit_open')
  assert.equal(resolveThrottleTripAdmission({ consecutiveOpens: 5 }), 'circuit_open')
})

test('(a) an origin-wide pace step paces the very next dispatch at the decreased rate', async () => {
  const { broker, send, dials } = exploreBroker(8)
  assert.equal((await send('/a')).status, 429) // route-scoped: one template
  assert.equal((await send('/b')).status, 429) // second template escalates origin-wide: AIMD 10 -> 5 rps
  assert.equal(broker.getCircuitState(ORIGIN).adaptiveRps, 5)
  const pacedAt = dials.at(-1)!.at
  // An explore worker queued behind the burst: before, the 8 tokens banked at 10 rps let it dial immediately.
  assert.equal((await send('/ok-next')).status, 200)
  const gap = dials.at(-1)!.at - pacedAt
  assert.ok(
    gap >= 150,
    `next dispatch must wait ~1/adaptiveRps (200ms) after the pace step, waited ${gap.toFixed(0)}ms`,
  )
  assert.equal(broker.getCircuitState(ORIGIN).open, false)
})

test('(b) the first 429-exhaustion trip surfaces BROKER_THROTTLED; a recovered re-trip stays soft', async () => {
  const { broker, send, dials } = exploreBroker(2)
  assert.equal((await send('/a')).status, 429)
  // The tripping request itself already holds a 429 answer; it reports the trip.
  await assert.rejects(send('/b'), isHardOpen)
  assert.equal(broker.isCircuitOpen(ORIGIN), true, 'the hard breaker still blocks the wire')

  const before = dials.length
  await assert.rejects(send('/c'), (err: unknown) => {
    const t = brokerThrottleOf(err)
    assert.ok(t !== null, `expected a typed throttle deferral, got ${String(err)}`)
    assert.equal(t.code, 'BROKER_THROTTLED')
    assert.ok(t.retryAfterMs > 0 && t.retryAfterMs <= BACKOFF_MS, `retryAfterMs=${t.retryAfterMs}`)
    assert.ok(t.cause instanceof BrokerCircuitOpen, 'the circuit refusal rides on cause')
    assert.ok(isThrottleError(err), 'origin budget breaker reads it as a throttle, never a hang')
    assert.doesNotMatch(t.message, /circuit breaker opened/)
    return true
  })
  assert.equal(dials.length, before, 'a deferral sends zero wire bytes')

  // Healthy recovery after the cooldown resets the backoff, so the next 429 trip is still pacing, not saturation.
  await waitPastCooldown()
  assert.equal((await send('/ok-recover')).status, 200)
  await assert.rejects(send('/d'), isHardOpen)
  await assert.rejects(send('/e'), (err: unknown) => brokerThrottleOf(err) !== null)
})

test('(c) an origin still saturated after a full backoff answers the hard BROKER_CIRCUIT_OPEN', async () => {
  const { broker, send } = exploreBroker(2)
  assert.equal((await send('/a')).status, 429)
  await assert.rejects(send('/b'), isHardOpen)
  await assert.rejects(send('/c'), (err: unknown) => err instanceof BrokerThrottled)

  // Half-open probe after the cooldown is throttled again with no healthy response in between: re-trip.
  await waitPastCooldown()
  await assert.rejects(send('/d'), isHardOpen)
  assert.equal(broker.getCircuitState(ORIGIN).consecutiveOpens, 2)
  await assert.rejects(send('/e'), isHardOpen)

  // Reset clears the trip record: a gateway-down open is never softened into a throttle.
  broker.resetCircuit(ORIGIN)
  await assert.rejects(send('/down'), isHardOpen)
  await assert.rejects(send('/ok-after-down'), isHardOpen)
})
