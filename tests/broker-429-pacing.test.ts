/**
 * Origin 429 exhaustion paces, never breaks (<5s, fake clock + in-process fake sends, no live targets):
 *   (a) 30 origin-scope 429s across 3 circuit windows arm doubling `retryAfterUntil` cooldowns with zero
 *       `BrokerCircuitOpen` / `broker.origin_breaker_open`;
 *   (b) an admission whose budget is shorter than the armed cooldown is the typed `BrokerThrottled` deferral;
 *   (c) clean twin: 5 transport failures and 5 gateway 502s still trip the hard `BrokerCircuitOpen`;
 *   (d) a prove round waits out the cooldown deferral (`sendThroughThrottle`) instead of failing as a transport error,
 *       and a structured broker refusal keeps its code instead of erasing to `transport_error`;
 *   (e) a request that left before its redirect was held back: a `POST` is not sent again, a `GET` is.
 */
import { liveRuntimeAtWall } from './helpers/virtual-host-runtime.ts'
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  BrokerCircuitOpen,
  BrokerThrottled,
  type Grant,
  RequestBroker,
} from '../src/server/boundary/transport/broker.ts'
import type { BrokerLoadEvent } from '../src/server/boundary/transport/broker-types.ts'
import { heldBackError } from '../src/server/boundary/transport/broker-errors.ts'
import { unwrapOrThrow } from '../src/server/core/fx/result.ts'
import { SeamBrokerRefusal } from '../src/server/engine/coding-swarm/broker-refusal.ts'
import { resolveThrottleCooldownMs } from '../src/server/target-load-policy.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { transportReasonCodeOf } from '../src/server/verify/coding-prove/prove-transport-error.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'https://pacing-429.example.test'
const WINDOW_MS = 10_000
const BASE_MS = 1_000
const audit: Grant['audit'] = () => undefined

/** Exposes the protected status/slot seams; the clock is injected through the broker's `runtime` option. */
class PacingBroker extends RequestBroker {
  status(status: number, headers?: Record<string, string>): void {
    this.recordStatus(ORIGIN, status, audit, {
      lane: ORIGIN,
      configuredRps: 10,
      ...(headers ? { headers } : {}),
    })
  }
  wireFailure(): void {
    this.recordTransportFailure(ORIGIN, audit, { lane: ORIGIN, runId: null })
  }
  async slot(admissionBudgetMs: number): Promise<() => void> {
    const signal = AbortSignal.timeout(2_000)
    const slot = await this.acquireSlot(ORIGIN, 10, signal, false, undefined, undefined, {
      admissionBudgetMs,
    })
    return unwrapOrThrow(slot, refusal => heldBackError({ refusal, wire: 'unsent' }))
  }
}

function pacingBroker(opts: { now?: () => number; backoffBaseMs?: number } = {}) {
  const events: BrokerLoadEvent[] = []
  const broker = new PacingBroker({
    resolve: async () => [{ address: '93.184.216.34', family: 4 }],
    transport: async () => ({ status: 200, headers: {}, body: '' }),
    circuit429Threshold: 10,
    circuit5xxThreshold: 5,
    circuitWindowMs: WINDOW_MS,
    circuitBackoffBaseMs: opts.backoffBaseMs ?? BASE_MS,
    circuitBackoffMaxMs: 30_000,
    onLoadEvent: e => void events.push(e),
    ...(opts.now ? { runtime: liveRuntimeAtWall(opts.now) } : {}),
  })
  return { broker, events }
}

test('resolveThrottleCooldownMs: a positive declared reset is authoritative, else the doubling backoff', () => {
  assert.equal(resolveThrottleCooldownMs({ backoffMs: 2_000, declaredResetSec: null }), 2_000)
  assert.equal(resolveThrottleCooldownMs({ backoffMs: 2_000, declaredResetSec: 5 }), 5_000)
  assert.equal(resolveThrottleCooldownMs({ backoffMs: 4_000, declaredResetSec: 1 }), 1_000)
  assert.equal(resolveThrottleCooldownMs({ backoffMs: 0, declaredResetSec: 0 }), 0)
})

test('(a)+(b) 30 origin 429s across 3 windows pace via retryAfterUntil and never open the breaker', async () => {
  let clock = 1_000_000
  const { broker, events } = pacingBroker({ now: () => clock })
  const cooldowns: number[] = []
  for (let window = 0; window < 3; window += 1) {
    for (let i = 0; i < 10; i += 1) {
      assert.doesNotThrow(() => broker.status(429), 'a 429 is never a thrown circuit refusal')
      clock += 50
    }
    const st = broker.getCircuitState(ORIGIN)
    assert.equal(st.open, false, `window ${window}: the origin breaker stays closed`)
    assert.equal(st.errors429, 0, 'the exhausted 429 window is cleared once the cooldown is armed')
    assert.ok(st.retryAfterUntil !== null && st.retryAfterUntil > clock - 50)
    cooldowns.push(st.retryAfterUntil - (clock - 50))
    // (b) an admission whose budget is shorter than the armed cooldown is a typed deferral, zero wire bytes.
    await assert.rejects(broker.slot(10), (err: unknown) => {
      assert.ok(err instanceof BrokerThrottled, `expected BrokerThrottled, got ${String(err)}`)
      assert.equal(err.code, 'BROKER_THROTTLED')
      assert.ok(err.retryAfterMs > 10)
      return true
    })
    clock += WINDOW_MS
  }
  assert.deepEqual(
    cooldowns,
    [BASE_MS, 2 * BASE_MS, 4 * BASE_MS],
    'consecutive exhaustions double the cooldown',
  )
  assert.equal(broker.isCircuitOpen(ORIGIN), false)
  assert.equal(events.filter(e => e.kind === 'broker.origin_breaker_open').length, 0)
  const armed = events.filter(
    e => e.kind === 'broker.target_throttled' && e.backoffMs !== undefined,
  )
  assert.deepEqual(
    armed.map(e => e.backoffMs),
    [BASE_MS, 2 * BASE_MS, 4 * BASE_MS],
  )

  // A healthy response resets the doubling: the next exhaustion arms the base cooldown again.
  broker.status(200)
  for (let i = 0; i < 10; i += 1) broker.status(429)
  assert.equal(broker.getCircuitState(ORIGIN).retryAfterUntil! - clock, BASE_MS)

  // Retry-After longer than the backoff wins.
  clock += WINDOW_MS * 2
  broker.status(200)
  for (let i = 0; i < 10; i += 1) broker.status(429, { 'retry-after': '7' })
  assert.equal(broker.getCircuitState(ORIGIN).retryAfterUntil! - clock, 7_000)
  assert.equal(broker.isCircuitOpen(ORIGIN), false)
})

test('(c) clean twin: 5 transport failures and 5 gateway 502s still trip the hard BrokerCircuitOpen', () => {
  const clock = 2_000_000
  const wire = pacingBroker({ now: () => clock })
  for (let i = 0; i < 4; i += 1) wire.broker.wireFailure()
  assert.throws(
    () => wire.broker.wireFailure(),
    (err: unknown) => err instanceof BrokerCircuitOpen && !(err instanceof BrokerThrottled),
  )
  assert.equal(wire.broker.isCircuitOpen(ORIGIN), true)
  assert.equal(wire.events.filter(e => e.kind === 'broker.origin_breaker_open').length, 1)

  const gateway = pacingBroker({ now: () => clock })
  for (let i = 0; i < 4; i += 1) gateway.broker.status(502)
  assert.throws(
    () => gateway.broker.status(502),
    (err: unknown) => err instanceof BrokerCircuitOpen && !(err instanceof BrokerThrottled),
  )
  assert.equal(gateway.broker.isCircuitOpen(ORIGIN), true)
})

const PERSONAS = [
  { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
] as const

test('(d) a prove round waits out the 429 cooldown deferral instead of failing as a transport error', async () => {
  // Clock pinned to the trip instant until the first admission throws, so the cooldown stays armed however long
  // host setup takes on a loaded shard; it then resumes real time from exactly the reset instant (the rps pacer
  // still needs a moving clock to refill after re-admission).
  const TRIP_AT = 3_000_000
  let resumed: { at: number; realAt: number } | null = null
  const now = () => (resumed === null ? TRIP_AT : resumed.at + (Date.now() - resumed.realAt))
  const { broker } = pacingBroker({ now, backoffBaseMs: 40 })
  for (let i = 0; i < 10; i += 1) broker.status(429)
  const counters: string[] = []
  let calls = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'run-429-pacing',
    targetOrigin: ORIGIN,
    personas: attestedPersonas([...PERSONAS]),
    onCounter: name => void counters.push(name),
    send: async () => {
      calls += 1
      const release = await broker.slot(1).catch((err: unknown) => {
        if (err instanceof BrokerThrottled && resumed === null)
          resumed = { at: TRIP_AT + err.retryAfterMs, realAt: Date.now() }
        throw err
      })
      release()
      return { status: 200, headers: {}, body: '{}' }
    },
  })
  const out = await host.runProofScript({
    oracle: 'tenancy_canary',
    timeoutMs: 2_000,
    script: `await kovo.user('alice').fetch('/api/items')`,
  })
  assert.equal(calls, 2, 'the deferred hop re-admits once the cooldown elapses')
  assert.notEqual(
    out.failedStage,
    'http_error',
    `round must survive the cooldown: ${out.hint ?? ''}`,
  )
  assert.notEqual(
    out.failedStage,
    'sandbox_timeout',
    `the re-admitted hop must settle: ${out.hint ?? ''}`,
  )
  assert.ok(counters.includes('coding_prove.broker_throttled_wait'))
  assert.equal(broker.isCircuitOpen(ORIGIN), false)

  // A structured broker refusal keeps its closed-enum code; only codeless failures erase to transport_error.
  const refusal = new SeamBrokerRefusal('BROKER_CIRCUIT_OPEN', ORIGIN, 'origin down')
  assert.equal(transportReasonCodeOf(refusal), 'BROKER_CIRCUIT_OPEN')
  assert.equal(
    transportReasonCodeOf(new BrokerThrottled(ORIGIN, 10, 'cooldown')),
    'BROKER_THROTTLED',
  )
  assert.equal(transportReasonCodeOf(new Error('socket hang up')), 'transport_error')
})

for (const method of ['POST', 'GET'] as const)
  test(`(e) a ${method} whose redirect leads to a cooling page`, async () => {
    const wire: string[] = []
    const json = { 'content-type': 'application/json' }
    const broker = new RequestBroker({
      resolve: async () => [{ address: '93.184.216.34', family: 4 }],
      transport: async (url, _address, _signal, options) => {
        wire.push(`${options?.method ?? 'GET'} ${url.pathname}`)
        if (url.pathname === '/orders')
          return { status: 303, headers: { ...json, location: '/orders/1' }, body: '{}' }
        return wire.filter(w => w === 'GET /orders/1').length === 1
          ? { status: 429, headers: { ...json, 'retry-after': '2' }, body: '{}' }
          : { status: 200, headers: json, body: '{"id":1}' }
      },
    })
    const grant: Grant = {
      ...{ origin: ORIGIN, tier: 3, allowLocalLab: false, maxRpsPerOrigin: 200, audit },
      canRead: o => o === ORIGIN,
      isStateChangeApproved: () => ({ kind: 'approved' as const }),
    }
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'run-429-redirect',
      targetOrigin: ORIGIN,
      personas: attestedPersonas([...PERSONAS]),
      send: async (_persona, req, signal) => {
        const { status, respHeaders, body } = await broker.executeHttp(
          {
            ...{ hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null } },
            ...{ origin: ORIGIN, method: req.method as 'GET' | 'POST', timeoutMs: 1_000 },
            pathAndQuery: new URL(req.url).pathname,
          },
          grant,
          signal ?? AbortSignal.timeout(5_000),
        )
        return { status, headers: respHeaders, body: String(body) }
      },
    })
    const out = await host.runProofScript({
      oracle: 'tenancy_canary',
      timeoutMs: 5_000,
      script: `const user = kovo.user('alice')
console.log('page ' + (await user.fetch('/orders/1')).status)
try { console.log('order ' + (await user.fetch('/orders', { method: '${method}' })).status) }
catch (e) { console.log(['order', e.name, e.reasonCode, e.retryAfterMs, e.message].join(' | ')) }`,
    })
    const seen = JSON.stringify(out)
    assert.match(seen, /page 429/)
    const sends = wire.filter(w => w === `${method} /orders`).length
    if (method === 'GET') {
      assert.equal(sends, 2)
      assert.match(seen, /order 200/)
    } else {
      assert.equal(sends, 1, 'one order')
      assert.match(
        seen,
        /order \| ProveHttpTransportError \| BROKER_THROTTLED \| \d+ \| Rate-limit admission deferral for /,
      )
    }
  })
