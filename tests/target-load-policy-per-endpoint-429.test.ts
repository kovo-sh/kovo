/**
 * Per-endpoint 429 scoping (<1s, fake clock + in-process recordStatus/acquireSlot seams, no live targets):
 *   (a) two 429s (Retry-After 300) on `POST /api/auth/login` cool down ONLY that route; `GET /api/files` is admitted
 *       at once and the origin `retryAfterUntil` / `adaptiveRps` stay untouched;
 *   (b) a limiter guarding sibling endpoints (`POST /api/auth/login` + `POST /api/auth/refresh`) whose 429s are
 *       interleaved with admitted answers from other routes stays route-scoped — no whole-origin 300s pause;
 *   (c) 429s across distinct routes (`POST /api/auth/login` AND `GET /api/files`) with no admitted answer between
 *       them still escalate to the origin-wide backoff;
 *   (d) clean twin: gateway 503s still trip the origin-wide hard breaker;
 *   (c3) the same route recovering after its own cooldown does not discount its 429 (only ANOTHER route's admission does);
 *   (e) once escalated, the origin-wide verdict holds for the circuit window despite a later admitted answer.
 */
import { heldBackError } from '../src/server/boundary/transport/broker-errors.ts'
import { unwrapOrThrow } from '../src/server/core/fx/result.ts'
import { liveRuntimeAtWall } from './helpers/virtual-host-runtime.ts'
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  BrokerCircuitOpen,
  BrokerThrottled,
  type Grant,
  RequestBroker,
} from '../src/server/boundary/transport/broker.ts'
import type { BrokerLoadEvent, RouteScope } from '../src/server/boundary/transport/broker-types.ts'

const ORIGIN = 'https://per-endpoint-429.example.test'
const audit: Grant['audit'] = () => undefined
const LOGIN: RouteScope = { template: '/api/auth/login', method: 'POST' }
const REFRESH: RouteScope = { template: '/api/auth/refresh', method: 'POST' }
const FILES: RouteScope = { template: '/api/files', method: 'GET' }

/** Exposes the protected status/slot seams; the clock is injected through the broker's `now` option. */
class EndpointBroker extends RequestBroker {
  status(route: RouteScope, status: number, headers?: Record<string, string>): void {
    this.recordStatus(ORIGIN, status, audit, {
      lane: ORIGIN,
      routeTemplate: route,
      configuredRps: 10,
      ...(headers ? { headers } : {}),
    })
  }
  /** Admit one dial on `route` with a zero admission budget: any Retry-After wait is a typed `BrokerThrottled`. */
  async admit(route: RouteScope): Promise<void> {
    const slot = await this.acquireSlot(
      ORIGIN,
      10,
      AbortSignal.timeout(1_000),
      false,
      route,
      undefined,
      {
        admissionBudgetMs: 0,
      },
    )
    unwrapOrThrow(slot, refusal => heldBackError({ refusal, wire: 'unsent' }))()
  }
}

function endpointBroker() {
  let clock = 5_000_000
  const events: BrokerLoadEvent[] = []
  const broker = new EndpointBroker({
    resolve: async () => [{ address: '93.184.216.34', family: 4 }],
    transport: async () => ({ status: 200, headers: {}, body: '' }),
    circuit429Threshold: 8,
    circuit5xxThreshold: 3,
    circuitWindowMs: 30_000,
    onLoadEvent: e => void events.push(e),
    runtime: liveRuntimeAtWall(() => clock),
  })
  const advance = (ms: number) => void (clock += ms)
  return { broker, events, advance }
}

const RETRY_300 = { 'retry-after': '300' }

test('(a) two 429s on POST /api/auth/login back off ONLY that route; GET /api/files keeps flowing', async () => {
  const { broker, advance } = endpointBroker()
  broker.status(LOGIN, 429, RETRY_300)
  advance(50)
  broker.status(LOGIN, 429, RETRY_300)
  const st = broker.getCircuitState(ORIGIN)
  assert.equal(st.retryAfterUntil, null, 'per-endpoint 429s must not pause the whole origin')
  assert.equal(st.adaptiveRps, null, 'per-endpoint 429s must not halve origin RPS')
  assert.equal(st.open, false)
  await broker.admit(FILES) // unrelated route admitted at once
  await assert.rejects(
    broker.admit(LOGIN),
    BrokerThrottled,
    'the throttled route waits out its own Retry-After',
  )
})

test('(b) a limiter over sibling endpoints interleaved with admitted traffic stays route-scoped', async () => {
  const { broker, events, advance } = endpointBroker()
  broker.status(LOGIN, 429, RETRY_300)
  advance(20)
  broker.status(FILES, 200) // the origin is still admitting unrelated traffic after the login 429
  advance(20)
  broker.status(REFRESH, 429, RETRY_300)
  const st = broker.getCircuitState(ORIGIN)
  assert.equal(
    st.retryAfterUntil,
    null,
    'sibling-endpoint limiter must not pause the whole origin for 300s',
  )
  assert.equal(st.adaptiveRps, null)
  await broker.admit(FILES)
  await assert.rejects(broker.admit(LOGIN), BrokerThrottled)
  await assert.rejects(broker.admit(REFRESH), BrokerThrottled)
  const throttled = events.filter(e => e.kind === 'broker.target_throttled')
  assert.equal(throttled.length, 2)
  for (const e of throttled)
    assert.ok('routeTemplate' in e && e.routeTemplate, 'each 429 stays route-scoped')
})

test('(c) 429s across distinct routes with no admitted answer between them escalate origin-wide', async () => {
  const { broker, advance } = endpointBroker()
  broker.status(LOGIN, 429, RETRY_300)
  advance(20)
  broker.status(FILES, 429, RETRY_300)
  const st = broker.getCircuitState(ORIGIN)
  assert.ok(st.retryAfterUntil !== null && st.retryAfterUntil > 0, 'origin-wide Retry-After armed')
  assert.equal(st.adaptiveRps, 5, 'origin RPS halved once')
  await assert.rejects(broker.admit({ template: '/api/other', method: 'GET' }), BrokerThrottled)
})

test('(c2) an admitted answer only discounts 429s before it; later multi-route throttling still escalates', () => {
  const { broker, advance } = endpointBroker()
  broker.status(LOGIN, 429, RETRY_300)
  advance(20)
  broker.status(FILES, 200)
  advance(20)
  broker.status(REFRESH, 429, RETRY_300)
  assert.equal(broker.getCircuitState(ORIGIN).retryAfterUntil, null)
  advance(20)
  broker.status(FILES, 429, RETRY_300) // the whole origin now rejects: refresh + files with nothing admitted between
  assert.ok((broker.getCircuitState(ORIGIN).retryAfterUntil ?? 0) > 0)
})

test('(c3) the same route recovering after its own cooldown does not discount its 429 from escalation', () => {
  const { broker, advance } = endpointBroker()
  broker.status(LOGIN, 429)
  advance(1_000)
  broker.status(LOGIN, 200) // LOGIN recovers on its own route: says nothing about the limiter's scope
  advance(20)
  broker.status(FILES, 429) // a second template throttled with no OTHER route admitted since LOGIN's 429
  assert.equal(
    broker.getCircuitState(ORIGIN).adaptiveRps,
    5,
    'origin RPS halved: escalated origin-wide',
  )
})

test('(d) clean twin: gateway 503s still trip the origin-wide hard breaker', () => {
  const { broker, advance } = endpointBroker()
  broker.status(FILES, 503)
  advance(10)
  broker.status(LOGIN, 503)
  advance(10)
  assert.throws(() => broker.status(FILES, 503), BrokerCircuitOpen)
  assert.equal(broker.getCircuitState(ORIGIN).open, true)
})

test('(e) once escalated, a later 429 inside the window stays origin-scoped even after an admitted answer', () => {
  const { broker, advance } = endpointBroker()
  broker.status(LOGIN, 429)
  advance(10)
  broker.status(FILES, 429) // escalates origin-wide
  const halved = broker.getCircuitState(ORIGIN).adaptiveRps
  assert.equal(halved, 5)
  advance(10)
  broker.status({ template: '/api/health', method: 'GET' }, 200)
  advance(1_000)
  broker.status(REFRESH, 429)
  assert.equal(broker.getCircuitState(ORIGIN).adaptiveRps, 2, 'origin pacing halves again (5 -> 2)')
})
