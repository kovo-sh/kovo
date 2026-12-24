/**
 * Broker circuit breakers never discard application evidence, and the origin tarpit quarantine recovers.
 *
 * (a) Plain HTTP 500/501 responses (differential / error probing provokes them by design) are captured as evidence:
 *     they never throw `BrokerCircuitOpen` mid-capture and never block sibling clean/control arms, while origin-down
 *     gateway statuses (502) still trip origin protection.
 * (b) `OriginBudgetBreaker` quarantine is a bounded, exponentially escalating half-open cooldown — not a run-long
 *     kill — and slow-but-completed dials are proof of life, never a quarantine.
 */
import { liveRuntimeAtWall } from './helpers/virtual-host-runtime.ts'
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  BrokerCircuitOpen,
  type PublicAddress,
} from '../src/server/boundary/transport/broker-types.ts'
import { type Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { OriginBudgetBreaker } from '../src/server/boundary/transport/origin-budget-breaker.ts'

const publicAddr: PublicAddress = { address: '93.184.216.34', family: 4 }

function grantFor(origin: string): Grant {
  return {
    origin,
    tier: 3,
    allowLocalLab: false,
    maxRpsPerOrigin: 1_000,
    canRead: o => o === origin,
    audit: () => {},
  }
}

describe('broker breaker: HTTP 500/501 are captured evidence, never a circuit trip', () => {
  test('10x HTTP 500/501 on one differential route are all returned; control arms and the origin stay open', async () => {
    let clock = 5_000_000
    const origin = 'https://app.vsfix1a.example'
    const broker = new RequestBroker({
      runtime: liveRuntimeAtWall(() => clock),
      resolve: async () => [publicAddr],
      transport: async url => {
        clock += 1_000 // fake clock: one second per dial keeps the per-origin token bucket refilled
        if (url.pathname.startsWith('/control')) return { status: 200, headers: {}, body: 'ok' }
        if (url.pathname.startsWith('/gateway'))
          return { status: 502, headers: {}, body: 'bad gateway' }
        const status = url.searchParams.get('s') === '501' ? 501 : 500
        return { status, headers: {}, body: 'application exception' }
      },
    })
    const grant = grantFor(origin)
    const signal = AbortSignal.timeout(4_000)

    for (let i = 0; i < 10; i += 1) {
      const probeClass = i % 2 === 0 ? 'differential' : undefined
      const s = i % 3 === 0 ? '501' : '500'
      const res = await broker.executeHttp(
        {
          hopCustody: 'host_choreography',
          egress: { plane: 'script_http', roundId: null },
          origin,
          method: 'GET',
          pathAndQuery: `/items/${i}?s=${s}`,
          ...(probeClass ? { probeClass } : {}),
        },
        grant,
        signal,
      )
      assert.equal(
        res.status,
        Number(s),
        `500/501 #${i + 1} must be captured, never replaced by BROKER_CIRCUIT_OPEN`,
      )
      const control = await broker.executeHttp(
        {
          hopCustody: 'host_choreography',
          egress: { plane: 'script_http', roundId: null },
          origin,
          method: 'GET',
          pathAndQuery: `/control/${i}`,
        },
        grant,
        signal,
      )
      assert.equal(control.status, 200, 'sibling clean/control arm is never blocked by HTTP 500s')
    }
    assert.equal(broker.isRouteCircuitOpen(origin, '/items/*'), false)
    assert.equal(broker.isCircuitOpen(origin), false)
    const state = broker.getCircuitState(origin)
    assert.equal(state.failures5xx, 0, '500/501 never count as availability failures')
    assert.equal(state.probeInduced5xx, 10, '500/501 remain accounted as application evidence')

    // Genuine availability failures still trip origin protection (default threshold 5 within the window).
    for (let i = 0; i < 4; i += 1) {
      const res = await broker.executeHttp(
        {
          hopCustody: 'host_choreography',
          egress: { plane: 'script_http', roundId: null },
          origin,
          method: 'GET',
          pathAndQuery: '/gateway',
        },
        grant,
        signal,
      )
      assert.equal(res.status, 502)
    }
    await assert.rejects(
      broker.executeHttp(
        {
          hopCustody: 'host_choreography',
          egress: { plane: 'script_http', roundId: null },
          origin,
          method: 'GET',
          pathAndQuery: '/gateway',
        },
        grant,
        signal,
      ),
      (err: unknown) => err instanceof BrokerCircuitOpen,
    )
    assert.equal(broker.isCircuitOpen(origin), true)
  })
})

describe('OriginBudgetBreaker: bounded half-open tarpit recovery', () => {
  test('timeout quarantine cools down, admits one half-open probe, and recovers on completion', () => {
    let t = 1_000
    const breaker = new OriginBudgetBreaker({ now: () => t })
    const origin = 'https://slow.vsfix1a.lab'
    for (let i = 0; i < 2; i += 1)
      assert.equal(breaker.recordTimeout(origin).newlyQuarantined, false)
    assert.equal(breaker.recordTimeout(origin).newlyQuarantined, true)
    assert.equal(breaker.isQuarantined(origin), true)
    assert.deepEqual(breaker.tryAcquireWirePermit(origin), {
      ok: false,
      reason: 'origin_quarantined',
      firstDenial: false,
    })
    assert.equal(breaker.remaining(origin), 0)

    // First cooldown (30s) expires: exactly one half-open probe is admitted; concurrent dials still fail fast.
    t += 30_000
    assert.equal(breaker.isQuarantined(origin), false)
    assert.equal(breaker.tryAcquireWirePermit(origin).ok, true)
    assert.equal(
      breaker.tryAcquireWirePermit(origin).ok,
      false,
      'only one half-open probe in flight',
    )

    // Probe times out -> re-trip with a doubled (60s) cooldown.
    t += 1_000
    assert.equal(breaker.recordTimeout(origin).newlyQuarantined, true)
    t += 30_000
    assert.equal(
      breaker.tryAcquireWirePermit(origin).ok,
      false,
      'second cooldown is escalated, not reset',
    )
    t += 30_000
    assert.equal(breaker.tryAcquireWirePermit(origin).ok, true)

    // Probe completes -> quarantine closes; the origin keeps serving dials.
    t += 200
    assert.equal(breaker.recordLatency(origin, 150).newlyQuarantined, false)
    assert.equal(breaker.isQuarantined(origin), false)
    for (let i = 0; i < 5; i += 1) assert.equal(breaker.tryAcquireWirePermit(origin).ok, true)
    const snap = breaker.snapshot().find(s => s.origin === origin)
    assert.equal(snap?.quarantined, false)
    assert.equal(snap?.quarantineTrips, 0, 'recovery restarts the backoff sequence')
  })

  test('slow but completed dials (EWMA > 15s) never quarantine the origin', () => {
    let t = 0
    const breaker = new OriginBudgetBreaker({ now: () => t })
    const origin = 'https://report.vsfix1a.lab'
    for (let i = 0; i < 6; i += 1) {
      t += 20_000
      assert.equal(breaker.recordLatency(origin, 20_000).newlyQuarantined, false)
    }
    assert.equal(breaker.isQuarantined(origin), false)
    assert.equal(breaker.tryAcquireWirePermit(origin).ok, true)
    const snap = breaker.snapshot().find(s => s.origin === origin)
    assert.equal(snap?.slow, true, 'sustained latency is surfaced as telemetry')
    assert.equal(snap?.quarantined, false)
  })
})
