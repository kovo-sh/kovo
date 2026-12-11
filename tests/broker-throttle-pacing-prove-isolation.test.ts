/**
 * G2 429 / prove breaker isolation (<5s, in-process fake transports, no live targets):
 *   (a) one concurrent explore 429 burst paces the origin ONCE (AIMD echo accounting) instead of tripping the hard
 *       origin circuit, so a following proof hop is still admitted; throttling that persists after pacing still trips;
 *   (b) the seam surfaces `BrokerThrottled` as the typed `BROKER_THROTTLED` fact, never as `BROKER_CIRCUIT_OPEN`;
 *   (c) an `EXCLUSIVE_PROVE` round waits out a pre-wire throttle cooldown inside its own deadline instead of dying
 *       with `transport_error`, while a hard circuit-open still fails the round fast.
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
import { SeamBrokerRefusal } from '../src/server/engine/coding-swarm/broker-refusal.ts'
import {
  createSeamSend,
  type SeamBridgeState,
} from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import { stepThrottlePacing } from '../src/server/target-load-policy.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'https://g2-throttle.example.test'

function grantFor(origin: string): Grant {
  return {
    origin,
    tier: 2,
    allowLocalLab: false,
    canRead: o => o === origin,
    audit: () => undefined,
  }
}

/** Fake wire: `/ok*` answers 200; every other path answers 429 (no Retry-After) after the burst has fully dialed. */
function throttlingBroker(threshold429: number) {
  const broker = new RequestBroker({
    resolve: async () => [{ address: '93.184.216.34', family: 4 }],
    transport: async url => {
      if (url.pathname.startsWith('/ok'))
        return { status: 200, headers: { 'content-type': 'text/plain' }, body: 'ok' }
      await new Promise(resolve => setTimeout(resolve, 5))
      return { status: 429, headers: { 'content-type': 'text/plain' }, body: 'slow' }
    },
    circuit429Threshold: threshold429,
  })
  const send = (path: string) =>
    broker.executeHttp(
      { origin: ORIGIN, method: 'GET', pathAndQuery: path, runId: 'run-g2', timeoutMs: 2_000 },
      grantFor(ORIGIN),
      AbortSignal.timeout(2_500),
    )
  return { broker, send }
}

test('stepThrottlePacing: the first 429 paces; in-flight echoes of that burst spend credit; then it paces again', () => {
  assert.deepEqual(stepThrottlePacing({ echoCredit: 0, othersInFlight: 3 }), {
    pacing: 'pace',
    echoCredit: 3,
  })
  assert.deepEqual(stepThrottlePacing({ echoCredit: 3, othersInFlight: 2 }), {
    pacing: 'echo',
    echoCredit: 2,
  })
  assert.deepEqual(stepThrottlePacing({ echoCredit: 0, othersInFlight: 0 }), {
    pacing: 'pace',
    echoCredit: 0,
  })
})

test('(a) a concurrent explore 429 burst paces the origin once; proof traffic stays admitted', async () => {
  const { broker, send } = throttlingBroker(2)
  // Four distinct templates escalate origin-wide; before echo accounting the burst alone tripped the breaker.
  const burst = await Promise.all(['/a', '/b', '/c', '/d'].map(send))
  assert.deepEqual(
    burst.map(r => r.status),
    [429, 429, 429, 429],
  )
  const st = broker.getCircuitState(ORIGIN)
  assert.equal(st.open, false, 'one explore burst never opens the hard origin circuit')
  assert.equal(st.errors429, 1, 'the burst charges the origin 429 window once')
  assert.equal(broker.isCircuitOpen(ORIGIN), false)
  assert.equal((await send('/ok-proof')).status, 200, 'a following proof hop is admitted')

  // Clean twin: throttling that persists after pacing (a request dispatched AFTER the pace step) still trips.
  await assert.rejects(send('/e'), (err: unknown) => err instanceof BrokerCircuitOpen)
  assert.equal(
    broker.isCircuitOpen(ORIGIN),
    true,
    'sustained post-pacing 429s still open the circuit',
  )
  await assert.rejects(send('/ok-later'), (err: unknown) => err instanceof BrokerCircuitOpen)
})

function seamState(v9Transport: () => Promise<never>): SeamBridgeState {
  const counters = new Map<string, number>()
  return {
    runId: 'run-g2',
    seam: { v9Transport } as unknown as V9Option7ExecutionSeam,
    counters,
    refusals: new Map(),
    visited: new Set(),
    bump: (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
  }
}

test('(b) the seam surfaces BrokerThrottled as BROKER_THROTTLED, never as BROKER_CIRCUIT_OPEN', async () => {
  const throttled = seamState(async () => {
    throw new BrokerThrottled(ORIGIN, 250, 'admission queue wait exceeded its budget')
  })
  const { send } = createSeamSend(throttled, new Set(), () => {})
  await assert.rejects(send('anonymous', { method: 'GET', url: `${ORIGIN}/x` }), (err: unknown) => {
    assert.ok(!(err instanceof SeamBrokerRefusal), 'a throttle is not a broker refusal')
    const t = brokerThrottleOf(err)
    assert.ok(t !== null)
    assert.equal(t.code, 'BROKER_THROTTLED')
    assert.equal(t.retryAfterMs, 250)
    assert.doesNotMatch(t.message, /circuit breaker opened/)
    return true
  })
  assert.equal(throttled.refusals.get('BROKER_CIRCUIT_OPEN'), undefined)
  assert.equal(throttled.counters.get('broker.throttled'), 1)

  // Clean twin: a hard circuit-open stays the structured BROKER_CIRCUIT_OPEN refusal.
  const open = seamState(async () => {
    throw new BrokerCircuitOpen(ORIGIN, 'Observed 8 HTTP 502 responses within 30s.')
  })
  const hard = createSeamSend(open, new Set(), () => {})
  await assert.rejects(
    hard.send('anonymous', { method: 'GET', url: `${ORIGIN}/x` }),
    (err: unknown) => err instanceof SeamBrokerRefusal && err.error === 'BROKER_CIRCUIT_OPEN',
  )
  assert.equal(brokerThrottleOf(new BrokerCircuitOpen(ORIGIN, 'hard')), null)
})

const PERSONAS = [{ id: 'alice', tenant: 't-a', role: 'member', authenticated: true }] as const

test('(c) an EXCLUSIVE_PROVE round waits out a pre-wire throttle; a hard circuit still fails fast', async () => {
  const counters: string[] = []
  let calls = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'run-g2-prove',
    targetOrigin: ORIGIN,
    personas: [...PERSONAS],
    onCounter: name => void counters.push(name),
    send: async () => {
      calls += 1
      if (calls === 1) throw new BrokerThrottled(ORIGIN, 20, 'explore burst cooldown')
      return { status: 200, headers: {}, body: '{}' }
    },
  })
  const out = await host.runProofScript({
    oracle: 'tenancy_canary',
    timeoutMs: 2_000,
    script: `await kovo.http('alice', { url: '/api/items' })`,
  })
  assert.equal(calls, 2, 'the throttled hop re-admits after its cooldown')
  assert.notEqual(
    out.failedStage,
    'http_error',
    `round must survive the throttle: ${out.hint ?? ''}`,
  )
  assert.ok(counters.includes('coding_prove.broker_throttled_wait'))

  let hardCalls = 0
  const hardHost = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'run-g2-prove-hard',
    targetOrigin: ORIGIN,
    personas: [...PERSONAS],
    send: async () => {
      hardCalls += 1
      throw new BrokerCircuitOpen(ORIGIN, 'Observed 5 HTTP 502 responses within 30s.')
    },
  })
  const hard = await hardHost.runProofScript({
    oracle: 'tenancy_canary',
    timeoutMs: 2_000,
    script: `await kovo.http('alice', { url: '/api/items' })`,
  })
  assert.equal(hard.failedStage, 'http_error')
  assert.equal(hardCalls, 1, 'a hard circuit-open is never retried')
})
