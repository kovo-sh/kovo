/**
 * G2 429 / prove breaker isolation (<5s, in-process fake transports, no live targets):
 *   (a) one concurrent explore 429 burst paces the origin ONCE (AIMD echo accounting) instead of tripping the hard
 *       origin, so a following proof hop is still admitted; throttling that persists after pacing arms an origin cooldown;
 *   (b) the seam surfaces `BrokerThrottled` as the typed `BROKER_THROTTLED` fact, never as `BROKER_CIRCUIT_OPEN`;
 *   (c) an `EXCLUSIVE_PROVE` round waits out a pre-wire throttle cooldown inside its own deadline instead of dying
 *       with `transport_error`, while a hard circuit-open still fails the round fast.
 *   (d) a retry window past the round clock's remaining budget is deferred at once as the typed `BROKER_THROTTLED`
 *       `http_error`, never a doomed sleep ending in `sandbox_timeout`.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import {
  BrokerCircuitOpen,
  BrokerThrottled,
  type Grant,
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
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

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
  const broker = new SealedRunBroker({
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
      {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery: path,
        runId: 'run-g2',
        timeoutMs: 2_000,
      },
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

  // Throttling that persists after pacing (a request dispatched AFTER the pace step) arms an origin cooldown.
  assert.equal((await send('/e')).status, 429)
  assert.equal(
    broker.isCircuitOpen(ORIGIN),
    false,
    'sustained post-pacing 429s pace, never open the circuit',
  )
  assert.ok((broker.getCircuitState(ORIGIN).retryAfterUntil ?? 0) > Date.now())
})

function seamState(v9Transport: () => Promise<never>): SeamBridgeState {
  const counters = new Map<string, number>()
  return {
    runId: 'run-g2',
    seam: { hostRuntime: liveHostRuntime, v9Transport } as unknown as V9Option7ExecutionSeam,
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
  const { send } = createSeamSend(throttled, new Set(), () => {}, throttled.seam.v9Transport!)
  await assert.rejects(
    send('anonymous', {
      method: 'GET',
      url: `${ORIGIN}/x`,
      round: { kind: 'no_round', reason: 'test' },
    }),
    (err: unknown) => {
      assert.ok(!(err instanceof SeamBrokerRefusal), 'a throttle is not a broker refusal')
      const t = brokerThrottleOf(err)
      assert.ok(t !== null)
      assert.equal(t.code, 'BROKER_THROTTLED')
      assert.equal(t.retryAfterMs, 250)
      assert.doesNotMatch(t.message, /circuit breaker opened/)
      return true
    },
  )
  assert.equal(throttled.refusals.get('BROKER_CIRCUIT_OPEN'), undefined)
  assert.equal(throttled.counters.get('broker.throttled'), 1)

  // Clean twin: a hard circuit-open stays the structured BROKER_CIRCUIT_OPEN refusal.
  const open = seamState(async () => {
    throw new BrokerCircuitOpen(ORIGIN, 'Observed 8 HTTP 502 responses within 30s.', 'sent')
  })
  const hard = createSeamSend(open, new Set(), () => {}, open.seam.v9Transport!)
  await assert.rejects(
    hard.send('anonymous', {
      method: 'GET',
      url: `${ORIGIN}/x`,
      round: { kind: 'no_round', reason: 'test' },
    }),
    (err: unknown) => err instanceof SeamBrokerRefusal && err.error === 'BROKER_CIRCUIT_OPEN',
  )
  assert.equal(brokerThrottleOf(new BrokerCircuitOpen(ORIGIN, 'hard', 'sent')), null)
})

const PERSONAS = [
  { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
] as const

test('(c) an EXCLUSIVE_PROVE round waits out a pre-wire throttle; a hard circuit still fails fast', async () => {
  const counters: string[] = []
  let calls = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'run-g2-prove',
    targetOrigin: ORIGIN,
    personas: attestedPersonas([...PERSONAS]),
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
    personas: attestedPersonas([...PERSONAS]),
    send: async () => {
      hardCalls += 1
      throw new BrokerCircuitOpen(ORIGIN, 'Observed 5 HTTP 502 responses within 30s.', 'sent')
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

test('(d) a throttle window past the round deadline is deferred at once as typed BROKER_THROTTLED', async () => {
  const counters: string[] = []
  let calls = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'run-g2-explore-deferred',
    targetOrigin: ORIGIN,
    personas: attestedPersonas([...PERSONAS]),
    onCounter: name => void counters.push(name),
    send: async () => {
      calls += 1
      throw new BrokerThrottled(ORIGIN, 120_000, 'origin 429 reset window')
    },
  })
  const started = Date.now()
  const out = await host.runExploreScript({
    timeoutMs: 30_000,
    script: `await kovo.http('alice', { url: '/api/items' })`,
  })
  const elapsedMs = Date.now() - started
  assert.equal(out.ok, false)
  assert.equal(out.error?.reasonCode, 'BROKER_THROTTLED', JSON.stringify(out.error))
  assert.equal(out.error?.errorClass, 'http_error')
  checkPerfBudget({
    file: import.meta.filename,
    name: 'throttle-defer',
    ms: elapsedMs,
    budgetMs: 1_000,
  })
  assert.equal(calls, 1, 'a doomed retry window is never re-admitted')
  assert.ok(counters.includes('coding_prove.broker_throttled_deferred'))
  assert.ok(!counters.includes('coding_prove.broker_throttled_wait'))
})
