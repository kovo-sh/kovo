/**
 * Sessions pinned to a much slower fallback return to the primary as soon as it may be retried, not after the whole sticky
 * demotion window, while a fallback of comparable speed keeps its warm KV cache. Pure router on an injected clock, plus
 * the real `providerPool` over a stubbed `fetch`.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  PROVIDER_FALLBACK_PIN_BOUNDS,
  RUN_SHARED_COOLDOWN_POLICY,
} from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import {
  createFailbackDemotionState,
  effectiveFailbackDemotedUntilMs,
  failbackDemotedUntilMs,
  noteFailbackFaultEpisode,
} from '../src/server/runtime/llm/provider-circuit-failback.ts'
import { ProviderCircuitBreakerRouter } from '../src/server/runtime/llm/provider-circuit.ts'
import {
  compareFallbackLatency,
  recentLatencyMedian,
} from '../src/server/runtime/llm/provider-latency.ts'
import { providerPool } from '../src/server/runtime/llm/provider.ts'

process.env.KOVO_ALLOW_LOCAL_MODEL = '1'

const PRIMARY = { id: 'primary', model: 'locked' } as const
const FALLBACK = { id: 'fallback', model: 'locked' } as const
const POOL = [PRIMARY, FALLBACK]
const SESSIONS = ['s1', 's2', 's3'] as const
const HOLD_MS = PROVIDER_FALLBACK_PIN_BOUNDS.slowFallbackProbeCooldownMs
const { failback, stallCooldownMs, stallTimeoutMs } = RUN_SHARED_COOLDOWN_POLICY
const { probeLeaseMs } = ProviderCircuitBreakerRouter.DEFAULTS

function runCircuit() {
  const clock = { t: 1_000_000 }
  const router = new ProviderCircuitBreakerRouter({
    ...RUN_SHARED_COOLDOWN_POLICY,
    now: () => clock.t,
  })
  const route = (session: string, pool: readonly { id: string; model: string }[] = POOL) =>
    router.orderCandidates(pool, session)
  return {
    clock,
    router,
    route,
    lead: (session: string) => route(session).ordered[0]?.id,
    drop: (id: string) =>
      router.recordFailure(id, { kind: 'stream_drop', startedAtMs: (clock.t += 1) }),
    serve: (id: string, latencyMs: number, session?: string) =>
      router.recordSuccess(id, session, { startedAtMs: clock.t, latencyMs }),
  }
}

/** The primary (measured unless `null`) drops twice, and every session is pinned to the fallback. */
function stickyDemoted(primaryMs: number | null, fallbackMs: number) {
  const env = runCircuit()
  if (primaryMs !== null) env.serve('primary', primaryMs)
  env.drop('primary')
  env.drop('primary')
  const demotedAtMs = env.clock.t
  for (const session of SESSIONS) env.serve('fallback', fallbackMs, session)
  return { ...env, demotedAtMs }
}

test('1. a 10x slower fallback is left after the capped hold, whatever stragglers fail meanwhile', () => {
  const { clock, router, route, lead, drop, serve, demotedAtMs } = stickyDemoted(3_000, 30_000)
  clock.t = demotedAtMs + 30_000
  serve('primary', 3_000)
  const [straggler] = drop('primary')
  assert.ok(straggler?.kind === 'demoted' && straggler.sticky)
  assert.equal(router.getProviderState('primary'), 'CLOSED')
  clock.t = demotedAtMs + HOLD_MS - 1
  assert.equal(route('s1').failbackReleased, null)
  assert.equal(lead('s1'), 'fallback')
  assert.equal(lead('unpinned'), 'fallback')
  clock.t = demotedAtMs + HOLD_MS
  const released = route('s1')
  assert.deepEqual(released.failbackReleased, {
    reason: 'slow_fallback',
    pinnedMedianMs: 30_000,
    leadMedianMs: 3_000,
    sessionKey: 's1',
    fromProfileId: 'fallback',
    toProfileId: 'primary',
    pinAgeMs: HOLD_MS,
  })
  assert.equal(released.ordered[0]?.id, 'primary')
  serve('primary', 3_000, 's1')
  assert.equal(lead('s1'), 'primary', 'the slow fallback never takes the session back')
  assert.equal(lead('unpinned'), 'primary')
})

test('1. a retry that fails after the hold starts one new hold, so a broken primary is not hit every turn', () => {
  const { clock, route, lead, drop, serve, demotedAtMs } = stickyDemoted(3_000, 30_000)
  clock.t = demotedAtMs + HOLD_MS
  assert.equal(lead('s1'), 'primary')
  drop('primary')
  const retriedAtMs = clock.t
  serve('fallback', 30_000, 's1')
  for (const session of SESSIONS) assert.equal(lead(session), 'fallback')
  clock.t = retriedAtMs + HOLD_MS - 1
  assert.equal(lead('s2'), 'fallback')
  clock.t += 1
  assert.equal(route('s2').failbackReleased?.reason, 'slow_fallback')
})

test('1. faults inside the sticky window never slide it', () => {
  const state = createFailbackDemotionState()
  const fault = (now: number) => noteFailbackFaultEpisode(failback, 'p', state, 'stream_drop', now)
  fault(0)
  fault(1_000)
  const untilMs = 1_000 + failback.stickyCooldownMs
  assert.equal(failbackDemotedUntilMs(state), untilMs)
  for (const at of [30_000, 200_000, untilMs - 1]) {
    fault(at)
    assert.equal(failbackDemotedUntilMs(state), untilMs)
    assert.ok(effectiveFailbackDemotedUntilMs(state, HOLD_MS) <= untilMs)
  }
  fault(untilMs)
  assert.equal(failbackDemotedUntilMs(state), untilMs + failback.stickyCooldownMs, 'a new window')
  assert.equal(effectiveFailbackDemotedUntilMs(undefined, HOLD_MS), Number.NEGATIVE_INFINITY)
})

test('2. a fallback of comparable speed stays warm through and after the demotion', () => {
  const { clock, route, serve, demotedAtMs } = stickyDemoted(10_000, 12_000)
  while (clock.t < demotedAtMs + failback.stickyCooldownMs + HOLD_MS) {
    clock.t += 30_000
    for (const session of SESSIONS) {
      const routed = route(session)
      assert.equal(routed.failbackReleased, null)
      assert.equal(routed.ordered[0]?.id, 'fallback')
      serve('fallback', 12_000, session)
    }
  }
})

test('3. exactly one pinned session probes a half-open primary; the rest follow its success', () => {
  const { clock, router, route, lead, serve } = stickyDemoted(3_000, 30_000)
  clock.t += 1
  router.recordFailure('primary', {
    kind: 'stall_timeout',
    isStallTimeout: true,
    stallDurationMs: stallTimeoutMs,
    startedAtMs: clock.t,
  })
  assert.equal(router.getProviderState('primary'), 'OPEN')
  clock.t += stallCooldownMs - 1
  assert.equal(lead('s1'), 'fallback', 'an open primary is never tried')
  clock.t += 1
  assert.equal(router.getProviderState('primary'), 'HALF_OPEN')
  const probes = SESSIONS.map(session => route(session))
  assert.deepEqual(
    probes.map(p => p.probeProviderId),
    ['primary', null, null],
  )
  assert.deepEqual(
    probes.map(p => p.ordered[0]?.id),
    ['primary', 'fallback', 'fallback'],
  )
  serve('primary', 3_000, 's1')
  assert.equal(router.getProviderState('primary'), 'CLOSED')
  assert.deepEqual(SESSIONS.map(lead), ['primary', 'primary', 'primary'])
})

test('4. exactly one session measures an unmeasured primary; siblings follow only a fast one', () => {
  for (const [primaryMs, siblings] of [
    [3_000, 'primary'],
    [25_000, 'fallback'],
  ] as const) {
    const { clock, route, lead, serve, demotedAtMs } = stickyDemoted(null, 30_000)
    clock.t = demotedAtMs + HOLD_MS - 1
    assert.equal(lead('s1'), 'fallback')
    clock.t += 1
    const [first, ...rest] = [...SESSIONS, 'unpinned'].map(session => route(session))
    assert.equal(first?.failbackReleased?.reason, 'unmeasured_lead')
    assert.equal(first?.failbackReleased?.leadMedianMs, null)
    assert.equal(first?.ordered[0]?.id, 'primary')
    for (const held of rest) {
      assert.equal(held.failbackReleased, null)
      assert.equal(held.ordered[0]?.id, 'fallback')
    }
    serve('primary', primaryMs, 's1')
    assert.equal(lead('s2'), siblings)
    assert.equal(lead('s3'), siblings)
  }
})

test('4. a first sample that fails waits out a new hold; one never reported lapses with its lease', () => {
  const failed = stickyDemoted(null, 30_000)
  failed.clock.t = failed.demotedAtMs + HOLD_MS
  assert.equal(failed.lead('s1'), 'primary')
  failed.drop('primary')
  failed.serve('fallback', 30_000, 's1')
  assert.equal(failed.lead('s2'), 'fallback')
  failed.clock.t += HOLD_MS
  assert.equal(failed.lead('s2'), 'primary')
  assert.equal(failed.lead('s3'), 'fallback')

  const lost = stickyDemoted(null, 30_000)
  lost.clock.t = lost.demotedAtMs + HOLD_MS
  assert.equal(lost.lead('s1'), 'primary')
  lost.clock.t += probeLeaseMs - 1
  assert.equal(lost.lead('s2'), 'fallback')
  lost.clock.t += 1
  assert.equal(lost.lead('s2'), 'primary')
})

test('4. an unmeasured fallback never releases its pin', () => {
  const { clock, router, route, serve } = runCircuit()
  serve('primary', 3_000)
  router.recordSuccess('fallback', 's1')
  clock.t += failback.stickyCooldownMs
  assert.equal(route('s1').failbackReleased, null)
  assert.equal(route('s1').ordered[0]?.id, 'fallback')
})

test('5. a flapping pin never shifts to a sibling measured twice as slow, and skips it for a fast one', () => {
  const slow = { id: 'slow', model: 'locked' }
  const flapping = (siblingMs: number) => {
    const env = runCircuit()
    env.serve('primary', 5_000, 's1')
    env.serve('slow', siblingMs)
    env.drop('primary')
    env.drop('primary')
    return env
  }
  assert.equal(flapping(10_000).route('s1', [PRIMARY, slow]).ordered[0]?.id, 'primary')
  assert.equal(flapping(9_999).route('s1', [PRIMARY, slow]).ordered[0]?.id, 'slow')
  const both = flapping(10_000)
  both.serve('fallback', 6_000)
  assert.equal(both.route('s1', [PRIMARY, slow, FALLBACK]).ordered[0]?.id, 'fallback')
})

test('6. the recent median follows a slowdown after 300 fast samples', () => {
  const samples = Array.from({ length: 300 }, () => 1_000)
  assert.equal(recentLatencyMedian(samples), 1_000)
  samples.push(...Array.from({ length: 9 }, () => 20_000))
  assert.equal(recentLatencyMedian(samples), 20_000)
  assert.equal(recentLatencyMedian([1, 2, 9], 2), 5.5)
  assert.equal(recentLatencyMedian([]), null)
  assert.equal(compareFallbackLatency([0], [0], 2), null, 'equally fast')

  const { clock, router, route, serve } = runCircuit()
  serve('primary', 3_000)
  for (let i = 0; i < 300; i++) serve('fallback', 3_000, 's1')
  assert.equal(route('s1').failbackReleased, null)
  clock.t += 1
  for (let i = 0; i < 9; i++) serve('fallback', 30_000, 's1')
  assert.equal(route('s1').failbackReleased?.reason, 'slow_fallback')
  assert.equal(router.rollingLatencyP99Ms('primary'), 3_000)
})

test('7. providerPool records the served latency of the attempt in its circuit', async () => {
  const LATENCY_MS = 1_234
  let elapsedMs = 0
  const runtime = { ...liveHostRuntime, monotonicNow: () => 5_000 + elapsedMs }
  const circuitBreaker = new ProviderCircuitBreakerRouter({ now: runtime.monotonicNow })
  const profile: ResolvedModelProfile = {
    id: 'p70-pool-latency',
    name: 'Pool latency',
    endpoint: 'http://127.0.0.1:19870/v1',
    model: 'pool-model',
    protocol: 'responses',
    key: 'p70-pool-latency-key-123456',
    enabled: true,
    priority: 100,
    contextWindow: 128_000,
    maxTokens: 4_096,
    thinkingLevel: 'off',
    roleAffinity: 'any',
    inputCostPerMtok: 0,
    cachedInputCostPerMtok: 0,
    outputCostPerMtok: 0,
    retention: 'none',
    region: 'any',
    healthState: 'closed',
    cooldownUntil: null,
    lastError: null,
  }
  const message = {
    type: 'message',
    id: 'msg',
    role: 'assistant',
    status: 'completed',
    content: [{ type: 'output_text', text: 'served' }],
  }
  const events = [
    { type: 'response.created', response: { id: 'resp', status: 'in_progress' } },
    {
      type: 'response.output_item.added',
      output_index: 0,
      item: { ...message, status: 'in_progress', content: [] },
    },
    { type: 'response.output_text.delta', output_index: 0, delta: 'served' },
    {
      type: 'response.completed',
      response: {
        id: 'resp',
        status: 'completed',
        output: [message],
        usage: { input_tokens: 10, output_tokens: 2 },
      },
    },
  ]
  const { models, model } = providerPool(
    [profile],
    'p70-pool-latency',
    {
      runtime,
      circuitBreaker,
      maxTransportRetries: 0,
      timeouts: { kind: 'explicit', firstEventMs: 2_000, idleMs: 2_000, totalMs: 4_000 },
    },
    {
      fetch: async () => {
        elapsedMs += LATENCY_MS
        return new Response(events.map(e => `data: ${JSON.stringify(e)}\n\n`).join(''), {
          headers: { 'content-type': 'text/event-stream' },
        })
      },
    },
  )
  const result = await models
    .stream(model, {
      systemPrompt: 'Latency test.',
      messages: [{ role: 'user', content: 'hello', timestamp: 0 }],
      tools: [],
    })
    .result()
  assert.equal(result.stopReason, 'stop')
  assert.equal(circuitBreaker.rollingLatencyP99Ms(profile.id), LATENCY_MS)
})
