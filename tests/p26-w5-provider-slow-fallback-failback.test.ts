import assert from 'node:assert/strict'
import test from 'node:test'
import {
  PROVIDER_FALLBACK_PIN_BOUNDS,
  RUN_SHARED_COOLDOWN_POLICY,
} from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import {
  type FailbackTelemetrySink,
  noteFailbackPinReleased,
} from '../src/server/engine/live-turn-failback-telemetry.ts'
import { ProviderCircuitBreakerRouter } from '../src/server/engine/provider-circuit-breaker.ts'

const POOL = [{ id: 'lead' }, { id: 'fallback' }] as const
const SESSION = { sessionId: 'run-1:asset-1:main' }

function runShared() {
  const clock = { t: 9_000_000 }
  const router = new ProviderCircuitBreakerRouter({
    ...RUN_SHARED_COOLDOWN_POLICY,
    now: () => clock.t,
  })
  return { clock, router }
}

/** One transient lead stall fails the turn over to `fallback`, which pins the session. */
function pinOnFallback(leadLatencyMs: number, fallbackLatencyMs: number) {
  const env = runShared()
  const { clock, router } = env
  router.recordSuccess('lead', SESSION, { latencyMs: leadLatencyMs })
  router.recordSuccess('fallback', undefined, { latencyMs: fallbackLatencyMs })
  router.recordFailure('lead', {
    kind: 'stall_timeout',
    isStallTimeout: true,
    stallDurationMs: 20_000,
    startedAtMs: clock.t,
  })
  router.recordSuccess('fallback', SESSION, { startedAtMs: clock.t, latencyMs: fallbackLatencyMs })
  assert.equal(router.getStickyProvider(SESSION), 'fallback')
  return env
}

const PROVIDER_FAILBACK_BACKOFF_FLOOR = RUN_SHARED_COOLDOWN_POLICY.failback.floorMs

/** Advance past the lead's failback demotion with the lead CLOSED. */
const pastDemotion = (clock: { t: number }) => {
  clock.t += RUN_SHARED_COOLDOWN_POLICY.failback.floorMs + 1
}

test('registered fallback pin bounds ride the run-shared policy', () => {
  assert.equal(RUN_SHARED_COOLDOWN_POLICY.fallbackPin, PROVIDER_FALLBACK_PIN_BOUNDS)
  assert.equal(PROVIDER_FALLBACK_PIN_BOUNDS.fallbackPinMaxMs, 120_000)
  assert.equal(PROVIDER_FALLBACK_PIN_BOUNDS.slowFallbackLatencyRatio, 2)
})

test('a single 20s transient blip past the rolling p99 demotes but never trips OPEN for 120s', () => {
  const { clock, router } = runShared()
  for (const latencyMs of [3_000, 4_000, 5_000])
    router.recordSuccess('lead', undefined, { latencyMs })
  router.recordFailure('lead', {
    kind: 'stall_timeout',
    isStallTimeout: true,
    stallDurationMs: 20_000,
    startedAtMs: clock.t,
  })
  assert.equal(router.getProviderState('lead'), 'CLOSED')
  assert.equal(router.cooldownRemainingMs('lead'), 0)
  // The blip still demotes the lead behind its healthy sibling (failback suppressed, nothing shed).
  const routed = router.orderCandidates(POOL)
  assert.deepEqual(
    routed.ordered.map(c => c.id),
    ['fallback', 'lead'],
  )
  assert.deepEqual(routed.failbackDemoted, { profileId: 'lead', toProfileId: 'fallback' })
  // A stall that reached the stall timeout AND outlasted p99 still trips on its own (hung provider).
  clock.t += 1
  router.recordFailure('fallback', {
    kind: 'stall_timeout',
    isStallTimeout: true,
    stallDurationMs: 1,
  })
  router.recordSuccess('fallback', undefined, { latencyMs: 2_000 })
  router.recordFailure('fallback', {
    kind: 'stall_timeout',
    isStallTimeout: true,
    stallDurationMs: 31_000,
  })
  assert.equal(router.getProviderState('fallback'), 'OPEN')
})

test('turn-boundary failback releases a slow fallback pin: median(pinned) >= 2x median(lead)', () => {
  const { clock, router } = pinOnFallback(5_000, 12_000)
  pastDemotion(clock)
  const routed = router.orderCandidates(POOL, SESSION)
  assert.deepEqual(
    routed.ordered.map(c => c.id),
    ['lead', 'fallback'],
  )
  assert.equal(routed.failbackReleased?.reason, 'slow_fallback')
  assert.deepEqual(
    routed.failbackReleased && {
      from: routed.failbackReleased.fromProfileId,
      to: routed.failbackReleased.toProfileId,
      pinned: routed.failbackReleased.pinnedMedianMs,
      lead: routed.failbackReleased.leadMedianMs,
    },
    { from: 'fallback', to: 'lead', pinned: 12_000, lead: 5_000 },
  )
  assert.equal(router.getStickyProvider(SESSION), null)
  // The lead serving the released turn re-pins the session to it.
  router.recordSuccess('lead', SESSION, { latencyMs: 5_000 })
  assert.equal(router.getStickyProvider(SESSION), 'lead')
  assert.equal(router.orderCandidates(POOL, SESSION).failbackReleased, null)
})

test('turn-boundary failback releases an aged fallback pin: now - pinnedAtMs >= fallbackPinMaxMs', () => {
  const { clock, router } = pinOnFallback(5_000, 6_000)
  pastDemotion(clock)
  // Healthy, young fallback: stays pinned (KV-warm); repeated successes never restart the pin age.
  assert.deepEqual(
    router.orderCandidates(POOL, SESSION).ordered.map(c => c.id),
    ['fallback', 'lead'],
  )
  router.recordSuccess('fallback', SESSION, { latencyMs: 6_000 })
  clock.t += PROVIDER_FALLBACK_PIN_BOUNDS.fallbackPinMaxMs - PROVIDER_FAILBACK_BACKOFF_FLOOR - 2
  assert.equal(router.orderCandidates(POOL, SESSION).failbackReleased, null)
  clock.t += 1
  const routed = router.orderCandidates(POOL, SESSION)
  assert.deepEqual(
    routed.ordered.map(c => c.id),
    ['lead', 'fallback'],
  )
  assert.equal(routed.failbackReleased?.reason, 'pin_age')
  assert.equal(routed.failbackReleased?.pinAgeMs, PROVIDER_FALLBACK_PIN_BOUNDS.fallbackPinMaxMs)
})
test('sticky pin is preserved while the lead is still demoted or OPEN', () => {
  const demoted = pinOnFallback(5_000, 20_000)
  // Lead still inside its failback demotion window: slow fallback keeps the pin.
  const routed = demoted.router.orderCandidates(POOL, SESSION)
  assert.equal(routed.failbackReleased, null)
  assert.equal(routed.ordered[0]?.id, 'fallback')
  assert.equal(demoted.router.getStickyProvider(SESSION), 'fallback')

  const open = pinOnFallback(5_000, 20_000)
  open.clock.t += 1
  open.router.recordFailure('lead', {
    kind: 'stall_timeout',
    isStallTimeout: true,
    stallDurationMs: 40_000,
  })
  assert.equal(open.router.getProviderState('lead'), 'OPEN')
  // Pin age is now exactly `fallbackPinMaxMs` while the lead's 120s stall cooldown still has 1ms left.
  open.clock.t += PROVIDER_FALLBACK_PIN_BOUNDS.fallbackPinMaxMs - 1
  const stillOpen = open.router.orderCandidates(POOL, SESSION)
  assert.equal(stillOpen.failbackReleased, null)
  assert.deepEqual(
    stillOpen.ordered.map(c => c.id),
    ['fallback'],
  )
  assert.equal(open.router.getStickyProvider(SESSION), 'fallback')
})

test('routers without the fallbackPin policy keep every routable pin (no failback release)', () => {
  const clock = { t: 1_000 }
  const router = new ProviderCircuitBreakerRouter({ now: () => clock.t })
  router.recordSuccess('lead', undefined, { latencyMs: 1_000 })
  router.recordSuccess('fallback', SESSION, { latencyMs: 50_000 })
  clock.t += 10 * PROVIDER_FALLBACK_PIN_BOUNDS.fallbackPinMaxMs
  const routed = router.orderCandidates(POOL, SESSION)
  assert.equal(routed.failbackReleased, null)
  assert.equal(routed.ordered[0]?.id, 'fallback')
})

test('the release emits v9.option7.provider_failback_released (and nothing when the pin is kept)', () => {
  const events: { kind: string; data: Record<string, unknown> }[] = []
  const sink = {
    storage: {
      event: (_runId: string, kind: string, _msg: string, data?: unknown) => {
        events.push({ kind, data: (data ?? {}) as Record<string, unknown> })
      },
    } as unknown as FailbackTelemetrySink['storage'],
    run: { id: 'run-1' },
    bumpCounter: () => {},
  }
  const ref = { asset: { assetId: 'asset-1' }, turn: 7 }
  const { clock, router } = pinOnFallback(5_000, 12_000)
  noteFailbackPinReleased(sink, ref, router.orderCandidates(POOL, SESSION).failbackReleased)
  assert.equal(events.length, 0)
  pastDemotion(clock)
  noteFailbackPinReleased(sink, ref, router.orderCandidates(POOL, SESSION).failbackReleased)
  assert.equal(events.length, 1)
  assert.equal(events[0]!.kind, 'v9.option7.provider_failback_released')
  assert.deepEqual(
    {
      reason: events[0]!.data.reason,
      from: events[0]!.data.fromProfileId,
      to: events[0]!.data.toProfileId,
      turn: events[0]!.data.turn,
    },
    { reason: 'slow_fallback', from: 'fallback', to: 'lead', turn: 7 },
  )
})
