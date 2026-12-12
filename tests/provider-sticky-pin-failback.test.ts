/**
 * Sticky provider pin failback: a session that failed over to a slower secondary profile fails back to the recovered
 * higher-priority primary (closed, or half-open after its cooldown) instead of staying pinned forever, holds the pin
 * (no thrash) while the primary is still open/probe-busy/recently failing, and never lets a slow-but-streaming
 * secondary (high latency EWMA) outrank a faster higher-priority primary. Pure router, injectable clock.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { ProviderCircuitBreakerRouter } from '../src/server/engine/provider-circuit-breaker.ts'

const SESSION = 'run_1:asset_a:branch_1'
const POOL = [{ id: 'primary' }, { id: 'secondary' }] as const

function sharedRouter() {
  const clock = { t: 1_000_000 }
  const router = new ProviderCircuitBreakerRouter({
    now: () => clock.t,
    ...ProviderCircuitBreakerRouter.RUN_SHARED_COOLDOWN_POLICY,
  })
  return { clock, router }
}

/** Primary trips on a stall, the turn fails over to the secondary, which serves slowly and pins the session. */
function failoverToSlowSecondary() {
  const env = sharedRouter()
  env.router.recordSuccess('primary', SESSION, { latencyMs: 2_000 })
  env.router.recordFailure('primary', { kind: 'stall_timeout', isStallTimeout: true }) // 120s cooldown
  const failover = env.router.orderCandidates(POOL, SESSION)
  assert.deepEqual(
    failover.ordered.map(c => c.id),
    ['secondary'],
  )
  env.router.recordSuccess('secondary', SESSION, { latencyMs: 40_000 })
  assert.equal(env.router.getStickyProvider(SESSION), 'secondary')
  return env
}

test('primary open: the session stays on the secondary (no thrash, no failback)', () => {
  const { clock, router } = failoverToSlowSecondary()
  for (let turn = 0; turn < 3; turn++) {
    clock.t += 10_000
    const res = router.orderCandidates(POOL, SESSION)
    assert.deepEqual(
      res.ordered.map(c => c.id),
      ['secondary'],
    )
    assert.equal(res.failbackFromProviderId, null)
    router.recordSuccess('secondary', SESSION, { latencyMs: 40_000 })
  }
})

test('primary cooldown elapses: the session probes the half-open primary with the pin as its first failover hop', () => {
  const { clock, router } = failoverToSlowSecondary()
  clock.t += 120_000
  assert.equal(router.getProviderState('primary'), 'HALF_OPEN')
  const res = router.orderCandidates(POOL, SESSION)
  assert.deepEqual(
    res.ordered.map(c => c.id),
    ['primary', 'secondary'],
  )
  assert.equal(res.failbackFromProviderId, 'secondary')
  assert.equal(res.probeProviderId, 'primary')
  // Another pinned session while the probe is in flight keeps its pin (one probe, no stampede).
  router.recordSuccess('secondary', 'other-session', { latencyMs: 40_000 })
  const other = router.orderCandidates(POOL, 'other-session')
  assert.deepEqual(
    other.ordered.map(c => c.id),
    ['secondary'],
  )
  assert.equal(other.failbackFromProviderId, null)
  // The probe succeeds: primary closes, the session re-pins to it and stays there (deterministic, no flip-flop).
  router.recordSuccess('primary', SESSION, { latencyMs: 2_000 })
  assert.equal(router.getProviderState('primary'), 'CLOSED')
  assert.equal(router.getStickyProvider(SESSION), 'primary')
  for (let turn = 0; turn < 3; turn++) {
    clock.t += 5_000
    const next = router.orderCandidates(POOL, SESSION)
    assert.deepEqual(
      next.ordered.map(c => c.id),
      ['primary', 'secondary'],
    )
    assert.equal(next.failbackFromProviderId, null)
    router.recordSuccess('primary', SESSION, { latencyMs: 2_000 })
  }
})

test('primary recovered (closed by a sibling): the next ordering fails back instead of staying pinned forever', () => {
  const { clock, router } = failoverToSlowSecondary()
  clock.t += 121_000
  router.orderCandidates(POOL, 'sibling-session')
  router.recordSuccess('primary', 'sibling-session', { latencyMs: 2_000 })
  assert.equal(router.getProviderState('primary'), 'CLOSED')
  const res = router.orderCandidates(POOL, SESSION)
  assert.deepEqual(
    res.ordered.map(c => c.id),
    ['primary', 'secondary'],
  )
  assert.equal(res.failbackFromProviderId, 'secondary')
  assert.equal(res.probeProviderId, null)
})

test('closed primary with a trailing failure: pin holds unless the secondary is slower than the primary EWMA', () => {
  const clock = { t: 0 }
  const router = new ProviderCircuitBreakerRouter({ now: () => clock.t })
  // One retryable failure does not trip (threshold 3): primary stays CLOSED but recently failing.
  router.recordSuccess('primary', 'warm', { latencyMs: 5_000 })
  router.recordFailure('primary', { kind: 'server', status: 502 })
  assert.equal(router.getProviderState('primary'), 'CLOSED')
  // Fast secondary pin: KV-warm affinity holds against the recently failing primary (no thrash).
  router.recordSuccess('secondary', 'fast-pin', { latencyMs: 1_000 })
  const fast = router.orderCandidates(POOL, 'fast-pin')
  assert.deepEqual(
    fast.ordered.map(c => c.id),
    ['secondary', 'primary'],
  )
  assert.equal(fast.failbackFromProviderId, null)
  // Slow-but-streaming secondary pin never outranks the faster higher-priority primary.
  router.recordSuccess('secondary', 'slow-pin', { latencyMs: 60_000 })
  router.recordSuccess('secondary', 'slow-pin', { latencyMs: 60_000 })
  const slow = router.orderCandidates(POOL, 'slow-pin')
  assert.deepEqual(
    slow.ordered.map(c => c.id),
    ['primary', 'secondary'],
  )
  assert.equal(slow.failbackFromProviderId, 'secondary')
  // Once the failure ages out of the sliding window the primary is healthy again: every pin fails back.
  clock.t += 60_001
  const aged = router.orderCandidates(POOL, 'fast-pin')
  assert.deepEqual(
    aged.ordered.map(c => c.id),
    ['primary', 'secondary'],
  )
  assert.equal(aged.failbackFromProviderId, 'secondary')
})

test('equal-priority tier: a pin never flip-flops to an equally ranked healthy profile', () => {
  const router = new ProviderCircuitBreakerRouter({ now: () => 0 })
  const tier = [
    { id: 'a', priority: 5 },
    { id: 'b', priority: 5 },
    { id: 'c', priority: 1 },
  ]
  router.recordSuccess('b', SESSION, { latencyMs: 30_000 })
  router.recordSuccess('a', 'warm', { latencyMs: 1_000 })
  const res = router.orderCandidates(tier, SESSION)
  assert.deepEqual(
    res.ordered.map(c => c.id),
    ['b', 'a', 'c'],
  )
  assert.equal(res.failbackFromProviderId, null)
  // A lower-priority pin fails back to the healthy higher tier.
  router.recordSuccess('c', 'low', { latencyMs: 1_000 })
  const low = router.orderCandidates(tier, 'low')
  assert.deepEqual(
    low.ordered.map(c => c.id),
    ['a', 'c', 'b'],
  )
  assert.equal(low.failbackFromProviderId, 'c')
})
