/**
 * Sticky per-session provider pinning (KV-cache preservation): once a worker session fails over from profile A to
 * a healthy profile B and builds a warm KV cache there, it stays on B after A recovers (no cache-busting mid-session
 * failback). It leaves B only when B itself fails, and a brand-new session (no pin) routes to the recovered A at its
 * spawn boundary once A's run-shared failback demotion expires; an in-flight session whose fallback pin outlived
 * `fallbackPinMaxMs` returns to the healthy, undemoted A at its next turn boundary. Pure router, injectable clock.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { ProviderCircuitBreakerRouter } from '../src/server/engine/provider-circuit-breaker.ts'

const WORKER = 'run_1:asset_a:worker_1'
const POOL = [{ id: 'profile-a' }, { id: 'profile-b' }] as const

function ids(res: { ordered: readonly { id: string }[] }): string[] {
  return res.ordered.map(c => c.id)
}

/** Worker starts on A, A trips on 429s (rate-limit cooldown), the worker fails over to B, which serves and pins it. */
function failoverToB() {
  const clock = { t: 1_000_000 }
  const router = new ProviderCircuitBreakerRouter({
    now: () => clock.t,
    ...ProviderCircuitBreakerRouter.RUN_SHARED_COOLDOWN_POLICY,
  })
  assert.deepEqual(ids(router.orderCandidates(POOL, WORKER)), ['profile-a', 'profile-b'])
  router.recordSuccess('profile-a', WORKER)
  for (let i = 0; i < 10 && router.getProviderState('profile-a') !== 'OPEN'; i++) {
    router.recordFailure('profile-a', { kind: 'rate_limited', status: 429, retryAfterMs: 30_000 })
    clock.t += 5_000
  }
  assert.equal(router.getProviderState('profile-a'), 'OPEN')
  assert.deepEqual(ids(router.orderCandidates(POOL, WORKER)), ['profile-b'])
  router.recordSuccess('profile-b', WORKER)
  assert.equal(router.getStickyProvider(WORKER), 'profile-b')
  return { clock, router }
}

/** Let A's cooldown elapse and close it via a sibling's successful probe: A is fully healthy again. */
function recoverA(clock: { t: number }, router: ProviderCircuitBreakerRouter): void {
  clock.t += router.cooldownRemainingMs('profile-a') + 1
  assert.equal(router.getProviderState('profile-a'), 'HALF_OPEN')
  router.orderCandidates(POOL, 'probe-sibling')
  router.recordSuccess('profile-a', 'probe-sibling')
  assert.equal(router.getProviderState('profile-a'), 'CLOSED')
}

test('pin 1: A cooldown expires (half-open or closed) -> the worker stays on its KV-warm profile B', () => {
  const { clock, router } = failoverToB()
  clock.t += router.cooldownRemainingMs('profile-a') + 1
  assert.equal(router.getProviderState('profile-a'), 'HALF_OPEN')
  const halfOpen = router.orderCandidates(POOL, WORKER)
  assert.deepEqual(ids(halfOpen), ['profile-b', 'profile-a'])
  assert.equal(halfOpen.probeProviderId, null, 'the worker never spends its turn probing A')
  router.recordSuccess('profile-b', WORKER)

  router.orderCandidates(POOL, 'probe-sibling')
  router.recordSuccess('profile-a', 'probe-sibling')
  assert.equal(router.getProviderState('profile-a'), 'CLOSED')
  for (let turn = 0; turn < 5; turn++) {
    clock.t += 60_000
    assert.deepEqual(ids(router.orderCandidates(POOL, WORKER)), ['profile-b', 'profile-a'])
    router.recordSuccess('profile-b', WORKER)
  }
  assert.equal(router.getStickyProvider(WORKER), 'profile-b')
})

test('pin 2: B then fails while A is healthy -> the worker cleanly fails over to A (no dead end)', () => {
  const { clock, router } = failoverToB()
  recoverA(clock, router)
  // A transient B failure: A is the very next hop of the same turn, and its success re-pins the worker to A.
  router.recordFailure('profile-b', { kind: 'rate_limited', status: 429, retryAfterMs: 30_000 })
  const sameTurn = router.orderCandidates(POOL, WORKER)
  assert.deepEqual(ids(sameTurn), ['profile-b', 'profile-a'])
  router.recordSuccess('profile-a', WORKER)
  assert.equal(router.getStickyProvider(WORKER), 'profile-a')
  assert.deepEqual(ids(router.orderCandidates(POOL, WORKER)), ['profile-a', 'profile-b'])

  // B tripped open: it is shed outright and the worker routes straight to A.
  const other = 'run_1:asset_a:worker_2'
  router.recordSuccess('profile-b', other)
  for (let i = 0; i < 10 && router.getProviderState('profile-b') !== 'OPEN'; i++) {
    router.recordFailure('profile-b', { kind: 'rate_limited', status: 429, retryAfterMs: 30_000 })
    clock.t += 5_000
  }
  assert.equal(router.getProviderState('profile-b'), 'OPEN')
  const shed = router.orderCandidates(POOL, other)
  assert.deepEqual(ids(shed), ['profile-a'])
  assert.equal(shed.allOpenFallback, false)
})

test('pin 3: a brand-new sibling worker routes to A once its failback demotion expires', () => {
  const { clock, router } = failoverToB()
  recoverA(clock, router)
  const fresh = 'run_1:asset_b:worker_9'
  assert.equal(router.getStickyProvider(fresh), null)
  // A closed circuit is not a failback target while A's (sticky) demotion holds: one run-shared state machine.
  const demoted = router.orderCandidates(POOL, fresh)
  assert.deepEqual(
    ids(demoted),
    ['profile-b', 'profile-a'],
    'a demoted profile stays a routable last hop',
  )
  assert.deepEqual(demoted.failbackDemoted, { profileId: 'profile-a', toProfileId: 'profile-b' })
  clock.t += ProviderCircuitBreakerRouter.RUN_SHARED_COOLDOWN_POLICY.failback!.stickyCooldownMs
  const recovered = router.orderCandidates(POOL, fresh)
  assert.deepEqual(ids(recovered), ['profile-a', 'profile-b'])
  assert.equal(recovered.failbackDemoted, null)
  router.recordSuccess('profile-a', fresh)
  assert.equal(router.getStickyProvider(fresh), 'profile-a')
  // The in-flight worker's fallback pin is now older than `fallbackPinMaxMs` with A healthy and undemoted: its next
  // turn boundary releases the pin and routes it back to A (the sibling's choice never moved it mid-turn).
  const released = router.orderCandidates(POOL, WORKER)
  assert.deepEqual(ids(released), ['profile-a', 'profile-b'])
  assert.equal(released.failbackReleased?.reason, 'pin_age')
  assert.equal(router.getStickyProvider(WORKER), null)
})
