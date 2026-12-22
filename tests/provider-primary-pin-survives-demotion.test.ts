/**
 * Proof (P1 candidate): a transient fault that only DEMOTES the higher-priority primary (no circuit trip) must never
 * release a session's KV-warm sticky pin on that primary. Fallback-pin failback exists for sessions pinned to a
 * lower-priority FALLBACK; a pin on the primary is not a fallback pin. Pure router, injectable clock.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { RUN_SHARED_COOLDOWN_POLICY } from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import { ProviderCircuitBreakerRouter } from '../src/server/engine/provider-circuit-breaker.ts'

const POOL = [{ id: 'primary' }, { id: 'secondary' }] as const
const SESSION = { sessionId: 'run-1:asset-1:main' }

function runShared() {
  const clock = { t: 9_000_000 }
  const router = new ProviderCircuitBreakerRouter({
    ...RUN_SHARED_COOLDOWN_POLICY,
    now: () => clock.t,
  })
  return { clock, router }
}

/** Session served by `primary` for longer than `fallbackPinMaxMs`; a sibling hunter then hits one 429 on primary. */
function agedPrimaryPinThenSiblingFault() {
  const env = runShared()
  const { clock, router } = env
  router.recordSuccess('secondary', undefined, { latencyMs: 4_000 })
  router.recordSuccess('primary', SESSION, { latencyMs: 4_000 })
  clock.t += RUN_SHARED_COOLDOWN_POLICY.fallbackPin.fallbackPinMaxMs + 10_000
  router.recordSuccess('primary', SESSION, { latencyMs: 4_000 })
  assert.equal(router.getStickyProvider(SESSION), 'primary')
  clock.t += 1
  router.recordFailure('primary', { kind: 'rate_limited', startedAtMs: clock.t })
  assert.equal(
    router.getProviderState('primary'),
    'CLOSED',
    'one episode demotes without tripping the circuit',
  )
  return env
}

test('a demotion of the primary never moves an aged sticky pin off the primary', () => {
  const { router } = agedPrimaryPinThenSiblingFault()
  const routed = router.orderCandidates(POOL, SESSION)
  assert.deepEqual(routed.failbackDemoted, { profileId: 'primary', toProfileId: 'secondary' })
  assert.equal(
    routed.failbackReleased,
    null,
    'a pin on the higher-priority primary is not a fallback pin',
  )
  assert.equal(routed.ordered[0]?.id, 'primary', 'the routable KV-warm pin keeps leading')
  assert.equal(router.getStickyProvider(SESSION), 'primary')
})

test('clean twin: a fresh (unpinned) session follows the demotion to the healthy secondary', () => {
  const { router } = agedPrimaryPinThenSiblingFault()
  const routed = router.orderCandidates(POOL, { sessionId: 'run-1:asset-2:main' })
  assert.deepEqual(
    routed.ordered.map(c => c.id),
    ['secondary', 'primary'],
  )
  assert.equal(routed.failbackReleased, null)
})
