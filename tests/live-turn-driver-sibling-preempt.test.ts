/**
 * Sibling-stall preemption never aborts a turn's LAST routed profile.
 *
 * Incident class: a sibling's stall trip preempted an attempt whose turn had no healthy failover profile left, so the
 * preempt exhausted the route instantly and crashed the cell (`root_failed`). A sibling is preempted only when its turn
 * still has a routable (non-cooling, non-hard-failed) failover hop; otherwise it runs to completion / its own timeout.
 * Deterministic: injected-clock circuit router, no network, no timers.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import {
  preemptSilentSiblings,
  type InFlightAttempt,
} from '../src/server/engine/live-turn-sibling-preempt.ts'
import { ProviderCircuitBreakerRouter } from '../src/server/runtime/llm/provider-circuit.ts'

const TRIP_AT_MS = 10_000

function router() {
  const clock = { t: TRIP_AT_MS }
  return new ProviderCircuitBreakerRouter({
    ...ProviderCircuitBreakerRouter.RUN_SHARED_COOLDOWN_POLICY,
    now: () => clock.t,
  })
}

function attempt(
  failoverProfileIds: readonly string[],
  overrides: Partial<InFlightAttempt> = {},
): InFlightAttempt {
  return {
    controller: new AbortController(),
    startedAtMs: TRIP_AT_MS - 3_833,
    preemptible: true,
    failoverProfileIds,
    live: false,
    preempted: false,
    permitAtMs: TRIP_AT_MS - 3_833,
    maxEventLoopDelayMs: null,
    ...overrides,
  }
}

/** The run-shared policy trips on two independent stalls (one stall never cools a profile run-wide). */
function tripStall(circuit: ProviderCircuitBreakerRouter, profileId: string): void {
  circuit.recordFailure(profileId, { kind: 'stall_timeout', isStallTimeout: true })
  circuit.recordFailure(profileId, { kind: 'stall_timeout', isStallTimeout: true })
  assert.equal(circuit.getProviderState(profileId), 'OPEN')
}

const routableVia =
  (circuit: ProviderCircuitBreakerRouter, hardFailed: ReadonlySet<string> = new Set()) =>
  (id: string): boolean =>
    circuit.getProviderState(id) !== 'OPEN' && !hardFailed.has(id)

test('with a healthy alternate profile, a sibling stall preempts the silent attempt so it fails over early', () => {
  const circuit = router()
  tripStall(circuit, 'stalled')
  const sibling = attempt(['backup'])
  const count = preemptSilentSiblings(
    new Map([['stalled', new Set([sibling])]]),
    'stalled',
    TRIP_AT_MS,
    routableVia(circuit),
  )
  assert.equal(count, 1)
  assert.equal(sibling.preempted, true)
  assert.equal(sibling.controller.signal.aborted, true)
  assert.match(String((sibling.controller.signal.reason as Error).message), /Preempted/)
})

test('on the last routed profile (no failover hops left), a sibling stall never preempts the in-flight attempt', () => {
  const circuit = router()
  tripStall(circuit, 'stalled')
  const lastHop = attempt([])
  const count = preemptSilentSiblings(
    new Map([['stalled', new Set([lastHop])]]),
    'stalled',
    TRIP_AT_MS,
    routableVia(circuit),
  )
  assert.equal(count, 0)
  assert.equal(lastHop.preempted, false)
  assert.equal(
    lastHop.controller.signal.aborted,
    false,
    'the attempt runs on to its own completion / timeout',
  )
})

test('remaining failover hops that are all cooling or hard-failed are not a healthy alternate: no preemption', () => {
  const circuit = router()
  tripStall(circuit, 'stalled')
  tripStall(circuit, 'cooling')
  const sibling = attempt(['cooling', 'quota-dead', 'stalled'])
  const inFlight = new Map([['stalled', new Set([sibling])]])
  assert.equal(
    preemptSilentSiblings(
      inFlight,
      'stalled',
      TRIP_AT_MS,
      routableVia(circuit, new Set(['quota-dead'])),
    ),
    0,
  )
  assert.equal(sibling.controller.signal.aborted, false)

  // One healthy hop among the dead ones re-enables early failover.
  const withHealthy = attempt(['cooling', 'quota-dead', 'healthy'])
  const count = preemptSilentSiblings(
    new Map([['stalled', new Set([withHealthy])]]),
    'stalled',
    TRIP_AT_MS,
    routableVia(circuit, new Set(['quota-dead'])),
  )
  assert.equal(count, 1)
  assert.equal(withHealthy.controller.signal.aborted, true)
})

test('existing exclusions still hold: live, non-preemptible, already-preempted, and post-trip attempts are untouched', () => {
  const circuit = router()
  tripStall(circuit, 'stalled')
  const exempt = [
    attempt(['backup'], { live: true }),
    attempt(['backup'], { preemptible: false }),
    attempt(['backup'], { preempted: true }),
    attempt(['backup'], { startedAtMs: TRIP_AT_MS }),
  ]
  const count = preemptSilentSiblings(
    new Map([['stalled', new Set(exempt)]]),
    'stalled',
    TRIP_AT_MS,
    routableVia(circuit),
  )
  assert.equal(count, 0)
  assert.ok(exempt.every(a => !a.controller.signal.aborted))
})
