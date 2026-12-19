import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { OriginBudgetBreaker } from '../src/server/boundary/transport/origin-budget-breaker.ts'
import {
  seedV9BreakerFromTransportDeadOrigins,
  v9TransportDeadOrigins,
  type V9PriorQuarantine,
} from '../src/server/engine/live-seam-helpers.ts'

const TARPIT = 'https://tarpit.example.test'
const REFUSED = 'https://refused.example.test'
const WALLED = 'https://walled.example.test'

function seed(prior: readonly V9PriorQuarantine[], approved: readonly string[]) {
  const breaker = new OriginBudgetBreaker()
  const events: Array<{ message: string; detail: Record<string, string | number> }> = []
  seedV9BreakerFromTransportDeadOrigins(
    breaker,
    v9TransportDeadOrigins(prior),
    approved,
    (message, detail) => events.push({ message, detail }),
  )
  return { breaker, events }
}

describe('V9PriorQuarantine.cause seeds the v9 origin breaker', () => {
  test("cause 'transport_timeout' pre-trips the breaker and emits one host.quarantined", () => {
    const prior: V9PriorQuarantine[] = [
      {
        origin: TARPIT,
        source: 'phase0_dead_host',
        reason: 'unreachable',
        cause: 'transport_timeout',
        detail: 'transport_error:TimeoutError',
      },
    ]
    const { breaker, events } = seed(prior, [TARPIT])
    assert.equal(breaker.check(TARPIT).quarantined, true)
    assert.equal(events.length, 1)
    assert.equal(events[0]!.detail.origin, TARPIT)
    assert.equal(seed([...prior, ...prior], [TARPIT]).events.length, 1, 'one event per origin')
  })

  test("a row whose detail reads 'timed out' without cause 'transport_timeout' never pre-trips", () => {
    const prior: V9PriorQuarantine[] = [
      {
        origin: REFUSED,
        source: 'phase0_dead_host',
        reason: 'unreachable',
        cause: 'fast_fail',
        detail: 'request timed out (timeout)',
      },
      {
        origin: WALLED,
        source: 'phase0_edge_protected',
        reason: 'edge_protected',
        cause: 'edge_protected',
        detail: 'edge wall timed out',
      },
    ]
    const { breaker, events } = seed(prior, [REFUSED, WALLED])
    assert.equal(breaker.check(REFUSED).quarantined, false)
    assert.equal(breaker.check(WALLED).quarantined, false)
    assert.deepEqual(events, [])
  })

  test('a transport_timeout verdict outside the approved scope is ignored', () => {
    const prior: V9PriorQuarantine[] = [
      {
        origin: TARPIT,
        source: 'phase0_dead_host',
        cause: 'transport_timeout',
        detail: 'transport_error:TimeoutError',
      },
    ]
    const { breaker, events } = seed(prior, [REFUSED])
    assert.equal(breaker.check(TARPIT).quarantined, false)
    assert.deepEqual(events, [])
  })
})
