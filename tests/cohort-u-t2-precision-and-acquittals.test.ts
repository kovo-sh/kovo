/**
 * Rung 1 (hermetic, `$0`): a same-entity conviction that states its `primaryEntity` is held to it, and an exclusion with no
 * witnessed effect says what the wire showed.
 *
 *   1. `namesEntity` reads identifiers, `entityGapOf` the executable text of the restriction spans alone.
 *   2. Runs closed for real over the provider transport: a restriction on another entity is sent back once, then dropped
 *      (CLEAN); one on the convicted entity is judged, at once or after the one correction (TP).
 *   3. No other label is asked for an entity.
 *   4. `exclusionDetailOf` for `unwitnessed_source_only`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { exclusionDetailOf } from '../src/server/verify/policy-corroboration/unified-intake.ts'

describe('4. an unwitnessed exclusion says what the wire showed', () => {
  const entry = { kind: 'excluded', sourceLeadRef: 'lead-1', absorbed: [] } as const
  const detailOf = (
    wire: Extract<
      Parameters<typeof exclusionDetailOf>[0],
      { reason: 'unwitnessed_source_only' }
    >['wire'],
  ) => exclusionDetailOf({ ...entry, reason: 'unwitnessed_source_only', wire })

  test('a served answer that proves nothing, and a refused probe with its own reason', () => {
    assert.equal(
      detailOf({
        ...{ kind: 'source_only', bearing: 'wire_only' },
        witness: { kind: 'served_only', probeExchangeId: 'p', status: 200 },
      }),
      'unwitnessed_source_only: 200, and nothing recorded shows the claimed effect',
    )
    assert.equal(
      detailOf({ kind: 'refused', reason: 'probe_not_served', detail: 'status 500' }),
      'probe_not_served: status 500',
    )
  })

  test('CLEAN: a reason that says it all still has no detail', () => {
    for (const reason of [
      'highest_ranked_actor_only',
      'already_acquitted',
      'already_judged',
    ] as const)
      assert.equal(exclusionDetailOf({ ...entry, reason }), null)
  })
})
