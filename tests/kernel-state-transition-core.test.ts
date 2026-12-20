/**
 * @kernel
 * Canary-less custody Wave 1a: the small-domain state-transition custody bar lives in its own pure module
 * (`state-transition-types.ts`), keyed by the owner reads' `TransitionReadBinding`. These pins keep the two bindings
 * identical. CC-R3 lifts the exact REST `delta` leaf off the bar to `TRANSITION_REST_DELTA` (owed by every REST read
 * with a JSON state, never by a self existence's `404`); a `rest_resource` read keeps the delta's binding through
 * DJ-3 `restActionReadbackUnbound` (one REST resource key, or the entity's own action), so an unbound read never discharges
 * the transition (end to end: `tests/cc-r3-html-dom-target.test.ts`, `tests/pgt-d-small-domain-delta-witness.test.ts`).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { OWN_TARGET_DELTA } from '../src/server/kernel/causal/evaluator-stage-kit.ts'
import {
  TRANSITION_AFTER_WHOLE,
  TRANSITION_CUSTODY,
  TRANSITION_RE_READ,
  TRANSITION_REST_DELTA,
  type TransitionReadBinding,
} from '../src/server/kernel/causal/state-transition-types.ts'
import { restActionReadbackUnbound } from '../src/server/kernel/causal/rest-action-binding.ts'

const BINDINGS: readonly TransitionReadBinding[] = ['rest_resource', 'form_origin']
const leafCodes = (b: TransitionReadBinding): readonly string[] =>
  TRANSITION_CUSTODY[b].of.map(n => n.code)

describe('state-transition custody bar', () => {
  test('is total over TransitionReadBinding and frozen', () => {
    assert.deepEqual(Object.keys(TRANSITION_CUSTODY).sort(), [...BINDINGS].sort())
    assert.ok(Object.isFrozen(TRANSITION_CUSTODY))
    for (const b of BINDINGS) assert.ok(Object.isFrozen(TRANSITION_CUSTODY[b]))
  })

  test('rest_resource no longer carries the exact REST delta; it moves to TRANSITION_REST_DELTA', () => {
    for (const b of BINDINGS)
      assert.ok(!(TRANSITION_CUSTODY[b].of as readonly unknown[]).includes(OWN_TARGET_DELTA), b)
    assert.equal(TRANSITION_REST_DELTA, OWN_TARGET_DELTA)
    assert.deepEqual(TRANSITION_REST_DELTA.leaf, {
      kind: 'delta',
      baseline: 'baseline',
      probe: 'write',
      readback: 'readback',
      churn: { kind: 'exact' },
    })
  })

  test('both bindings share one bar binding the readback to the probe origin', () => {
    assert.equal(TRANSITION_CUSTODY.rest_resource, TRANSITION_CUSTODY.form_origin)
    const origin = TRANSITION_CUSTODY.rest_resource.of.find(
      n => n.op === 'need' && n.leaf.kind === 'same' && n.leaf.a === 'write',
    )
    assert.ok(origin?.op === 'need')
    assert.deepEqual(origin.leaf, { kind: 'same', a: 'write', b: 'readback', axis: ['origin'] })
    assert.equal(origin.code, 'round_readback_unbound')
    assert.equal(typeof restActionReadbackUnbound, 'function')
  })

  test('every binding pins order, observer, outsider, whole baseline and both quiet windows', () => {
    for (const b of BINDINGS) {
      const codes = leafCodes(b)
      for (const code of [
        'round_baseline_precedes_create',
        'round_write_precedes_baseline',
        'round_readback_precedes_write',
        'round_readback_unbound',
        'effect_observer_is_actor',
        'effect_entity_self_created',
        'transition_outsider_is_owner',
        'effect_baseline_not_whole',
        'effect_entity_regranted',
        'effect_window_intruded',
      ])
        assert.ok(codes.includes(code), `${b}: ${code}`)
    }
  })

  test('the field owner-after and the cited re-read bars stay whole and bound', () => {
    assert.deepEqual(TRANSITION_AFTER_WHOLE.leaf, { kind: 'whole', a: 'readback' })
    assert.deepEqual(
      TRANSITION_RE_READ.of.map(n => n.code),
      [
        'transition_check_precedes_baseline',
        'transition_write_precedes_check',
        'transition_check_unbound',
        'transition_check_not_whole',
      ],
    )
  })
})
