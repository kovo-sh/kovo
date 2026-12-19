/**
 * @kernel
 * Canary-less custody Wave 1a: the small-domain state-transition custody bar lives in its own pure module
 * (`state-transition-types.ts`), keyed by the owner reads' `TransitionReadBinding`. These pins keep the two bindings
 * identical except for their one target leaf, and keep the exact REST `delta` leaf on the `rest_resource` bar (the
 * extraction must never weaken custody: dropping that leaf would let an unbound owner read discharge the transition).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { OWN_TARGET_DELTA } from '../src/server/kernel/causal/evaluator-stage-kit.ts'
import {
  TRANSITION_AFTER_WHOLE,
  TRANSITION_CUSTODY,
  TRANSITION_RE_READ,
  type TransitionReadBinding,
} from '../src/server/kernel/causal/state-transition-types.ts'

const BINDINGS: readonly TransitionReadBinding[] = ['rest_resource', 'form_origin']
const leafCodes = (b: TransitionReadBinding): readonly string[] =>
  TRANSITION_CUSTODY[b].of.map(n => n.code)

describe('state-transition custody bar', () => {
  test('is total over TransitionReadBinding and frozen', () => {
    assert.deepEqual(Object.keys(TRANSITION_CUSTODY).sort(), [...BINDINGS].sort())
    assert.ok(Object.isFrozen(TRANSITION_CUSTODY))
    for (const b of BINDINGS) assert.ok(Object.isFrozen(TRANSITION_CUSTODY[b]))
  })

  test('rest_resource keeps the exact REST delta leaf on the probe write', () => {
    const rest = TRANSITION_CUSTODY.rest_resource.of
    assert.ok(rest.includes(OWN_TARGET_DELTA))
    assert.deepEqual(OWN_TARGET_DELTA.leaf, {
      kind: 'delta',
      baseline: 'baseline',
      probe: 'write',
      readback: 'readback',
      churn: { kind: 'exact' },
    })
  })

  test('form_origin swaps only the target leaf for a write/readback origin binding', () => {
    const rest = TRANSITION_CUSTODY.rest_resource.of
    const form = TRANSITION_CUSTODY.form_origin.of
    assert.equal(rest.length, form.length)
    const same = (x: unknown, y: unknown): boolean => JSON.stringify(x) === JSON.stringify(y)
    const diff = rest.flatMap((n, i) => (same(n, form[i]) ? [] : [i]))
    assert.deepEqual(diff, [rest.indexOf(OWN_TARGET_DELTA)])
    const target = form[diff[0]!]!
    assert.ok(target.op === 'need')
    assert.deepEqual(target.leaf, { kind: 'same', a: 'write', b: 'readback', axis: ['origin'] })
    assert.ok(!(form as readonly unknown[]).includes(OWN_TARGET_DELTA))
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
