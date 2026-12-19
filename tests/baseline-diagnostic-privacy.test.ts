/**
 * Baseline-id diagnostics carry facts only: the masked shape (character class + length) and the refusing rule, never
 * the raw id value, for every ineligibility rule.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  adoptedBaselineIneligibleHint,
  baselineIdIneligibility,
  ineligibleBaselineIdFacts,
} from '../src/server/verify/inline/live-tenancy-baseline-helpers.ts'

const CASES: ReadonlyArray<readonly [string, string]> = [
  ['48213', 'numeric_id_ineligible'],
  ['unauthenticated', 'generic_id_ineligible'],
  ['zq/x?y#w!v', 'id_shape_ineligible'],
  ['qwertyuiop', 'low_entropy_id_ineligible'],
  ['abababababab', 'low_entropy_id_ineligible'],
]

test('facts and hints never echo the raw id', () => {
  for (const [id, rule] of CASES) {
    assert.equal(baselineIdIneligibility(id), rule)
    const facts = ineligibleBaselineIdFacts(id)
    assert.equal(facts.rule, rule)
    assert.match(facts.shape, /^(?:digits|string)\(\d+\)$/)
    assert.equal(facts.shape.includes(id), false)
    const hint = adoptedBaselineIneligibleHint(id, 'step-2')
    assert.equal(hint.includes(id), false, `hint for rule ${rule} must not echo the id`)
    assert.ok(hint.includes(rule) && hint.includes(facts.shape) && hint.includes('step-2'))
  }
})
