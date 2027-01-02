// @kernel @fixes pmr-88cc4156a84e
/**
 * R3-05 closed loop: a `POST` at an object's address that may only add a child row never explains why an object a refused
 * `DELETE` "removed" is served again. Replays the corpus pin and mutator Family DP; the TP twins beside them put the object
 * itself back. Synthetic app only (<5s, $0).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import {
  MUTATOR_FAMILY_MODULE,
  R305_DP_VARIANTS,
} from '../scripts/lib/clean-twin-mutators-r305-dp-child-list-post-88cc4156a84e.mts'
import {
  evaluateSameTenantRefusedThenDone,
  type RefusedThenDoneInput,
} from '../src/server/kernel/oracles/same-tenant-refused-then-done.ts'

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly expectedRejectedBy: string | null
  readonly input: RefusedThenDoneInput
}
const pinsOf = (id: string): readonly Pin[] =>
  JSON.parse(readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'))
    .refusedThenDonePins
const PINS = [
  ...pinsOf('r305-rtd-removal-child-list-post-88cc4156a84e-fp'),
  ...pinsOf('r305-rtd-removal-child-post-answer-88cc4156a84e-fp'),
]

for (const p of PINS)
  test(`${p.side === 'tp' ? 'TP twin' : 'FP pin'}: ${p.id}`, () => {
    const v = evaluateSameTenantRefusedThenDone(p.input)
    assert.equal(v.confirmed, p.side === 'tp', v.reason)
    assert.equal(v.rejectedBy, p.expectedRejectedBy)
  })

const BASE = pinsOf('r305-rtd-removal-lent-sibling-views-01d8535fd414-fp').filter(
  p => p.side === 'tp',
)
for (const variant of R305_DP_VARIANTS.appendChildAtObject)
  test(`Family DP: appendChildAtObject(${variant}) rejects every confirming removal`, () => {
    assert.ok(BASE.length > 0)
    for (const { input } of BASE) {
      assert.equal(evaluateSameTenantRefusedThenDone(input).confirmed, true)
      const twin = MUTATOR_FAMILY_MODULE.factories.appendChildAtObject(variant)({
        ...{ kind: 'oracle_input', oracle: 'same_tenant_refused_then_done', input },
      })
      assert.ok(twin.applied && twin.mutated.kind === 'oracle_input')
      const v = evaluateSameTenantRefusedThenDone(twin.mutated.input as RefusedThenDoneInput)
      assert.equal(v.rejectedBy, 'readback_marker_not_observed')
    }
  })

test('Family DP is registered', () => {
  const registered = PARAMETERIZED_MUTATOR_VARIANTS.filter(m => m.name === 'appendChildAtObject')
  assert.deepEqual(
    registered.map(m => m.variant),
    [...R305_DP_VARIANTS.appendChildAtObject],
  )
  assert.equal(mutatorCategoryOf('appendChildAtObject'), 'r305_dp_child_list_post')
})
