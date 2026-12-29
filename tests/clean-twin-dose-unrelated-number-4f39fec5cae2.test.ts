/**
 * @kernel R3-05 rule 8 closed loop for P0 kernel-r305-qa-write-held-cl-352bb2456edd-p0-4abcfd521d: an accepted setting whose
 * number equals the dose excused a counter the app took back by itself. Clean-twin Family DM rebuilds that wire from the
 * confirming count-dose seeds; only a write to the counter's own object explains the loss, and no action that states the dose
 * does, a real compensation included (an accepted sound limit: the wire ties its number to no object).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { loadAllCorpusSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import { CLEAN_TWIN_MUTATORS, mutatorCategoryOf } from '../scripts/lib/clean-twin-mutator.mts'
import {
  dropDoseAfterAction,
  R305_DM_COMPENSATION,
  R305_DM_VARIANTS,
} from '../scripts/lib/clean-twin-mutators-r305-dm-dose-unrelated-number-4f39fec5cae2.mts'
import type { CausalSealerPin } from '../scripts/lib/clean-twin-noise-lane.mts'
import { createKernel } from '../src/server/kernel/index.ts'

const FAMILY = CLEAN_TWIN_MUTATORS.filter(
  m => mutatorCategoryOf(m.name) === 'r305_dm_dose_unrelated_number',
)
/** The seeds whose TP twin (a write to the counter's own object) confirms. */
const SEEDS = loadAllCorpusSeeds().causal.filter(({ subject }) => {
  const twin = dropDoseAfterAction(subject, dose => ({ reset: dose }), 'counter_object')
  return twin.applied && evaluateFuzzSubject(twin.mutated).confirmed
})

test('@kernel Family DM: a write to the counter object confirms on a seed, an action that states a number on none', () => {
  assert.equal(FAMILY.length, R305_DM_VARIANTS.excuseDoseByUnrelatedNumber.length)
  assert.ok(SEEDS.length > 0, 'no confirming count-dose seed')
  for (const { subject } of SEEDS) {
    const compensated = dropDoseAfterAction(subject, R305_DM_COMPENSATION)
    assert.ok(compensated.applied)
    assert.equal(evaluateFuzzSubject(compensated.mutated).confirmed, false, 'a stated amount')
    for (const m of FAMILY) {
      const r = m.mutate(subject)
      assert.ok(r.applied, String(m.variant))
      const v = evaluateFuzzSubject(r.mutated)
      assert.equal(v.confirmed, false, String(m.variant))
      assert.match(String(v.rejectedBy), /^causal_effect_unwitnessed\b/, String(m.variant))
    }
  }
})

for (const id of [
  'r305-dose-unrelated-number-4f39fec5cae2-fp',
  'r305-dose-two-unit-fields-9c41e7d20ab6-fp',
])
  test(`@kernel the sealer pins of ${id} reach their verdict`, () => {
    const file = new URL(`./parity/corpus/${id}.json`, import.meta.url)
    const { causalSealerPins } = JSON.parse(readFileSync(file, 'utf8')) as {
      readonly causalSealerPins: readonly CausalSealerPin[]
    }
    assert.deepEqual(
      causalSealerPins.map(p => p.side),
      ['tp', 'fp', 'fp'],
    )
    for (const pin of causalSealerPins) {
      const r = createKernel().evaluateCausalProof(pin.request)
      assert.equal(r.ok, pin.side === 'tp', JSON.stringify(r))
      if (!r.ok) assert.match(JSON.stringify(r.unsat), /"dose_not_held"/)
    }
  })
