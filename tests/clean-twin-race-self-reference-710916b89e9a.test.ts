/**
 * @kernel R3-05 rule 8 closed loop for P0 kernel-r305-qa-gap-c-race-sm-ec9f4a7db601-p0-2619ccd319: a race burst that
 * relates one object to itself while its twins relate another object to that one. Clean-twin Family CT rebuilds the
 * round from the confirming race seeds whose runs each address their own object.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { loadAllCorpusSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import { CLEAN_TWIN_MUTATORS, mutatorCategoryOf } from '../scripts/lib/clean-twin-mutator.mts'
import { R305_CT_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-ct-race-self-reference-710916b89e9a.mts'

const FAMILY = CLEAN_TWIN_MUTATORS.filter(
  m => mutatorCategoryOf(m.name) === 'r305_ct_race_self_reference',
)
const SEEDS = loadAllCorpusSeeds().mixedOpRace
const OWN_OBJECT = ['race-fresh-object-tp', 'race-every-run-on-itself-tp']

test('@kernel TP twin: the race seeds with one object per run confirm unmutated', () => {
  for (const id of OWN_OBJECT) {
    const hit = SEEDS.find(s => s.fixture.endsWith(`#${id}`))
    assert.ok(hit, id)
    assert.deepEqual(evaluateFuzzSubject(hit.subject), { confirmed: true, rejectedBy: null }, id)
  }
})

test('@kernel clean twins: no race seed confirms once every run refers to the object of the burst', () => {
  assert.equal(FAMILY.length, R305_CT_VARIANTS.referBurstObject.length)
  for (const m of FAMILY) {
    let applied = 0
    for (const { fixture, subject } of SEEDS) {
      const r = m.mutate(subject)
      if (!r.applied) continue
      applied++
      const v = evaluateFuzzSubject(r.mutated)
      assert.equal(v.confirmed, false, `${fixture} ${String(m.variant)}`)
      assert.match(String(v.rejectedBy), /^causal_boundary_uncontrolled\b/, fixture)
    }
    assert.ok(applied >= OWN_OBJECT.length, String(m.variant))
  }
})
