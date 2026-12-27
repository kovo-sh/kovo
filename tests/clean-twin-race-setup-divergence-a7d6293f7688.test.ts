/**
 * @kernel R3-05 rule 8 closed loop for P0s pmr-a7d6293f7688, kernel-r305-qa-lane-c-race-f-cdeb9d405f49-p0-a466f1f856 and
 * kernel-r305-qa-lane-c-race-f-cdeb9d405f49-p0-a79c1f01a3: a race burst whose fresh object started from another state
 * than its twins'. Clean-twin Family CP rebuilds each round from the confirming fresh-object race seeds.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { loadAllCorpusSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import { CLEAN_TWIN_MUTATORS, mutatorCategoryOf } from '../scripts/lib/clean-twin-mutator.mts'
import { R305_CP_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-cp-race-setup-divergence-a7d6293f7688.mts'

const FAMILY = CLEAN_TWIN_MUTATORS.filter(
  m => mutatorCategoryOf(m.name) === 'r305_cp_race_setup_divergence',
)
const SEEDS = loadAllCorpusSeeds().mixedOpRace
const FRESH = ['race-fresh-object-tp', 'race-fresh-object-policy-first-tp']

test('@kernel TP twin: the fresh-object race seeds confirm unmutated', () => {
  for (const id of FRESH) {
    const hit = SEEDS.find(s => s.fixture.endsWith(`#${id}`))
    assert.ok(hit, id)
    assert.deepEqual(evaluateFuzzSubject(hit.subject), { confirmed: true, rejectedBy: null }, id)
  }
})

test('@kernel clean twins: no race seed confirms once its last run was set up in another state', () => {
  assert.equal(FAMILY.length, R305_CP_VARIANTS.divergeRaceSetup.length)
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
    assert.ok(applied >= FRESH.length, String(m.variant))
  }
})
