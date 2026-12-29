/**
 * @kernel R3-05 rule 8 closed loop for the four P0s of kernel-r305-qa-lane-c-race-f-cdeb9d405f49 (738738998e, c38ed46522,
 * bcc2a58475, a384805e4a): a race burst whose fresh object is not proven to start from its twins' state. Clean-twin
 * Family DP rebuilds each round from the confirming race seeds whose runs each create their own object.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { loadAllCorpusSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import { CLEAN_TWIN_MUTATORS, mutatorCategoryOf } from '../scripts/lib/clean-twin-mutator.mts'
import { R305_DP_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-dp-race-setup-unproven-mint-a65e5fc173c8.mts'

const FAMILY = CLEAN_TWIN_MUTATORS.filter(
  m => mutatorCategoryOf(m.name) === 'r305_dp_race_setup_unproven_mint',
)
const SEEDS = loadAllCorpusSeeds().mixedOpRace
const FRESH = [
  'race-fresh-object-tp',
  'race-fresh-object-policy-first-tp',
  'race-create-location-equal-capacity-tp',
  'race-every-run-on-itself-tp',
  'race-created-in-collection-tp',
]

test('@kernel TP twin: the race seeds that create an object per run confirm unmutated', () => {
  for (const id of FRESH) {
    const hit = SEEDS.find(s => s.fixture.endsWith(`#${id}`))
    assert.ok(hit, id)
    assert.deepEqual(evaluateFuzzSubject(hit.subject), { confirmed: true, rejectedBy: null }, id)
  }
})

test('@kernel clean twins: no race seed confirms once its objects are not proven to start alike', () => {
  assert.equal(FAMILY.length, R305_DP_VARIANTS.unproveRaceMint.length)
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
