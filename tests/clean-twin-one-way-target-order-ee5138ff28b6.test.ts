/**
 * @kernel R3-05 rule 8 closed loop for P0 kernel-r305-psdk2-na-cluster-61d67220ec85-p0-8c03cd8c0b: two objects of one
 * route folded to one race operation, so one sequential order covered both. Clean-twin Family CN rebuilds that round
 * from the confirming race seeds; one shared object per run, or both orders of two objects, still confirms.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { loadAllCorpusSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import { CLEAN_TWIN_MUTATORS, mutatorCategoryOf } from '../scripts/lib/clean-twin-mutator.mts'
import {
  R305_CN_VARIANTS,
  retargetRace,
  type RaceTarget,
} from '../scripts/lib/clean-twin-mutators-r305-cn-one-way-target-order-ee5138ff28b6.mts'

const FAMILY = CLEAN_TWIN_MUTATORS.filter(
  m => mutatorCategoryOf(m.name) === 'r305_cn_one_way_target_order',
)
const SEEDS = loadAllCorpusSeeds().mixedOpRace
const seed = (id: string) => {
  const hit = SEEDS.find(s => s.fixture.endsWith(`#${id}`))
  assert.ok(hit, id)
  return hit.subject
}
const judge = (id: string, target: RaceTarget) => {
  const r = retargetRace(seed(id), target)
  assert.ok(r.applied)
  return evaluateFuzzSubject(r.mutated)
}
const assertUncovered = (v: ReturnType<typeof judge>): void => {
  assert.equal(v.confirmed, false)
  assert.match(String(v.rejectedBy), /^causal_boundary_uncontrolled\b/)
}
const CONFIRMED = { confirmed: true, rejectedBy: null }
const TWO_TWINS = 'c23-in-place-chain-tp'

test('@kernel clean twins: no race seed confirms once its slots name different objects in one order only', () => {
  assert.equal(FAMILY.length, R305_CN_VARIANTS.splitRaceTargets.length)
  assert.ok(SEEDS.length > 0)
  for (const { fixture, subject } of SEEDS)
    for (const m of FAMILY) {
      const r = m.mutate(subject)
      assert.ok(r.applied, fixture)
      const v = evaluateFuzzSubject(r.mutated)
      assert.equal(v.confirmed, false, `${fixture} ${String(m.variant)}`)
      assert.match(String(v.rejectedBy), /^causal_boundary_uncontrolled\b/, fixture)
    }
})

test('@kernel TP twin: one shared object per run confirms, fresh ids across runs included', () => {
  for (const id of [
    TWO_TWINS,
    'c08-early-refusal-tp',
    'r305-ppir-w0-twin-quiet-poisoning-after-runs-tp',
  ])
    assert.deepEqual(
      judge(id, run => `a1b2c3d${run}`),
      CONFIRMED,
      id,
    )
})

test('@kernel TP twin: two objects confirm once each goes first in some twin', () => {
  const swapped: RaceTarget = (run, slot, n) => `a1b2c3d${run === 2 ? n - 1 - slot : slot}`
  assert.deepEqual(judge(TWO_TWINS, swapped), CONFIRMED)
})

test('@kernel clean twin: a twin on other objects than the burst is no control for it', () => {
  // Burst: two objects; twins: both orders of two objects the burst never touched.
  const foreign: RaceTarget = (run, slot, n) =>
    run === 0 ? `a1b2c3d${slot}` : `9f8e7d6${run === 2 ? n - 1 - slot : slot}`
  assertUncovered(judge(TWO_TWINS, foreign))
  // Burst: one object twice; twins: that object first, then another one.
  const widened: RaceTarget = (run, slot) => `a1b2c3d${run === 0 ? 0 : slot}`
  assertUncovered(judge(TWO_TWINS, widened))
})
