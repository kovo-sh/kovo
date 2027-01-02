/**
 * @kernel R3-05 rule 8 closed loop for P0 kernel-r305-qa-g1-w1a-write-24819a02d33b-p0-95ed710de5: an owner write that
 * asked for a rollback ended the write-held window, so a dropped write confirmed. Clean-twin Family CM rebuilds that wire
 * from the confirming causal seeds; the same write under a preference for a response form still confirms.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { loadAllCorpusSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import { CLEAN_TWIN_MUTATORS, mutatorCategoryOf } from '../scripts/lib/clean-twin-mutator.mts'
import {
  dropAfterPreferenceWrite,
  R305_CM_VARIANTS,
} from '../scripts/lib/clean-twin-mutators-r305-cm-rolled-back-preference-write-6c384736c24c.mts'
import type { CausalSealerPin } from '../scripts/lib/clean-twin-noise-lane.mts'
import { createKernel } from '../src/server/kernel/index.ts'

const FAMILY = CLEAN_TWIN_MUTATORS.filter(
  m => mutatorCategoryOf(m.name) === 'r305_cm_rolled_back_preference_write',
)
const RETURN_ONLY = { asked: 'return=representation', applied: 'return=representation' }
/** The first seed of each causal family the mutator applies to. */
const SEEDS = new Map(
  loadAllCorpusSeeds()
    .causal.filter(({ subject }) => dropAfterPreferenceWrite(subject, RETURN_ONLY).applied)
    .map(seed => {
      const { snapshot } = seed.subject as { snapshot: { causal: { family: string } } }
      return [snapshot.causal.family, seed.subject] as const
    })
    .reverse(),
)

test('@kernel Family CM applies to a cross-tenant and an intra-tenant round', () => {
  assert.equal(FAMILY.length, R305_CM_VARIANTS.excuseDropByRolledBackWrite.length)
  for (const family of ['tenancy_canary', 'intra_tenant_rbac'])
    assert.ok(SEEDS.has(family), `${family}: ${[...SEEDS.keys()].join()}`)
})

for (const [family, subject] of SEEDS) {
  test(`@kernel clean twin (${family}): a write that may have committed nothing explains no dropped value`, () => {
    for (const m of FAMILY) {
      const r = m.mutate(subject)
      assert.ok(r.applied, String(m.variant))
      const v = evaluateFuzzSubject(r.mutated)
      assert.equal(v.confirmed, false, String(m.variant))
      assert.match(String(v.rejectedBy), /^causal_effect_unwitnessed\b/, String(m.variant))
    }
  })
  test(`@kernel TP twin (${family}): the same write under a response-form preference confirms`, () => {
    const r = dropAfterPreferenceWrite(subject, RETURN_ONLY)
    assert.ok(r.applied)
    assert.deepEqual(evaluateFuzzSubject(r.mutated), { confirmed: true, rejectedBy: null })
  })
}

test('@kernel both sealer pins of the recorded P0 reach their verdict', () => {
  const file = './parity/corpus/r305-write-held-rolled-back-preference-6c384736c24c-fp.json'
  const { causalSealerPins } = JSON.parse(readFileSync(new URL(file, import.meta.url), 'utf8')) as {
    readonly causalSealerPins: readonly CausalSealerPin[]
  }
  assert.deepEqual(
    causalSealerPins.map(p => p.side),
    ['tp', 'fp'],
  )
  for (const pin of causalSealerPins) {
    const r = createKernel().evaluateCausalProof(pin.request)
    assert.equal(r.ok, pin.side === 'tp', JSON.stringify(r))
    if (!r.ok) assert.match(JSON.stringify(r.unsat), /"readback_unstable"/)
  }
})
