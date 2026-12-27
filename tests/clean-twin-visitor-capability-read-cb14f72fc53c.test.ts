// @kernel @fixes pmr-cb14f72fc53c pmr-e085e56d03ee kernel-r305-agents-recall-cf-884ad0951937-p0-fc13c4315b
// @fixes kernel-r305-agents-recall-cf-884ad0951937-p0-c8819c0e9a
/**
 * R3-05 closed loop: an id a signed-out visitor was shown only behind an invite or share link is no public id, so it still
 * links the actor to the owner (mutator family `r305_cf_visitor_capability_read`). The same round whose visitor presents
 * no link still confirms.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { corpusCausalSeeds, evaluateEither } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_CF_CODE } from '../scripts/lib/clean-twin-mutators-r305-cf-visitor-capability-read-cb14f72fc53c.mts'
import {
  type FuzzSubject,
  mapStrings,
  subjectRoot,
  withRoot,
} from '../scripts/lib/clean-twin-subject.mts'
import { type CausalProofRequest, createKernel } from '../src/server/kernel/index.ts'

const LINK = 'causal_prior_grant_unproven:unattested_cross_tenant_link'
/** The kernel facade's own reason for a causal capsule's exact request. */
function reasonOf(s: FuzzSubject): string {
  const { causal } = subjectRoot(s) as { readonly causal: CausalProofRequest }
  const v = createKernel().evaluateCausalProof(causal)
  if (v.ok) return 'confirmed'
  return 'reason' in v.unsat ? String(v.unsat.reason) : v.unsat.code
}
const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  p => mutatorCategoryOf(p.name) === 'r305_cf_visitor_capability_read',
)
const mutants = corpusCausalSeeds().flatMap(({ fixture, subject }) =>
  points.flatMap(p => {
    const r = p.mutate(subject)
    return r.applied ? [{ label: `${fixture} ${p.variant}`, p, mutated: r.mutated }] : []
  }),
)

test('FP: an id shown only behind a visitor link still links the tenants, on every evaluator', () => {
  assert.equal(points.length, 5)
  assert.deepEqual(
    [...new Set(mutants.map(m => m.p.variant))],
    points.map(p => p.variant),
  )
  for (const { label, p, mutated } of mutants) {
    assert.equal(reasonOf(mutated), LINK, label)
    assert.equal(evaluateEither(mutated).confirmed, false, label)
    assert.equal(p.mutate(mutated).applied, false, 'never mutates twice')
  }
})

test('TP twin: the same rounds whose visitor presents no link still confirm', () => {
  for (const { label, mutated } of mutants) {
    const plain = mapStrings(subjectRoot(mutated), v => v.replaceAll(R305_CF_CODE, 'page'))
    assert.equal(reasonOf(withRoot(mutated, plain)), 'confirmed', label)
  }
})
