// @kernel @fixes kernel-r305-c60-be83cb1ef4-p-bebabd71fa70-p0-ad28b0c61a
/**
 * R3-05 closed loop: a signed-out redirect may mint its target for one visitor, so an id shown only behind it still links
 * the actor to the owner (mutator family `r305_cg_visitor_minted_redirect`). A home page that is served
 * and links the next page itself changes nothing (stated limit recall-cf7fe12448); the same round whose actor is served
 * another id still confirms.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { corpusCausalSeeds, evaluateEither } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_CF_HOP_ID } from '../scripts/lib/clean-twin-mutators-r305-cf-visitor-capability-read-cb14f72fc53c.mts'
import {
  type FuzzSubject,
  patchExchanges,
  subjectRoot,
  withRoot,
} from '../scripts/lib/clean-twin-subject.mts'
import { type CausalProofRequest, createKernel } from '../src/server/kernel/index.ts'
import { actorServedAnotherId } from './helpers/visitor-link-tp-twin.ts'

const LINK = 'causal_prior_grant_unproven:unattested_cross_tenant_link'
function reasonOf(s: FuzzSubject): string {
  const { causal } = subjectRoot(s) as { readonly causal: CausalProofRequest }
  const v = createKernel().evaluateCausalProof(causal)
  if (v.ok) return 'confirmed'
  return 'reason' in v.unsat ? String(v.unsat.reason) : v.unsat.code
}
const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  p => mutatorCategoryOf(p.name) === 'r305_cg_visitor_minted_redirect',
)
const mutants = corpusCausalSeeds().flatMap(({ fixture, subject }) =>
  points.flatMap(p => {
    const r = p.mutate(subject)
    return r.applied ? [{ label: `${fixture} ${p.variant}`, p, mutated: r.mutated }] : []
  }),
)

test('FP: an id shown only behind a redirect minted for one visitor still links the tenants', () => {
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

test('FP: stated limit, the same rounds whose home page links the next page still link the tenants', () => {
  for (const { label, mutated } of mutants) {
    const root = subjectRoot(mutated)
    let opened = ''
    patchExchanges(root, ex => {
      if (ex.exchangeId === `${R305_CF_HOP_ID}-1`) opened = String(ex.pathAndQuery)
      return ex
    })
    const served = patchExchanges(root, ex =>
      ex.exchangeId === `${R305_CF_HOP_ID}-0`
        ? {
            ...ex,
            status: 200,
            responseHeaders: { 'content-type': 'application/json' },
            responseBody: JSON.stringify({ next: opened }),
          }
        : ex,
    )
    assert.equal(reasonOf(withRoot(mutated, served)), LINK, label)
  }
})

test('TP twin: the same rounds whose actor is served another id still confirm', () => {
  for (const { label, mutated } of mutants)
    assert.equal(reasonOf(actorServedAnotherId(mutated)), 'confirmed', label)
})
