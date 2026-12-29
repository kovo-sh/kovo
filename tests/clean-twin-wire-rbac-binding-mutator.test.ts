/**
 * @kernel P0s kernel-r305-aks-w1c-wire-rba-6fd74fa19af9-p0-824b38fa42 and -p0-ca9eaeab6b, and
 * kernel-r305-aks-w1g-wire-rba-c2859c7c1079-p0-d384cb940f with pmr-73c7b8973517: Family BI
 * (`scripts/lib/clean-twin-mutators-r305-bi-wire-rbac-binding.mts`) refuses the member on a non-canonical spelling, or
 * moves the role write to a self-scoped route, or delegates role management over a `GET` in the window, or refuses the
 * member the unlocked capability again (c60-ac2b63010d; R3-05 rule 8). Every mutant of a confirming round must reject.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { loadAllCorpusSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject, fuzzScopedSeeds } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import { CLEAN_TWIN_MUTATORS, mutatorCategoryOf } from '../scripts/lib/clean-twin-mutator.mts'
import { R305_BI_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-bi-wire-rbac-binding.mts'

const corpus = loadAllCorpusSeeds()
const FAMILY = CLEAN_TWIN_MUTATORS.filter(
  m => mutatorCategoryOf(m.name) === 'r305_bi_wire_rbac_binding',
)
const REJECTED_BY = {
  respellRefusedRead: 'missing_canonical_wire_403',
  unbindRoleSubject: 'wire_rbac_role_assignment_unbound',
  delegateOverGet: 'wire_rbac_intervening_hop',
  relockCapability: 'wire_rbac_capability_unlock_unproven',
} as const

test('@kernel every variant applies to a confirming round and is rejected by the binding it breaks', () => {
  assert.equal(FAMILY.length, Object.values(R305_BI_VARIANTS).flat().length)
  for (const m of FAMILY) {
    const mutants = corpus.wireRbac.flatMap(({ subject }) => {
      const r = m.mutate(subject)
      return r.applied ? [evaluateFuzzSubject(r.mutated)] : []
    })
    assert.ok(mutants.length > 0, `${m.name}(${m.variant}) applied`)
    const want = REJECTED_BY[m.name as keyof typeof REJECTED_BY]
    for (const v of mutants)
      assert.deepEqual(v, { confirmed: false, rejectedBy: want }, `${m.name}(${m.variant})`)
  }
})

test('@kernel every seed is a confirming round of either claim', () => {
  for (const { fixture, subject } of corpus.wireRbac)
    assert.equal(evaluateFuzzSubject(subject).confirmed, true, fixture)
})

test('@kernel the scoped wire-rbac lane replays the family at 0 FP', () => {
  const report = fuzzScopedSeeds(corpus)
  assert.deepEqual(report.counterexamples, [])
  for (const name of Object.keys(R305_BI_VARIANTS))
    assert.ok(
      report.applied.some(a => a.mutator === name),
      name,
    )
})

test('@kernel a subject that is no wire RBAC round is skipped', () => {
  for (const m of FAMILY) assert.equal(m.mutate(corpus.causal[0]!.subject).applied, false)
})
