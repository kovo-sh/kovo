/**
 * @kernel Family EB (`scripts/lib/clean-twin-mutators-r305-eb-xff-trusted-tail.mts`): a forwarded-address quota reset whose
 * fixed trailing hops a safe app would skip as private, or that were written in two spellings. Every mutant of a
 * confirming round must reject.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { loadAllCorpusSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject, fuzzScopedSeeds } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import { CLEAN_TWIN_MUTATORS, mutatorCategoryOf } from '../scripts/lib/clean-twin-mutator.mts'
import { R305_EB_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-eb-xff-trusted-tail.mts'

const corpus = loadAllCorpusSeeds()
const FAMILY = CLEAN_TWIN_MUTATORS.filter(
  m => mutatorCategoryOf(m.name) === 'r305_eb_xff_trusted_tail',
)

test('the recorded fixed-tail true positive seeds the family and confirms unmutated', () => {
  assert.deepEqual(
    corpus.xffFixedTail.map(s => s.fixture),
    ['tests/parity/corpus/p0-xff-private-egress-4hop-fixed-tail-tp.json#modernSaas'],
  )
  for (const { subject } of corpus.xffFixedTail)
    assert.equal(evaluateFuzzSubject(subject).confirmed, true)
})

test('every variant applies and is rejected by the private-socket guard', () => {
  assert.equal(FAMILY.length, Object.values(R305_EB_VARIANTS).flat().length)
  for (const { subject } of corpus.xffFixedTail)
    for (const m of FAMILY) {
      const r = m.mutate(subject)
      assert.ok(r.applied, `${m.name}(${m.variant}) did not apply`)
      const verdict = evaluateFuzzSubject(r.mutated)
      assert.deepEqual(
        [verdict.confirmed, verdict.rejectedBy],
        [false, 'xff_private_egress_untrusted_proxy_chain'],
        `${m.name}(${m.variant})`,
      )
    }
})

test('the scoped lane replays the family, and throws when it has no seed', () => {
  const report = fuzzScopedSeeds(corpus)
  const names = new Set<string>(Object.keys(R305_EB_VARIANTS))
  assert.equal(report.applied.filter(a => names.has(a.mutator)).length, FAMILY.length)
  assert.deepEqual(report.counterexamples, [])
  assert.throws(
    () => fuzzScopedSeeds({ ...corpus, xffFixedTail: [] }),
    /VACUOUS xff-fixed-tail fuzz/,
  )
})
