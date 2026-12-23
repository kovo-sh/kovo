/**
 * R3-05 P0 af7d0b5aa5 closed loop (@kernel): clean-twin Family X (`fillFieldBetweenMaskReads`) rewrites every confirming
 * `write_field_mask` corpus TP so a write of `F` (the host privileged control, or a second privileged write) splits the
 * actor read from the privileged read. Both reads then observe two record states, so every mutant must reject, and the
 * scoped `field-mask` fuzz lane replays every variant over every seed with 0 FP.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { loadAllCorpusSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject, fuzzScopedSeeds } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import {
  R305_X_FACTORIES,
  R305_X_VARIANTS,
} from '../scripts/lib/clean-twin-mutators-r305-x-field-mask-window.mts'

const corpus = loadAllCorpusSeeds()
const VARIANTS = R305_X_VARIANTS.fillFieldBetweenMaskReads

test('@kernel Family X seeds: every confirming write_field_mask corpus TP, the P0 pin twin included', () => {
  const ids = corpus.fieldMask.map(f => f.fixture)
  assert.ok(
    ids.some(id => id.includes('r305-fix-p0-field-mask-temporal-empty-0ee5b434ee9d-fp.json#')),
    ids.join('\n'),
  )
  for (const f of corpus.fieldMask)
    assert.equal(evaluateFuzzSubject(f.subject).confirmed, true, f.fixture)
})

test('@kernel Family X: a write of F between the two field-mask reads rejects, every seed and variant', () => {
  for (const f of corpus.fieldMask)
    for (const v of VARIANTS) {
      const r = R305_X_FACTORIES.fillFieldBetweenMaskReads(v)(f.subject)
      assert.equal(r.applied, true, `${f.fixture} (${v})`)
      if (!r.applied) continue
      const verdict = evaluateFuzzSubject(r.mutated)
      assert.equal(verdict.confirmed, false, `${f.fixture} (${v}) must reject`)
      assert.equal(verdict.rejectedBy, 'intervening_role_mutation', `${f.fixture} (${v})`)
    }
})

test('@kernel Family X skips subjects that are not a write_field_mask input', () => {
  const other = corpus.cswsh[0] ?? corpus.prerequisite[0]
  assert.ok(other, 'no non-field-mask oracle-input seed')
  for (const v of VARIANTS)
    assert.equal(R305_X_FACTORIES.fillFieldBetweenMaskReads(v)(other.subject).applied, false)
})

test('@kernel the scoped field-mask lane replays every variant with 0 FP and is vacuous without seeds', () => {
  const report = fuzzScopedSeeds(corpus)
  assert.deepEqual(report.counterexamples, [])
  const applied = report.applied.filter(a => a.mutator === 'fillFieldBetweenMaskReads')
  assert.equal(applied.length, corpus.fieldMask.length * VARIANTS.length)
  assert.throws(() => fuzzScopedSeeds({ ...corpus, fieldMask: [] }), /VACUOUS field-mask fuzz/)
})
