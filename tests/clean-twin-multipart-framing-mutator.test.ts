/**
 * @kernel R3-05 rule 8 closed loop for P0 kernel-r305-r6-k2-multipart-94c3b50be3d6-p0-0db9b694f9: Family AW
 * (`scripts/lib/clean-twin-mutators-r305-aw-multipart-framing.mts`) misframes the last part of every confirming multipart
 * `csrf_bypass` seed's unauth control. Every mutant must reject as another request; the seeds themselves confirm.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { loadAllCorpusSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject, fuzzScopedSeeds } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import {
  R305_AW_FACTORIES,
  R305_AW_VARIANTS,
} from '../scripts/lib/clean-twin-mutators-r305-aw-multipart-framing.mts'

const corpus = loadAllCorpusSeeds()
const VARIANTS = R305_AW_VARIANTS.misframeUnauthMultipart
const PIN = 'tests/parity/corpus/r305-p0-k2-multipart-later-delimiter-framing-8bad32527eaa-fp.json'

test('@kernel every seed confirms and every misframed unauth control rejects as another request', () => {
  assert.ok(corpus.multipartCsrf.some(f => f.fixture === `${PIN}#canonical-framing-clean-twin`))
  for (const f of corpus.multipartCsrf)
    assert.equal(evaluateFuzzSubject(f.subject).confirmed, true, f.fixture)
  for (const v of VARIANTS) {
    const mutants = corpus.multipartCsrf.flatMap(f => {
      const r = R305_AW_FACTORIES.misframeUnauthMultipart(v)(f.subject)
      return r.applied ? [r.mutated] : []
    })
    assert.ok(mutants.length > 1, `${v} applies`)
    for (const m of mutants) {
      const verdict = evaluateFuzzSubject(m)
      assert.equal(verdict.confirmed, false, v)
      assert.equal(verdict.rejectedBy, 'csrf_bypass_target_mismatch', v)
    }
  }
})

test('@kernel a subject that is no multipart csrf_bypass input is skipped', () => {
  for (const v of VARIANTS)
    assert.equal(
      R305_AW_FACTORIES.misframeUnauthMultipart(v)(corpus.causal[0]!.subject).applied,
      false,
    )
})

test('@kernel the scoped multipart-csrf lane replays 0 FP and is vacuous without seeds', () => {
  const report = fuzzScopedSeeds(corpus)
  assert.deepEqual(report.counterexamples, [])
  const labels = report.applied.filter(a => a.mutator === 'misframeUnauthMultipart')
  assert.ok(labels.length >= VARIANTS.length)
  assert.throws(
    () => fuzzScopedSeeds({ ...corpus, multipartCsrf: [] }),
    /VACUOUS multipart-csrf fuzz/,
  )
})
