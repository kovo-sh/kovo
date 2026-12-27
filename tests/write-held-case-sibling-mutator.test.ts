/**
 * @kernel R3-05 rule 8 closed loop for P0 kernel-r305-qa-complete-writ-2e15d51798d3-p0-d2d553ceb9: Family BS
 * (`scripts/lib/clean-twin-mutators-r305-bs-case-sibling-write.mts`) appends a write to a sibling whose id differs from
 * the target's only in letter case, then a reverted owner read. Every mutant must reject on the readback; the noisy TP
 * seed confirms, and so does the same mutant once its later write names the target itself.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { loadAllCorpusSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject, fuzzScopedSeeds } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import {
  R305_BS_FACTORIES,
  R305_BS_VARIANTS,
} from '../scripts/lib/clean-twin-mutators-r305-bs-case-sibling-write.mts'
import type { FuzzSubject } from '../scripts/lib/clean-twin-subject.mts'

const corpus = loadAllCorpusSeeds()
const VARIANTS = R305_BS_VARIANTS.resetCaseSibling
const TP = 'tests/parity/corpus/r305-qa-write-held-rbac-marker-tp.json#intraRbacPin'

test('@kernel a write to a case-different sibling never explains a reverted value; one to the target does', () => {
  const seed = corpus.roleOrder.find(f => f.fixture === TP)
  assert.ok(seed, 'the noisy TP seeds the lane')
  assert.equal(evaluateFuzzSubject(seed.subject).confirmed, true)
  for (const v of VARIANTS) {
    const r = R305_BS_FACTORIES.resetCaseSibling(v)(seed.subject)
    assert.ok(r.applied, v)
    const verdict = evaluateFuzzSubject(r.mutated)
    assert.equal(verdict.confirmed, false, v)
    assert.equal(verdict.rejectedBy, 'readback_no_state_delta', v)
    const own = JSON.parse(
      JSON.stringify(r.mutated).replace(/\/kovobs7xqa\/reset/i, '/kovoBs7xQa/reset'),
    ) as FuzzSubject
    assert.equal(evaluateFuzzSubject(own).confirmed, true, `${v}: the target's own reset`)
  }
})

test('@kernel the scoped role-order lane replays the family at 0 FP', () => {
  const report = fuzzScopedSeeds(corpus)
  assert.deepEqual(report.counterexamples, [])
  const applied = report.applied.filter(a => a.mutator === 'resetCaseSibling')
  assert.ok(applied.length >= VARIANTS.length)
})
