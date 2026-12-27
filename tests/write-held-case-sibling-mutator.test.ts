/**
 * @kernel R3-05 rule 8 closed loop for P0 kernel-r305-qa-complete-writ-2e15d51798d3-p0-d2d553ceb9: Family BS
 * (`scripts/lib/clean-twin-mutators-r305-bs-case-sibling-write.mts`) appends a write to a sibling whose id differs from
 * the target's only in letter case, then a reverted owner read, to every causal `typed_state_delta` seed. Every mutant
 * must reject on the readback; the seed confirms, and so does the same mutant once its later write names the target.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { loadAllCorpusSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import {
  CLEAN_TWIN_MUTATORS,
  fuzzCleanTwins,
  mutatorCategoryOf,
} from '../scripts/lib/clean-twin-mutator.mts'
import {
  R305_BS_FACTORIES,
  R305_BS_VARIANTS,
} from '../scripts/lib/clean-twin-mutators-r305-bs-case-sibling-write.mts'
import { isRec, patchExchanges, type FuzzSubject } from '../scripts/lib/clean-twin-subject.mts'
import { createKernel, type CausalProofRequest } from '../src/server/kernel/index.ts'

const kernel = createKernel()
const { causal } = loadAllCorpusSeeds()
const VARIANTS = R305_BS_VARIANTS.resetCaseSibling
const FAMILY = CLEAN_TWIN_MUTATORS.filter(
  m => mutatorCategoryOf(m.name) === 'r305_bs_case_sibling_write',
)
const SEEDS = causal.filter(
  f => R305_BS_FACTORIES.resetCaseSibling('lower')(f.subject).applied,
)

/** The unsatisfied obligation of a causal capsule, as `primitive:reason`. */
function unsatOf(s: FuzzSubject): string | null {
  assert.ok(s.kind === 'kis' && isRec(s.snapshot))
  const verdict = kernel.evaluateCausalProof(s.snapshot.causal as CausalProofRequest)
  if (verdict.ok || verdict.unsat.kind !== 'primitive') return null
  return `${verdict.unsat.primitive}:${verdict.unsat.reason}`
}

/** The mutant with its later write moved from the sibling to the target itself. */
const ownWrite = (s: FuzzSubject): FuzzSubject => {
  assert.equal(s.kind, 'kis')
  let moved = 0
  const snapshot = patchExchanges(s.kind === 'kis' ? s.snapshot : null, ex => {
    if (ex.exchangeId !== 'kovo_bs_reset') return null
    moved += 1
    const pathAndQuery = String(ex.pathAndQuery).replace(/kovobs7xqa$/i, 'kovoBs7xQa')
    assert.notEqual(pathAndQuery, ex.pathAndQuery)
    return { ...ex, pathAndQuery }
  })
  assert.equal(moved, 1)
  return { kind: 'kis', snapshot }
}

test('@kernel a write to a case-different sibling never explains a reverted value; one to the target does', () => {
  assert.ok(SEEDS.length > 0, 'a causal typed_state_delta TP seeds the family')
  for (const { fixture, subject } of SEEDS) {
    assert.equal(evaluateFuzzSubject(subject).confirmed, true, fixture)
    for (const v of VARIANTS) {
      const at = `${fixture} ${v}`
      const r = R305_BS_FACTORIES.resetCaseSibling(v)(subject)
      assert.ok(r.applied, at)
      assert.equal(evaluateFuzzSubject(r.mutated).confirmed, false, at)
      assert.equal(unsatOf(r.mutated), 'typed_state_delta:readback_unstable', at)
      const own = evaluateFuzzSubject(ownWrite(r.mutated))
      assert.equal(own.confirmed, true, `${at}: the target's own reset`)
    }
  }
})

test('@kernel the causal lane scoped to the family replays every variant at 0 FP', () => {
  assert.equal(FAMILY.length, VARIANTS.length)
  const report = fuzzCleanTwins(causal, evaluateFuzzSubject, FAMILY)
  assert.deepEqual(report.counterexamples, [])
  assert.ok(report.applied.length >= VARIANTS.length)
  assert.deepEqual(new Set(report.applied.map(a => a.variant)), new Set(VARIANTS))
})
