/**
 * DJ-CBR-1a Mode-2 `postMessage -> browser_exec` seeds in the clean-twin fuzzer (`clean-twin-corpus-seeds.mts`
 * `browserExecMessage`, fed to `kernel-clean-twin-fuzzer.mts`'s single-mutator lane): every confirming corpus TP whose
 * `browser_exec` custody records a `cross_origin_message` execution seeds the lane; Family U
 * (`clean-twin-mutators-r305-u-pm-exec.mts`, the M1-M6 red-team receipt forgeries) applies to every seed and every
 * mutant rejects; the response-body-only base mutators skip a `browser_exec` capsule (its verdict is the CDP nonce
 * witness, never a body read); and the whole registry fuzzes the lane with zero FP.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { loadAllCorpusSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import {
  CLEAN_TWIN_MUTATORS,
  fuzzCleanTwins,
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_PM_EXEC_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-u-pm-exec.mts'
import {
  BROWSER_EXEC_BODY_SKIP,
  BROWSER_EXEC_SIGNED_OUT_SKIP,
} from '../scripts/lib/clean-twin-subject.mts'

const PM_PIN = 'tests/parity/corpus/r305-pm-exec-message-delivery-fp.json#message-delivery-tp'

describe('clean-twin Mode-2 browser_exec message seeds', () => {
  const corpus = loadAllCorpusSeeds()
  const seeds = corpus.browserExecMessage

  it('seeds the confirming cross_origin_message TP pin, never as a relational causal seed', () => {
    assert.ok(
      seeds.some(s => s.fixture === PM_PIN),
      JSON.stringify(seeds.map(s => s.fixture)),
    )
    assert.ok(!corpus.causal.some(s => s.fixture === PM_PIN))
    for (const s of seeds) assert.equal(evaluateFuzzSubject(s.subject).confirmed, true, s.fixture)
  })

  const familyU = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    v => mutatorCategoryOf(v.name) === 'r305_u_pm_exec_message_receipt',
  )
  it('registers every M1-M6 receipt forgery variant', () => {
    assert.deepEqual(
      familyU.map(v => v.variant),
      [...R305_PM_EXEC_VARIANTS.forgePmExecMessageReceipt],
    )
  })
  for (const v of familyU) {
    it(`${v.variant}: applies to every seed and every mutant rejects`, () => {
      for (const seed of seeds) {
        const r = v.mutate(seed.subject)
        assert.equal(r.applied, true, `${seed.fixture} ${v.variant}`)
        if (!r.applied) continue
        assert.equal(
          evaluateFuzzSubject(r.mutated).confirmed,
          false,
          `${seed.fixture} ${v.variant}`,
        )
      }
    })
  }

  it('response-body-only base mutators skip a browser_exec capsule', () => {
    const bodyOnly = CLEAN_TWIN_MUTATORS.filter(
      m => m.name === 'markBodyCut' || m.name === 'injectSoft200SpaOrErrorShell',
    )
    assert.equal(bodyOnly.length, 2)
    for (const m of bodyOnly)
      for (const seed of seeds)
        assert.deepEqual(m.mutate(seed.subject), { applied: false, reason: BROWSER_EXEC_BODY_SKIP })
  })

  it('dropping the page load cookie is no clean twin: a signed-out load confirms on its own pin', () => {
    const cookieless = PARAMETERIZED_MUTATOR_VARIANTS.filter(v => v.variant === 'cookieless_burst')
    assert.equal(cookieless.length, 1)
    for (const seed of seeds)
      assert.deepEqual(cookieless[0]!.mutate(seed.subject), {
        applied: false,
        reason: BROWSER_EXEC_SIGNED_OUT_SKIP,
      })
    const pin = seeds.find(s => s.fixture === PM_PIN)!
    assert.doesNotMatch(JSON.stringify(pin.subject), /"cookie"/i)
    assert.equal(evaluateFuzzSubject(pin.subject).confirmed, true)
  })

  it('the whole registry fuzzes the lane with zero FP', () => {
    const report = fuzzCleanTwins(seeds, evaluateFuzzSubject)
    assert.equal(report.skippedBaselines.length, 0)
    assert.ok(report.appliedCount >= familyU.length * seeds.length)
    assert.deepEqual(report.counterexamples, [])
  })
})
