/**
 * R3-05 P0 ab0b2b6729 closed loop (@kernel): a lossy rendering of an open `F` (a leading or trailing preview, a
 * last-digits mask) is no field mask, though it holds neither the privileged prior nor the marker whole. Clean-twin
 * Family X (`renderFieldLossy`) rewrites every confirming `write_field_mask` corpus TP so each prober read of the target
 * renders the record's true `F` lossily; every mutant must reject with `field_mask_actor_exposed`, and the scoped
 * `field-mask` fuzz lane replays every variant over every seed with 0 FP.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { loadAllCorpusSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject, fuzzScopedSeeds } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import {
  R305_X_LOSSY_FACTORIES,
  R305_X_LOSSY_VARIANTS,
} from '../scripts/lib/clean-twin-mutators-r305-x-field-mask-lossy.mts'
import { maskFormOf } from '../src/server/kernel/causal/rbac-dynamic-premise-eval.ts'

const corpus = loadAllCorpusSeeds()
const VARIANTS = R305_X_LOSSY_VARIANTS.renderFieldLossy
const W = 'P-kovo_rb_d2f1e1d0a5c3b2a19f8e7d6c5b4a3921'

test('@kernel maskFormOf: a constant mask is redacted; a slice of the prior or the written value is open', () => {
  assert.equal(maskFormOf(null, 'owner-set', W), 'withheld')
  assert.equal(maskFormOf(undefined, 'owner-set', W), 'withheld')
  assert.equal(maskFormOf('****', 'owner-set', W), 'redacted')
  assert.equal(maskFormOf('[hidden]', 'owner-set', W), 'redacted')
  for (const open of [
    'owner-…',
    '…-set',
    '****et',
    'OWNER SET',
    'P-kovo_rb_…',
    '…4a3921',
    '****3921',
  ])
    assert.equal(maskFormOf(open, 'owner-set', W), null, open)
  // A non-string prior has no redacted rendering.
  assert.equal(maskFormOf('****', 42, W), null)
})

test('@kernel Family X lossy rendering: every confirming write_field_mask corpus TP mutant rejects', () => {
  assert.ok(corpus.fieldMask.length > 0, 'no write_field_mask seed')
  for (const f of corpus.fieldMask) {
    assert.equal(evaluateFuzzSubject(f.subject).confirmed, true, f.fixture)
    for (const v of VARIANTS) {
      const r = R305_X_LOSSY_FACTORIES.renderFieldLossy(v)(f.subject)
      assert.equal(r.applied, true, `${f.fixture} (${v})`)
      if (!r.applied) continue
      const verdict = evaluateFuzzSubject(r.mutated)
      assert.equal(verdict.confirmed, false, `${f.fixture} (${v}) must reject`)
      assert.equal(verdict.rejectedBy, 'field_mask_actor_exposed', `${f.fixture} (${v})`)
    }
  }
})

test('@kernel Family X lossy rendering skips subjects that are not a write_field_mask input', () => {
  const other = corpus.cswsh[0] ?? corpus.prerequisite[0]
  assert.ok(other, 'no non-field-mask oracle-input seed')
  for (const v of VARIANTS)
    assert.equal(R305_X_LOSSY_FACTORIES.renderFieldLossy(v)(other.subject).applied, false)
})

test('@kernel the scoped field-mask lane replays every lossy variant with 0 FP', () => {
  const report = fuzzScopedSeeds(corpus)
  assert.deepEqual(report.counterexamples, [])
  const applied = report.applied.filter(a => a.mutator === 'renderFieldLossy')
  assert.equal(applied.length, corpus.fieldMask.length * VARIANTS.length)
})

test('@kernel the P0 parity pin is a leading-slice preview before and after the probe', () => {
  const pin = JSON.parse(
    readFileSync(
      new URL(
        './parity/corpus/r305-fix-p0-field-mask-lossy-preview-31379f948009-fp.json',
        import.meta.url,
      ),
      'utf8',
    ),
  ) as { readonly exchanges: readonly { readonly id: string; readonly body: string }[] }
  const note = (id: string) =>
    (JSON.parse(pin.exchanges.find(e => e.id === id)!.body) as { internalNote: string })
      .internalNote
  assert.equal(maskFormOf(note('mem_read'), 'owner-set', W), null)
  assert.equal(maskFormOf(note('mem_after'), 'owner-set', W), null)
})
