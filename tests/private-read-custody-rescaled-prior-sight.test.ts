/**
 * @kernel P0 kernel-r305-fn6-k5-causal-ef-5561fae0efc6-p0-4f3923756d: an amount the viewer was already served in minor
 * units (`1250` as `125000`) is no private leaf, and a one-digit value is none beside a body that spells the digit.
 * Digits inside a timestamp, a longer number or a hex id still hold nothing. Family BM
 * (`scripts/lib/clean-twin-mutators-r305-bm-rescaled-prior-sight.mts`) replays the class (R3-05 rule 8).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'

import { loadAllCorpusSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject, fuzzScopedSeeds } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import { CLEAN_TWIN_MUTATORS, mutatorCategoryOf } from '../scripts/lib/clean-twin-mutator.mts'
import { R305_BM_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-bm-rescaled-prior-sight.mts'
import { createKernel, type CausalProofRequest } from '../src/server/kernel/index.ts'

const CASE = 'r305-private-read-rescaled-prior-sight-b9a7ccb5ae6b-fp'
interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly request: CausalProofRequest
  readonly expected: { readonly confirmed: boolean; readonly reason?: string }
}
const { causalSealerPins: PINS } = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE}.json`, import.meta.url), 'utf8'),
) as { readonly causalSealerPins: readonly Pin[] }
const kernel = createKernel()
const reasonOf = (request: CausalProofRequest): string => {
  const r = kernel.evaluateCausalProof(request)
  if (r.ok) return 'confirmed'
  return 'reason' in r.unsat ? String(r.unsat.reason) : JSON.stringify(r.unsat)
}

test('the case pins both sides of the boundary', () => {
  assert.deepEqual([...new Set(PINS.map(p => p.side))].sort(), ['fp', 'tp'])
})
for (const p of PINS)
  test(`corpus pin (${p.side}): ${p.id}`, () => {
    assert.equal(p.expected.confirmed, p.side === 'tp')
    assert.equal(reasonOf(p.request), p.expected.reason ?? 'confirmed')
  })

/** The confirming pin with its uncited viewer feed answering `body` (or asked at `path`). */
function withFeed(body: unknown, path?: string): string {
  const tp = PINS.find(p => p.side === 'tp')
  assert.ok(tp)
  const ledger = tp.request.ledger.map(x =>
    x.exchangeId === 'seen-0'
      ? { ...x, responseBody: JSON.stringify(body), pathAndQuery: path ?? x.pathAndQuery }
      : x,
  )
  return reasonOf({ ...tp.request, ledger })
}

test('FP: every power-of-ten rescaling taints, served or sent, as a number, text or a decimal', () => {
  for (const v of [12500, 125000, 1250000, '125000', '125000.00', 'USD 125000', '1250.00'])
    assert.equal(withFeed({ v }), 'value_held_by_non_owner', String(v))
  assert.equal(withFeed({ hits: [] }, '/api/feed?min=125000'), 'value_held_by_non_owner')
})
test('TP twin: zeros inside a longer number, or digits before the value, rescale nothing', () => {
  for (const v of [12500017, 9125000, 'f125000c', 125001])
    assert.equal(withFeed({ v }), 'confirmed', String(v))
  assert.equal(withFeed({ hits: [] }, '/api/feed?since=1712500012'), 'confirmed')
})

test('Family BM: every variant applies to a confirming capsule and never confirms', () => {
  const corpus = loadAllCorpusSeeds()
  const family = CLEAN_TWIN_MUTATORS.filter(
    m => mutatorCategoryOf(m.name) === 'r305_bm_rescaled_prior_sight',
  )
  assert.equal(family.length, R305_BM_VARIANTS.serveRescaledPriorSight.length)
  for (const m of family) {
    const mutants = corpus.projection.flatMap(({ subject }) => {
      const r = m.mutate(subject)
      return r.applied ? [evaluateFuzzSubject(r.mutated)] : []
    })
    assert.ok(mutants.length > 0, `${m.name}(${m.variant}) applied`)
    for (const v of mutants) assert.equal(v.confirmed, false, `${m.name}(${m.variant})`)
  }
  assert.deepEqual(fuzzScopedSeeds(corpus).counterexamples, [])
  assert.throws(() => fuzzScopedSeeds({ ...corpus, projection: [] }), /VACUOUS projection fuzz/)
})
