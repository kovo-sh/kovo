// @kernel @fixes kernel-r305-qa-05f3-hydrate-746712b02d53-p0-254b30c41f
/**
 * R3-05 closed loop for family DV: a refund's `unit` names its currency at every depth of the refund member, so a refund
 * in another currency than the order's never confirms. The same refund in the order's currency still does.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'

import { PARAMETERIZED_MUTATOR_VARIANTS } from '../scripts/lib/clean-twin-mutator.mts'
import {
  NESTED_UNIT,
  R305_DV_VARIANTS,
} from '../scripts/lib/clean-twin-mutators-r305-dv-refund-unit-nested-0d4f7ef035c1.mts'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'

type Json = Record<string, unknown>
const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
const pin = corpus.find(c => c.id === 'r305-over-refund-enveloped-refund-unit-0d4f7ef035c1-fp')
assert.ok(pin)
const PIN: CorpusCase = pin
/** The pinned round with `beside` in both order reads and `refund` in the final one. */
const confirms = (refund: Json, beside: Json = {}): boolean => {
  const read = (refunded_cents: number, more: Json): string =>
    JSON.stringify({
      id: '1001',
      currency: 'EUR',
      paid_cents: 10_000,
      refunded_cents,
      ...beside,
      ...more,
    })
  return replayCase({
    ...PIN,
    exchanges: PIN.exchanges.map(x => {
      if (x.id === 'r_base') return { ...x, body: read(0, {}) }
      return x.id === 'r_fin' ? { ...x, body: read(14_000, refund) } : x
    }),
  }).confirmed
}

test('the corpus pin rejects', () => {
  assert.equal(replayCase(PIN).confirmed, false)
})

test('the currency alone decides: every nested shape confirms in EUR and rejects in USD', () => {
  for (const [shape, refund] of Object.entries(NESTED_UNIT)) {
    assert.equal(confirms(refund('eur')), true, shape)
    assert.equal(confirms(refund('USD')), false, shape)
  }
})

test("TP twin: the order's units of measure beside a refund list without a unit confirm", () => {
  const items = { items: [{ sku: 'A', quantity: 2, unit: 'each' }] }
  const row = { id: 're_1', amount_cents: 14_000 }
  assert.equal(confirms({ refunds: { data: [row] } }, items), true)
  assert.equal(confirms({ refunds: [{ ...row, currency: 'EUR' }] }, items), true)
})

const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(p => Object.hasOwn(R305_DV_VARIANTS, p.name))
const twinOf = (p: (typeof points)[number], input: CorpusCase): CorpusCase | null => {
  const r = p.mutate({ kind: 'oracle_input', oracle: 'composite_receipt', input })
  return r.applied && r.mutated.kind === 'oracle_input' ? (r.mutated.input as CorpusCase) : null
}
test('every variant is registered', () => {
  assert.equal(points.length, Object.values(R305_DV_VARIANTS).flat().length)
})
for (const p of points)
  test(`FP: ${p.name} ${p.variant} applies to the corpus and no mutant confirms`, () => {
    let applied = 0
    for (const c of corpus.filter(c => c.side === 'tp')) {
      const twin = twinOf(p, c)
      if (!twin) continue
      applied += 1
      assert.equal(replayCase(twin).confirmed, false, c.id)
      assert.equal(twinOf(p, twin), null, 'never mutates twice')
    }
    assert.ok(applied > 0)
  })
