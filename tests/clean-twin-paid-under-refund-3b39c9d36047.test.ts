// @kernel @fixes kernel-r305-qa-c60-econ-spli-eec8ca97e89f-p0-e578f168d2
/**
 * R3-05 closed loop for family DI: a paid amount shown only inside a refund member still raises the paid ceiling, so one
 * conserved full refund of an order that shows its latest installment never confirms `over_refund`.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'

import { PARAMETERIZED_MUTATOR_VARIANTS } from '../scripts/lib/clean-twin-mutator.mts'
import { R305_DI_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-di-paid-under-refund-3b39c9d36047.mts'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import { settledOrderCeiling } from '../src/server/kernel/support/settled-order-ceiling.ts'

const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
const pin = (id: string): CorpusCase => {
  const found = corpus.find(c => c.id === id)
  assert.ok(found, `corpus case ${id}`)
  return found
}
const FP = pin('r305-over-refund-paid-under-refund-3b39c9d36047-fp')

test('the corpus pin rejects, and refund rows without a paid amount still confirm', () => {
  assert.equal(replayCase(FP).confirmed, false)
  const tp = pin('r305-review2-0eeb0578ae-final-read-lists-same-refund-tp')
  assert.equal(replayCase(tp).confirmed, true)
})

test('TP twin: the same round confirms without the paid amount, or with more back than all of them', () => {
  const round = (refunded: number, refund: Record<string, unknown>): boolean =>
    replayCase({
      ...FP,
      exchanges: FP.exchanges.map(x =>
        x.id === 'r_a1'
          ? {
              ...x,
              body: JSON.stringify({ refund_id: 're_1', amount_cents: refunded }),
              requestJson: { amount_cents: refunded },
            }
          : x.id === 'r_fin'
            ? { ...x, body: JSON.stringify({ id: '1001', paid_cents: 6000, refund }) }
            : x,
      ),
    }).confirmed
  assert.equal(round(10_000, { id: 're_1', amount_cents: 10_000 }), true)
  assert.equal(round(10_000, { id: 're_1', amount_cents: 10_000, paid_cents: 10_000 }), false)
  assert.equal(round(17_000, { id: 're_1', amount_cents: 17_000, paid_cents: 10_000 }), true)
})

test('a refund member adds its paid amounts at any depth and nothing else', () => {
  const keys = {
    paid: ['paid', 'paid_cents'],
    paidFlags: ['paid'],
    orderTotals: ['total_cents'],
    refunds: ['refund', 'refunds', 'refunded_cents'],
  }
  const read = (order: unknown) => settledOrderCeiling(order, { equation: 'over_refund', keys })
  const card = { paid_cents: 6000 }
  for (const [order, want] of [
    [{ ...card, refund: { amount_cents: 80, total_cents: 80 }, refunded_cents: 80 }, 6000],
    [{ ...card, refund: { amount_cents: 80, paid_cents: 10_000 } }, 16_000],
    [{ ...card, refunds: [{ paid_cents: 7000 }, { paid_cents: 3000 }] }, 16_000],
    [{ ...card, refund: { fee: 1, refund: { payment: { paid_cents: 9000 } } } }, 15_000],
    [{ ...card, refund: { paid: { amount_cents: 9000 } } }, 15_000],
    [{ ...card, refund: { paid_cents: 9000, paid: 90 } }, 15_000],
  ] as const)
    assert.equal(read(order)?.amount, want, JSON.stringify(order))
  assert.equal(read({ ...card, refund: { paid_cents: -1 } }), undefined)
  assert.equal(read({ refund: card })?.holdsPaid, false)
})

const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(p => Object.hasOwn(R305_DI_VARIANTS, p.name))
const twinOf = (p: (typeof points)[number], input: CorpusCase): CorpusCase | null => {
  const r = p.mutate({ kind: 'oracle_input', oracle: 'composite_receipt', input })
  return r.applied && r.mutated.kind === 'oracle_input' ? (r.mutated.input as CorpusCase) : null
}
test('every variant is registered', () => {
  assert.equal(points.length, Object.values(R305_DI_VARIANTS).flat().length)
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
