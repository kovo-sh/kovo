// @kernel @fixes c60-c2a9b0e7b3 c60-aa4059e055 c60-826f02286e
/**
 * R3-05 closed loop for family DH: an order paid with several tenders is neither over-refunded by one full refund nor
 * underpaid, and a duplicate refund that names the first one as `1001.41` or `10:41` is one refund. Each rejecting pin
 * stands beside a confirming twin of the same shape.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'

import { PARAMETERIZED_MUTATOR_VARIANTS } from '../scripts/lib/clean-twin-mutator.mts'
import { R305_DH_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-dh-econ-split-tender.mts'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import { settledOrderCeiling } from '../src/server/kernel/support/settled-order-ceiling.ts'

const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
const pin = (id: string): CorpusCase => {
  const found = corpus.find(c => c.id === id)
  assert.ok(found, `corpus case ${id}`)
  return found
}
type Json = Record<string, unknown>
const withBodies = (c: CorpusCase, bodies: Readonly<Record<string, Json>>): CorpusCase => ({
  ...c,
  exchanges: c.exchanges.map(x => {
    const body = bodies[x.id]
    return body === undefined ? x : { ...x, body: JSON.stringify(body) }
  }),
})

test('the corpus pins hold', () => {
  for (const [id, confirmed] of [
    ['r305-c60-c2a9b0e7b3-over-refund-split-tender-fp', false],
    ['r305-c60-aa4059e055-underpaid-split-tender-fp', false],
    ['r305-c60-826f02286e-numeric-dup-ref-fp', false],
    ['r305-c60-c2a9b0e7b3-over-refund-above-split-tenders-tp', true],
    ['r305-c60-aa4059e055-underpaid-short-of-tenders-tp', true],
    ['r305-review-pmr-9801cf717d1d-steady-latest-payment-tp', true],
  ] as const)
    assert.equal(replayCase(pin(id)).confirmed, confirmed, id)
})

test('FP: 140.00 back on two payments of 100.00, the second one shown as latest_payment', () => {
  const read = (refunded_cents: number): Json => ({
    id: '1001',
    paid_cents: 10_000,
    refunded_cents,
    latest_payment: { paid_cents: 10_000 },
  })
  const round = withBodies(pin('r305-review-pmr-9801cf717d1d-steady-latest-payment-tp'), {
    r_base: read(6000),
    r_a1: { refund_id: 're_1', amount_cents: 8000 },
    r_fin: read(14_000),
  })
  assert.equal(replayCase(round).confirmed, false)
})

test('a refund total meets a paid side that moved only to prove the ledger conserved', () => {
  const read = (gift_card_cents: number, refunded_cents: number): Json => ({
    id: '1001',
    paid_cents: 6000,
    gift_card_cents,
    refunded_cents,
  })
  const round = (base: Json, fin: Json) =>
    replayCase(
      withBodies(pin('r305-c60-c2a9b0e7b3-over-refund-above-split-tenders-tp'), {
        r_base: base,
        r_a1: { refund_id: 're_1', state: 'done' },
        r_fin: fin,
      }),
    )
  // 20.00 of the gift card went back before the window, and the read shows what is left of it.
  assert.equal(round(read(6000, 2000), read(0, 14_000)).confirmed, false)
  assert.equal(round(read(8000, 0), read(4000, 4000)).confirmed, false)
  // TP twin: the same total beside tenders that did not move.
  assert.equal(round(read(6000, 2000), read(6000, 14_000)).confirmed, true)
})

test('TP twin: two numeric refunds beside a date, a time with an offset and a price still confirm', () => {
  const round = (extra: Json): boolean =>
    replayCase(
      withBodies(pin('r305-c60-826f02286e-numeric-dup-ref-fp'), {
        r_a2: { refund_id: 42, amount_cents: 6000, ...extra },
      }),
    ).confirmed
  assert.equal(round({}), true)
  assert.equal(round({ created_at: '2026-12-28T08:41:42.41Z', fee: '1.41' }), true)
  assert.equal(round({ created_at: '2026-12-28T08:41:42+10:41' }), true)
  assert.equal(round({ duplicate_of: '10:41' }), false)
})

const keys = {
  paid: ['paid', 'paid_cents'],
  paidFlags: ['paid'],
  orderTotals: ['total', 'total_cents'],
  refunds: ['refund', 'refunded_cents'],
}
const cents = (order: unknown): number | undefined =>
  settledOrderCeiling(order, { equation: 'over_refund', keys })?.amount
const shown = (order: unknown): number | undefined =>
  settledOrderCeiling(order, { equation: 'underpaid_fulfillment', keys })?.amount

test('the ceiling adds each tender once and never an id, a refund or the order total', () => {
  const card = { paid_cents: 6000 }
  for (const [order, want] of [
    [{ ...card, gift: 80 }, 14_000],
    [{ ...card, gift: '1,080.00 USD' }, 114_000],
    [{ ...card, gift: '€1.080,00' }, 114_000],
    [{ ...card, gift: 'none', gift_id: 80, giftId: '80', refunded_cents: 80 }, 6000],
    [{ ...card, refund: { amount_cents: 80 } }, 6000],
    [{ ...card, paid: 60 }, 6000],
    [{ ...card, paid: 6000 }, 6000],
    [{ ...card, gift_cents: 8000, total_cents: 14_000 }, 14_000],
    [{ ...card, gift: { total_cents: 8000 } }, 14_000],
    [{ total_cents: 14_000, payment: card }, 14_000],
    [[card, card], 12_000],
  ] as const)
    assert.equal(cents(order), want, JSON.stringify(order))
  assert.equal(shown({ paid: 1, gift: 20 }), 20)
  assert.equal(shown({ paid: 50, paid_cents: 5000, total: 100 }), 50)
})

test('a read past the walk ceiling or with a negative paid amount has no ceiling', () => {
  assert.equal(cents({ paid_cents: 6000, rows: Array.from({ length: 5000 }, () => 1) }), undefined)
  assert.equal(cents({ paid_cents: -6000, gift_cents: 100 }), undefined)
})

const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(p => Object.hasOwn(R305_DH_VARIANTS, p.name))
const twinOf = (p: (typeof points)[number], input: CorpusCase): CorpusCase | null => {
  const r = p.mutate({ kind: 'oracle_input', oracle: 'composite_receipt', input })
  return r.applied && r.mutated.kind === 'oracle_input' ? (r.mutated.input as CorpusCase) : null
}
test('every variant is registered', () => {
  assert.deepEqual(
    points.map(p => `${p.name}:${p.variant}`).sort(),
    Object.entries(R305_DH_VARIANTS)
      .flatMap(([name, variants]) => variants.map(v => `${name}:${v}`))
      .sort(),
  )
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
