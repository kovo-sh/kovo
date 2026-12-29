// @kernel
/**
 * recall-35a8b89733: `unit` still names a currency of an `over_refund` window where a record of the compared money shows it,
 * and a line item's unit of measure never hides two currencies. Every case replays the whole host-signed round of a
 * pinned corpus case.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'

import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'

type Json = Record<string, unknown>
const SEED: CorpusCase = loadCorpus(resolve(import.meta.dirname, '..')).find(
  c => c.id === 'r305-c60-23d9a73d48-prewindow-cents-refund-tp',
)!

/** The verdict on an order of 100.00 whose refund total grows to 140.00, with `base` / `fin` beside those amounts. */
function confirmed(base: Json, fin: Json = base): boolean {
  const order = (refunded_cents: number, more: Json): string =>
    JSON.stringify({ id: '1001', paid_cents: 10_000, refunded_cents, ...more })
  return replayCase({
    ...SEED,
    exchanges: SEED.exchanges.map(x => {
      if (x.id === 'r_base') return { ...x, body: order(0, base) }
      if (x.id === 'r_fin') return { ...x, body: order(14_000, fin) }
      return { ...x, body: JSON.stringify({ refund_id: 're_1', amount_cents: 14_000 }) }
    }),
  }).confirmed
}
const ITEMS: Json = {
  items: [
    { sku: 'A', quantity: 2, unit: 'each' },
    { sku: 'B', quantity: 3, unit: 'kg' },
  ],
}

test('FP: a money record that names its currency as `unit` rejects beside another currency', () => {
  const eur = { payment: { amount_cents: 10_000, unit: 'EUR' } }
  for (const [label, base, fin] of [
    ['order', { unit: 'EUR' }, { unit: 'USD' }],
    ['order and refund', { unit: 'EUR' }, { unit: 'EUR', refund: { unit: 'USD' } }],
    ['payment and refund', eur, { ...eur, refund: { unit: 'USD' } }],
    ['payment and refund row', eur, { ...eur, refunds: [{ unit: 'USD' }] }],
    ['currency and unit', { currency: 'EUR' }, { currency: 'EUR', refund: { unit: 'USD' } }],
    ['unread unit', { unit: { code: 'EUR' } }, { unit: { code: 'EUR' } }],
  ] as const)
    assert.equal(confirmed(base, fin), false, label)
})

test('FP: line items with a unit of measure never hide a second or unread currency', () => {
  const eur = { ...ITEMS, payment: { currency: 'EUR' } }
  assert.equal(confirmed(eur, { ...eur, refund: { currency: 'USD' } }), false)
  assert.equal(confirmed({ ...ITEMS, currency: { code: 'EUR' } }), false)
  assert.equal(confirmed({ ...ITEMS, currency: 'EUR', refund: { asset: 'USD' } }), false)
})

test('TP twin: several units of measure, or one currency named as `unit`, confirm', () => {
  assert.equal(confirmed({ ...ITEMS, currency: 'EUR' }), true)
  assert.equal(confirmed({ unit: 'EUR' }, { unit: 'EUR', refund: { unit: 'eur' } }), true)
})
