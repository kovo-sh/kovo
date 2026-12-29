// @kernel
/**
 * A refund response may show its cumulative total as a money object, or under `amount_refunded` (the name a large payment
 * provider uses). A refund the server clamped to the paid amount is then conserved, and its response says so.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'

type Json = Record<string, unknown>
const SEED: CorpusCase = loadCorpus(resolve(import.meta.dirname, '..')).find(
  c => c.id === 'r305-review-0eeb0578ae-keyed-payment-points-at-refund-fp',
)!
const ORDER = { id: '1001', total_paid: 100, total_paid_cents: 10_000 }

/** One refund request of 14000 cents, answered with that amount beside `total`; the reads show no refund total. */
const replay = (total: Json) =>
  replayCase({
    ...SEED,
    exchanges: SEED.exchanges.map(x => {
      if (x.id === 'r_base') return { ...x, body: JSON.stringify({ ...ORDER, state: 'paid' }) }
      if (x.id === 'r_fin') return { ...x, body: JSON.stringify({ ...ORDER, state: 'refunded' }) }
      if (x.id !== 'r_a1') return x
      return {
        ...x,
        requestHeaders: { 'content-type': 'application/json' },
        requestJson: { amount: 14_000 },
        body: JSON.stringify({ refund_id: 're_1', amount_cents: 14_000, ...total }),
      }
    }),
  })

const CLAMPED: Readonly<Record<string, Json>> = {
  'control: a number': { refunded_cents: 10_000 },
  'a money object': { refunded: { amount: 10_000, currency: 'usd' } },
  'a money object of text': { total_refunded: { amount: '100.00', currency_code: 'USD' } },
  'a money object on the enclosed order': {
    order: { id: '1001', total_refunded: { amount: 10_000, currency: 'usd' } },
  },
  'amount_refunded on the enclosed order': { order: { id: '1001', amount_refunded: 10_000 } },
}
for (const [label, total] of Object.entries(CLAMPED))
  test(`FP: a refund clamped to the paid amount rejects; its total is ${label}`, () => {
    const v = replay(total)
    assert.equal(v.confirmed, false, v.reason)
  })

test('TP: no total, or a numeric total above the paid amount, confirms', () => {
  for (const total of [{}, { refunded_cents: 14_000 }]) {
    const v = replay(total)
    assert.equal(v.confirmed, true, v.reason)
  }
})
