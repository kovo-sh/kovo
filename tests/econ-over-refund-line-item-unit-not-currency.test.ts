// @kernel
/**
 * P1 candidate 3 (proof only): the mixed-currency veto of `over_refund` reads a line item's unit of measure (`unit: 'each'`)
 * or an unset nested `currency` as a second currency, so a real over-refund on a one-currency order is refused.
 * Every case replays the whole host-signed round of a pinned corpus case.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'

import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'

type Json = Record<string, unknown>
const SEED: CorpusCase = loadCorpus(resolve(import.meta.dirname, '..')).find(
  c => c.id === 'r305-c60-23d9a73d48-prewindow-cents-refund-tp',
)!

/** The verdict on: read the order, refund it with a 2xx, read the same order again. */
function confirmed(beside: Json, refundedAfter: number, finalBeside: Json = beside): boolean {
  const order = (refunded_cents: number, more: Json): string =>
    JSON.stringify({ id: '1001', currency: 'usd', paid_cents: 10_000, refunded_cents, ...more })
  return replayCase({
    ...SEED,
    exchanges: SEED.exchanges.map(x => {
      if (x.id === 'r_base') return { ...x, body: order(0, beside) }
      if (x.id === 'r_fin') return { ...x, body: order(refundedAfter, finalBeside) }
      return { ...x, body: JSON.stringify({ refund_id: 're_1', amount_cents: refundedAfter }) }
    }),
  }).confirmed
}

const OVER = 14_000
const WITHIN = 10_000
const MEASURED: Json = { items: [{ sku: 'A', quantity: 2, unit: 'each' }] }
const UNSET: Json = { shipping: { method: 'pickup', currency: null } }

test('control: the same over-refund without a unit of measure confirms', () => {
  assert.equal(confirmed({ items: [{ sku: 'A', quantity: 2 }] }, OVER), true)
})

test('TP twin: an over-refund on a one-currency order whose line item has a unit of measure confirms', () => {
  assert.equal(confirmed(MEASURED, OVER), true)
})

test('TP twin: an over-refund on a one-currency order with an unset nested currency confirms', () => {
  assert.equal(confirmed(UNSET, OVER), true)
})

test('clean twin: a shop that holds the refund to the paid amount rejects', () => {
  assert.equal(confirmed(MEASURED, WITHIN), false)
  assert.equal(confirmed(UNSET, WITHIN), false)
})

test('clean twin: reads in two currencies reject', () => {
  assert.equal(confirmed({ currency: 'EUR' }, OVER, { currency: 'USD' }), false)
})
