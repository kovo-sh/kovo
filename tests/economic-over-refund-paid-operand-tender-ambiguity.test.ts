// @kernel @fixes pmr-2a2eb109bbeb pmr-69382f28b04a pmr-420f1ba37346 pmr-5fcfdc2e31b7 pmr-6179eecdf787
/**
 * An amount an order shows beside its charge (a latest payment, a line price, a gross amount, a row with a total) has the
 * same shape on the wire as a second tender. A shop that took both tenders may refund both, and is not underpaid, so a
 * claim that only exceeds the charge must reject, whatever the key is called. A claim beyond every amount shown is a true
 * finding and must still confirm: each shape below pins both sides.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'

import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'

type Json = Record<string, unknown>
const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
/** The verdict on corpus case `id` with the bodies (and the sent refund) of the named exchanges replaced. */
const confirmed = (id: string, bodies: Readonly<Record<string, Json>>, sent?: Json): boolean => {
  const c = corpus.find(x => x.id === id)
  assert.ok(c, `corpus case ${id}`)
  const exchanges: CorpusCase['exchanges'] = c.exchanges.map(x => {
    const body = bodies[x.id]
    assert.ok(body, `body of ${x.id}`)
    const replaced = { ...x, body: JSON.stringify(body) }
    return sent && x.requestJson !== undefined ? { ...replaced, requestJson: sent } : replaced
  })
  return replayCase({ ...c, exchanges }).confirmed
}

/** One refund of `amount_cents` on an order that showed no refund before. */
const refunded = (order: Json, amount_cents: number): boolean => {
  const read = (refunded_cents: number): Json => ({ id: '1001', ...order, refunded_cents })
  return confirmed(
    'r305-review-pmr-9801cf717d1d-steady-latest-payment-tp',
    { r_base: read(0), r_a1: { refund_id: 're_1', amount_cents }, r_fin: read(amount_cents) },
    { amount_cents },
  )
}

const paid = { paid_cents: 10_000 }
const REFUND_SHAPES: ReadonlyArray<{
  finding: string
  key: string
  order: (key: string) => Json
  /** Above the charge alone, within all that the order shows. */
  within: number
  above: number
}> = [
  {
    finding: 'pmr-2a2eb109bbeb: a nested latest payment',
    key: 'latest_payment',
    order: key => ({ ...paid, [key]: { paid_cents: 10_000 } }),
    within: 14_000,
    above: 20_001,
  },
  {
    finding: 'pmr-69382f28b04a: an unchanged line price',
    key: 'line',
    order: key => ({ ...paid, [key]: { amount_cents: 10_000 } }),
    within: 14_000,
    above: 20_001,
  },
  {
    // A row that shows one amount in both units raises the ceiling by at most both of them.
    finding: 'pmr-420f1ba37346: order lines in both units',
    key: 'lines',
    order: key => ({ ...paid, [key]: [{ amount: 100, amount_cents: 10_000 }] }),
    within: 14_000,
    above: 30_001,
  },
  {
    finding: 'pmr-6179eecdf787: a gross order amount beside a smaller charge',
    key: 'order_amount',
    order: key => ({ amount_paid_cents: 100, [key]: 120 }),
    within: 110,
    above: 12_101,
  },
]
for (const { finding, key, order, within, above } of REFUND_SHAPES)
  test(finding, () => {
    for (const name of [key, 'gift_card', 'zorb']) {
      assert.equal(refunded(order(name), within), false, `FP: ${name}, ${within} back`)
      assert.equal(refunded(order(name), above), true, `TP twin: ${name}, ${above} back`)
    }
  })

test('pmr-5fcfdc2e31b7: a row with its own total beside a short charge', () => {
  const fulfilled = (key: string, total: number): boolean =>
    confirmed('r305-c60-aa4059e055-underpaid-short-of-tenders-tp', {
      base: { id: 42, order_total: 100, status: 'pending' },
      act: { id: 42, status: 'paid' },
      fin: { id: 42, amount_paid: 50, [key]: [{ total }], order_total: 100, status: 'paid' },
    })
  for (const key of ['items', 'payments', 'zorb']) {
    assert.equal(fulfilled(key, 100), false, `FP: ${key} of 100`)
    assert.equal(fulfilled(key, 50), false, `FP: ${key} of 50 settle the order exactly`)
    assert.equal(fulfilled(key, 49), true, `TP twin: ${key} of 49 leave it short`)
  }
})
