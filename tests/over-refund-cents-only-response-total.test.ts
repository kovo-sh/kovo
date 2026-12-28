// @kernel
/**
 * recall-60c5d5d1cf: order reads with unlabelled major-unit totals still confirm an over-refund when the refund response
 * reports its total in cents alone, but only when that total is exactly 100x the final order total.
 * Every case replays the whole composite receipt of the pinned round with its bodies replaced.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'

import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'

const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
const pin = (id: string): CorpusCase => {
  const found = corpus.find(c => c.id === id)
  assert.ok(found, `corpus case ${id}`)
  return found
}
const TP = pin('r305-recall-60c5d5d1cf-cents-only-response-total-tp')
const FP = pin('r305-recall-60c5d5d1cf-mixed-unit-cents-response-fp')
type Json = Record<string, unknown>

/** The confirming pin with its order reads replaced and one refund exchange per entry of `refunds`. */
function confirmed(base: Json, fin: Json, refunds: readonly Json[]): boolean {
  const [read, refund, final] = TP.exchanges
  assert.ok(read && refund && final && TP.composite)
  const actions = refunds.map((body, i) => ({
    ...refund,
    id: `r_a${i + 1}`,
    body: JSON.stringify(body),
  }))
  const composite = structuredClone(TP.composite) as {
    terminalExchangeId: string
    v8OracleInput: { rawInput: { actions: string[] } }
  }
  composite.v8OracleInput.rawInput.actions = actions.map(a => a.id)
  composite.terminalExchangeId = actions.at(-1)!.id
  return replayCase({
    ...TP,
    composite: composite as unknown as CorpusCase['composite'],
    exchanges: [
      { ...read, body: JSON.stringify({ id: '1001', ...base }) },
      ...actions,
      { ...final, body: JSON.stringify({ id: '1001', ...fin }) },
    ],
  } as CorpusCase).confirmed
}
const paid = { total_paid: 100 }
const order = (refunded: number): Json => ({ ...paid, refunded })

test('the corpus pins hold: the TP confirms and the mixed-unit twin rejects', () => {
  assert.equal(replayCase(TP).confirmed, true)
  assert.equal(replayCase(FP).confirmed, false)
})

test('TP: one refund whose response totals 14000 cents beside a final 140 confirms', () => {
  assert.equal(confirmed(order(0), order(140), [{ refund_id: 're_1', refunded_cents: 14000 }]), true)
})

test('TP: two refunds with running cents totals 6000 then 14000 beside a final 140 confirm', () => {
  const refunds = [
    { refund_id: 're_1', refunded_cents: 6000 },
    { refund_id: 're_2', refunded_cents: 14000 },
  ]
  assert.equal(confirmed(order(0), order(140), refunds), true)
})

test('TP: a fractional total confirms despite binary rounding', () => {
  const refund = { refund_id: 're_1', refunded_cents: 14035 }
  assert.equal(confirmed(order(0), order(140.35), [refund]), true)
})

test('FP: a conserved full refund rejects', () => {
  assert.equal(confirmed(order(0), order(100), [{ refund_id: 're_1', refunded_cents: 10000 }]), false)
})

test('FP: an unlabelled order total in cents beside a major-unit paid amount rejects', () => {
  const first = { refund_id: 're_1', refunded_cents: 4000 }
  assert.equal(confirmed(order(0), order(4000), [first]), false)
  assert.equal(confirmed(order(0), order(10000), [first, {}]), false)
  assert.equal(confirmed(order(0), order(10000), [first, { refund_id: 're_2' }]), false)
})

test('FP: without a refund total on both order reads, cents responses reject', () => {
  const refunds = [
    { refund_id: 're_1', amount: 60, refunded_cents: 6000 },
    { refund_id: 're_2', amount: 60, refunded_cents: 6000 },
  ]
  assert.equal(confirmed(paid, paid, refunds), false)
  const over = [{ refund_id: 're_1', refunded_cents: 14000 }]
  assert.equal(confirmed(paid, order(140), over), false)
  assert.equal(confirmed(order(0), paid, over), false)
})

test('FP: a conserved refund whose action is in cents and order in major units rejects', () => {
  const refund = { refund_id: 're_1', amount: 4000, refunded_cents: 4000 }
  assert.equal(confirmed(order(0), order(40), [refund]), false)
})

test('FP: a record whose two refund totals are not 100x apart refuses the cents response', () => {
  const refund = { refund_id: 're_1', refunded_cents: 14000 }
  const twins = { ...order(140), refunded_cents: 140 }
  assert.equal(confirmed(order(0), twins, [refund]), false)
  const mixed = { refund_id: 're_2', refunded: 14000, refunded_cents: 14000 }
  assert.equal(confirmed(order(0), order(140), [refund, mixed]), false)
})
