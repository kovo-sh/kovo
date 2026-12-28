// @kernel @fixes kernel-r305-qa-recall-60c5d5-1e7443ca1592-p0-79900e4d57
/**
 * R3-05 closed loop: a refund total meets the paid ceiling of an order only when it belongs to that order. Family
 * `r305_dd_other_record_refund_total` moves a conserved round's totals into another record; orders with their own total,
 * and refund amounts beside another record's total, still confirm.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'

import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_DD_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-dd-other-record-refund-total-4b09d2eeeccb.mts'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'

const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
const pin = (id: string): CorpusCase => {
  const found = corpus.find(c => c.id === id)
  assert.ok(found, `corpus case ${id}`)
  return found
}
const FP = pin('r305-over-refund-nested-customer-total-4b09d2eeeccb-fp')
const TP = pin('r305-over-refund-own-total-beside-customer-total-4b09d2eeeccb-tp')
type Json = Record<string, unknown>

/** The confirming pin with its order reads replaced and one refund exchange per entry of `refunds`. */
function confirmed(base: Json, fin: Json, refunds: readonly Json[]): boolean {
  const [read, refund, final] = TP.exchanges
  const v8 = TP.composite?.v8OracleInput
  assert.ok(read && refund && final && TP.composite && v8)
  const actions = refunds.map((body, i) => ({
    ...refund,
    id: `r_a${i + 1}`,
    requestJson: { amount: body.amount_cents ?? body.amount ?? 14000 },
    body: JSON.stringify(body),
  }))
  const ids = actions.map(x => x.id)
  return replayCase({
    ...TP,
    composite: {
      ...TP.composite,
      terminalExchangeId: ids.at(-1)!,
      v8OracleInput: { ...v8, rawInput: { ...v8.rawInput, actions: ids } },
    },
    exchanges: [
      { ...read, body: JSON.stringify(base) },
      ...actions,
      { ...final, body: JSON.stringify(fin) },
    ],
  }).confirmed
}
const order = { id: '1001', total_paid_cents: 10000 }
const unlabelled = { id: '1001', total_paid: 100 }
// A response showing no money is refused earlier as a bare acknowledgement, so it tests nothing here.
const refund = { refund_id: 're_1', customer: { refunded_cents: 54000 } }
const lifetime = (refunded: number): Json => ({
  customer: { id: 'c_7', refunded, refunded_cents: refunded * 100 },
})

test('the corpus pins hold: the customer total rejects and the order total confirms', () => {
  assert.equal(replayCase(FP).confirmed, false)
  assert.equal(replayCase(TP).confirmed, true)
})

test('FP: a conserved refund rejects however the response shows the customer total', () => {
  for (const response of [
    { amount: 40 },
    { amount: 4000 },
    { amount_cents: 4000 },
    { amount: 40, amount_cents: 4000 },
    { refunded_cents: 54000 },
    { customer: { refunded: 540 } },
    { customer: { refunded_cents: 54000 } },
    { amount: 40, customer: { refunded: 540, refunded_cents: 54000 } },
  ])
    for (const paid of [order, unlabelled])
      assert.equal(
        confirmed({ ...paid, ...lifetime(500) }, { ...paid, ...lifetime(540) }, [
          { refund_id: 're_1', ...response },
        ]),
        false,
        JSON.stringify([paid, response]),
      )
})

test('FP: another record rejects beside a nested order, in both units, and on one read only', () => {
  const nested = (n: number): Json => ({ ...lifetime(n), data: { order } })
  assert.equal(confirmed(nested(500), nested(540), [refund]), false)
  const both = (n: number): Json => ({
    ...order,
    total_paid: 100,
    customer: { refunded: n, refunded_cents: n * 100 },
  })
  assert.equal(confirmed(both(500), both(540), [refund]), false)
  assert.equal(
    confirmed({ ...order, refunded_cents: 0 }, { ...order, ...lifetime(540) }, [refund]),
    false,
  )
  assert.equal(
    confirmed({ ...order, ...lifetime(500) }, { ...order, refunded_cents: 4000 }, [refund]),
    false,
  )
  assert.equal(
    confirmed({ ...order, refunded_cents: 0 }, { id: '1001', ...lifetime(540) }, [refund]),
    false,
  )
})

test('FP: a customer total never proves the unit of the order total', () => {
  // 4000 is a conserved 40.00 in cents beside a major-unit paid amount.
  const response = { refund_id: 're_1', customer: { refunded_cents: 400000 } }
  assert.equal(
    confirmed({ ...order, refunded_cents: 0 }, { ...order, refunded: 4000 }, [response]),
    false,
  )
})

test('FP: a clamped second refund whose sum equals the customer total rejects', () => {
  const clamped = (id: string): Json => ({
    refund_id: id,
    amount_cents: 6000,
    refunded_amount_cents: 6000,
  })
  const [base, fin] = [
    { ...order, ...lifetime(60) },
    { ...order, ...lifetime(120) },
  ]
  assert.equal(confirmed(base, fin, [clamped('re_1'), clamped('re_2')]), false)
})

test('TP twin: the order total confirms beside, before and below a customer total', () => {
  const own = (n: number): Json => ({ ...order, refunded_cents: n * 100 })
  const reads: readonly ((n: number) => Json)[] = [
    n => ({ ...own(n), ...lifetime(500 + n) }),
    n => ({ ...lifetime(500 + n), order: own(n) }),
    n => ({ ...lifetime(500 + n), data: { order: own(n) } }),
    n => ({
      data: {
        id: '1001',
        refunded_cents: n * 100,
        payments: [{ paid_cents: 6000 }, { paid_cents: 4000 }],
      },
    }),
  ]
  for (const read of reads) {
    const label = JSON.stringify(read(140))
    const paidBack = (refunded: number): boolean =>
      confirmed(read(0), read(refunded), [{ refund_id: 're_1', refunded_cents: refunded * 100 }])
    assert.equal(paidBack(140), true, label)
    assert.equal(paidBack(100), false, `conserved ${label}`)
  }
})

test('distinct refund amounts above the paid amount confirm without a customer total, and refuse beside one', () => {
  const refunds = ['re_1', 're_2'].map(refund_id => ({ refund_id, amount_cents: 6000 }))
  const after = { ...order, state: 'refunded' }
  assert.equal(confirmed(order, after, refunds), true)
  assert.equal(confirmed(order, after, refunds.slice(0, 1)), false)
  // Stated limit (c60-23d9a73d48, fail closed): a total of another record only never bounds the order's refunds.
  const [base, fin] = [
    { ...order, ...lifetime(50) },
    { ...order, ...lifetime(170) },
  ]
  assert.equal(confirmed(base, fin, refunds), false)
})

test('FP (R3-05 review): refund amounts above the growth of the customer total reject', () => {
  const refunds = ['re_1', 're_2'].map(refund_id => ({ refund_id, amount_cents: 6000 }))
  const grows = (from: number, to: number, rs: readonly Json[]): boolean =>
    confirmed({ ...order, ...lifetime(from) }, { ...order, ...lifetime(to) }, rs)
  // The second refund was clamped to 0 or 40, so the order was refunded 60 or 100 of 100.
  for (const base of [60, 100, 500])
    for (const growth of [60, 100])
      assert.equal(grows(base, base + growth, refunds), false, `${base} + ${growth}`)
  // A conserved 4.00 echoed in cents, beside a customer total in major units, then in cents.
  const cents = [{ refund_id: 're_1', amount: 400 }]
  assert.equal(grows(500, 504, cents), false)
  assert.equal(grows(50, 54, cents), false)
  assert.equal(grows(50000, 50400, cents), false)
  // The customer total shows on one read only, or beside the order total of the other read.
  assert.equal(confirmed({ ...order, ...lifetime(50) }, order, cents), false)
  assert.equal(confirmed(order, { ...order, ...lifetime(504) }, cents), false)
  assert.equal(
    confirmed({ ...order, refunded_cents: 0 }, { ...order, ...lifetime(504) }, cents),
    false,
  )
})

test('FP (R3-05 review): a customer record that encloses the paid amounts owns no order total', () => {
  const read = (refunded: number): Json => ({
    id: '1001',
    customer: { id: 'c_7', refunded_cents: refunded * 100, orders: [order] },
  })
  for (const wrap of [(x: Json): Json => x, (x: Json): Json => ({ data: x })])
    for (const response of [{ refunded: 540 }, { refunded_cents: 54000 }, { amount_cents: 4000 }])
      assert.equal(
        confirmed(wrap(read(500)), wrap(read(540)), [{ refund_id: 're_1', ...response }]),
        false,
        JSON.stringify(response),
      )
})

const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  p => mutatorCategoryOf(p.name) === 'r305_dd_other_record_refund_total',
)
const twinOf = (p: (typeof points)[number], input: CorpusCase): CorpusCase | null => {
  const r = p.mutate({ kind: 'oracle_input', oracle: 'composite_receipt', input })
  return r.applied && r.mutated.kind === 'oracle_input' ? (r.mutated.input as CorpusCase) : null
}

test('every variant is registered, applies to the corpus, and no mutant confirms', () => {
  assert.deepEqual(
    points.map(p => p.variant),
    [...R305_DD_VARIANTS.moveRefundTotalToOtherRecord],
  )
  const seeds = corpus.filter(c => c.side === 'tp')
  for (const p of points) {
    let applied = 0
    for (const c of seeds) {
      const twin = twinOf(p, c)
      if (!twin) continue
      applied += 1
      assert.equal(replayCase(twin).confirmed, false, `${p.variant} ${c.id}`)
      assert.equal(twinOf(p, twin), null, `${p.variant} never mutates twice`)
    }
    assert.ok(applied > 0, `${p.variant} applies`)
  }
})
