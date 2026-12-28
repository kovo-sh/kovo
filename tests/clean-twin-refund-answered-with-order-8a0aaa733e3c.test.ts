// @kernel @fixes kernel-r305-qa-c60-23d9a73d4-a90aeb55159a-p0-0eeb0578ae
/**
 * R3-05 closed loop: the gross amount of an order or payment that a refund is answered with is never the refund. Family
 * `r305_dg_refund_answered_with_order` builds such rounds; every shape has a confirming twin beside it.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'

import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_DG_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-dg-refund-answered-with-order-8a0aaa733e3c.mts'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'

const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
const PIN = corpus.find(c => c.id === 'r305-over-refund-answered-with-gross-order-8a0aaa733e3c-fp')!
const SPLIT = corpus.find(
  c => c.id === 'r305-over-refund-answered-with-split-tenders-8a0aaa733e3c-fp',
)!
const TWO = corpus.find(c => c.id === 'r305-c60-23d9a73d48-explicit-cents-two-action-refund-tp')!
const NULL_ID = corpus.find(c => c.id === 'r305-over-refund-null-refund-id-8a0aaa733e3c-fp')!
const POINTER = corpus.find(
  c => c.id === 'r305-review-8a0aaa733e3c-gross-order-points-at-refund-fp',
)!
const NESTED = corpus.find(c => c.id === 'r305-over-refund-nested-payment-8a0aaa733e3c-fp')!
const KEYED = corpus.find(c => c.id === 'r305-review-0eeb0578ae-keyed-payment-points-at-refund-fp')!
const UNREAD = corpus.find(
  c => c.id === 'r305-review-0eeb0578ae-unlabelled-gross-unread-baseline-fp',
)!
const COUNTED = corpus.find(
  c => c.id === 'r305-review2-0eeb0578ae-counted-order-and-refund-ids-fp',
)!
const LISTED = corpus.find(
  c => c.id === 'r305-review2-0eeb0578ae-final-read-lists-smaller-refund-fp',
)!
const LISTED_TP = corpus.find(
  c => c.id === 'r305-review2-0eeb0578ae-final-read-lists-same-refund-tp',
)!
type Json = Record<string, unknown>

/** `seed` (100.00 paid, no refund total) with every refund request holding `sent`, answered with `answers`. */
function confirmed(
  answers: readonly Json[],
  final: Json = {},
  sent: Json = {},
  baseline: Json = {},
): boolean {
  const seed: CorpusCase = answers.length === 1 ? PIN : TWO
  return replayCase({
    ...seed,
    exchanges: seed.exchanges.map(x => {
      if (x.id === 'r_base')
        return {
          ...x,
          body: JSON.stringify({ id: '1001', paid_cents: 10_000, state: 'paid', ...baseline }),
        }
      if (x.id === 'r_fin')
        return { ...x, body: JSON.stringify({ id: '1001', paid_cents: 10_000, ...final }) }
      const answer = x.id === 'r_a1' ? answers[0] : x.id === 'r_a2' ? answers[1] : undefined
      return answer ? { ...x, requestJson: sent, body: JSON.stringify(answer) } : x
    }),
  }).confirmed
}
const GROSS = { amount_cents: 15_000 }
const order = { id: '1001', ...GROSS, state: 'refunded' }
const payment = { id: 'pay_9', order_id: '1001', ...GROSS, state: 'refunded' }

test('FP: the pinned full refund answered with the gross order rejects', () => {
  assert.equal(replayCase(PIN).confirmed, false)
})

test('FP: a gross amount at the root of a refund response is no refund', () => {
  assert.equal(confirmed([order]), false, 'order')
  assert.equal(confirmed([payment]), false, 'payment')
  assert.equal(confirmed([{ ...GROSS, state: 'refunded' }]), false, 'an order without an id')
  assert.equal(confirmed([{ ...order, refund: { id: 're_1' } }]), false, 'beside a refund record')
  assert.equal(
    confirmed([{ ...order, refund: { id: 're_1', amount_cents: 10_000 } }]),
    false,
    'beside the amount of the refund itself',
  )
  assert.equal(confirmed([payment, payment]), false, 'the same payment twice')
  assert.equal(
    confirmed([{ id: 're_1', amount_cents: 2000 }, payment]),
    false,
    'a refund, then a cancelled payment',
  )
  assert.equal(confirmed([order], { refunded_cents: 10_000 }), false, 'capped by the final total')
})

test('FP: the tenders of a split payment, or an order pointing at its latest refund, are no refunds', () => {
  const tender = (id: string): Json => ({ ...payment, id, amount_cents: 7500 })
  assert.equal(replayCase(SPLIT).confirmed, false, 'pin')
  assert.equal(confirmed([tender('pay_1'), tender('pay_2')]), false, 'two tenders')
  assert.equal(
    confirmed([tender('pay_1'), tender('pay_2')], {}, { amount: 5000 }),
    false,
    'two tenders, another amount requested',
  )
  assert.equal(replayCase(POINTER).confirmed, false, 'pin: order with refund_id')
  assert.equal(confirmed([{ ...order, refund_id: 're_1' }]), false, 'order with refund_id')
  assert.equal(
    confirmed([{ order: { ...order, refund_id: 're_1' } }]),
    false,
    'nested order with refund_id',
  )
  assert.equal(confirmed([{ ...order, refund_id: null }]), false, 'order with an unset refund_id')
  assert.equal(confirmed([{ ...payment, refund_id: 're_1' }]), false, 'payment with refund_id')
  assert.equal(
    confirmed([
      { ...order, refund_id: 're_1' },
      { ...order, refund_id: 're_2' },
    ]),
    false,
    'the order twice, each time with its latest refund',
  )
})

test('FP: a refund_id that names no refund, or two of them, prove nothing', () => {
  assert.equal(replayCase(NULL_ID).confirmed, false, 'pin: null refund_id')
  assert.equal(replayCase(NESTED).confirmed, false, 'pin: nested payment')
  for (const none of [null, '', '  ', {}, [], true, 1.5]) {
    const label = JSON.stringify(none)
    assert.equal(confirmed([{ ...GROSS, refund_id: none }]), false, `refund_id ${label}`)
    assert.equal(confirmed([{ ...GROSS, id: none, refund_id: none }]), false, `both ${label}`)
    assert.equal(confirmed([{ ...GROSS, id: none, refund_id: 're_1' }]), false, `id ${label}`)
    assert.equal(confirmed([{ payment: { ...GROSS, refund_id: none } }]), false, `nested ${label}`)
  }
  assert.equal(
    confirmed([{ ...GROSS, refund_id: 're_1', refundId: 're_2' }]),
    false,
    'two different refund ids',
  )
})

test('FP: a payment keyed by another name that points at its refund needs the requested amount', () => {
  assert.equal(replayCase(KEYED).confirmed, false, 'pin')
  const keyed = { payment_id: 'pay_9', ...GROSS, refund_id: 're_1', state: 'refunded' }
  assert.equal(confirmed([keyed]), false, 'no amount requested')
  assert.equal(confirmed([keyed], {}, { amount: 10_000 }), false, 'the paid amount requested')
  assert.equal(
    confirmed([{ id: '1001', payment: { ...GROSS, refund_id: 're_1' } }]),
    false,
    'a nested payment without an id',
  )
})

test('FP: an unlabelled gross amount equal to a total that counts earlier refunds is no refund', () => {
  assert.equal(replayCase(UNREAD).confirmed, false, 'pin')
  const net = { paid_cents: 0, refunded_cents: 15_000 }
  const gross = { id: '1001', amount: 15_000 }
  assert.equal(confirmed([gross], net), false, 'order')
  assert.equal(confirmed([{ order: gross }], net), false, 'nested order')
  assert.equal(confirmed([gross, { refund_id: 're_1', ...GROSS }], net), false, 'beside a refund')
  const steady = { refunded_cents: 15_000 }
  assert.equal(confirmed([gross], steady, {}, { refunded_cents: 0 }), true, 'TP: baseline total 0')
  const refund = { refund_id: 're_1', order_id: '1001', amount: 15_000 }
  assert.equal(confirmed([refund], steady, { amount: 15_000 }), true, 'TP: the refund itself')
})

test('FP: an order whose counted id equals the id of its refund is no refund', () => {
  assert.equal(replayCase(COUNTED).confirmed, false, 'pin')
  const counted = { id: 1, refund_id: 1, ...GROSS }
  assert.equal(confirmed([counted], { id: 1 }, {}, { id: 1 }), false, 'order 1, refund 1')
  assert.equal(confirmed([{ order: counted }], { id: 1 }, {}, { id: 1 }), false, 'nested')
})

test('FP: a gross amount is no refund where the response or the final read shows the refund with another', () => {
  assert.equal(replayCase(LISTED).confirmed, false, 'pin')
  const keyed = { payment_id: 'pay_9', ...GROSS, refund_id: 're_1' }
  const own = { id: 're_1', amount_cents: 10_000 }
  const asked = { amount: 15_000 }
  assert.equal(confirmed([keyed], {}, asked), true, 'stated limit: no read shows another amount')
  assert.equal(confirmed([{ ...keyed, refund: own }], {}, asked), false, 'refund in the answer')
  assert.equal(confirmed([{ ...keyed, refunds: [own] }], {}, asked), false, 'list in the answer')
  assert.equal(confirmed([keyed], { refunds: [own] }, asked), false, 'list in the final read')
  for (const [label, final] of Object.entries({
    'list envelope': { refunds: { object: 'list', data: [own] } },
    'major units': { refunds: [{ id: 're_1', amount: 100 }] },
    'decimal string': { refunds: [{ id: 're_1', amount: '100.00' }] },
    'record without an id': { refund: { amount_cents: 10_000 } },
  }))
    assert.equal(confirmed([{ refund_id: 're_1', ...GROSS }], final), false, label)
  assert.equal(confirmed([GROSS], { refunds: [own] }), false, 'an answer without an id')
  assert.equal(
    confirmed([{ refund: { id: 're_1', ...GROSS } }], { refunds: [own] }),
    false,
    'a refund record that the final read contradicts',
  )
  assert.equal(replayCase(LISTED_TP).confirmed, true, 'TP pin: listed with the same amount')
  const nested = { refund: { id: 1, ...GROSS, payment: { id: 1, amount_cents: 20_000 } } }
  assert.equal(confirmed([nested]), true, 'TP: another object with the same counted id')
  const re = (id: string, amount_cents: number): Json => ({ id, amount_cents })
  assert.equal(
    confirmed([{ refund: re('re_1', 9000) }, { refund: re('re_2', 3000) }], {
      refunds: [re('re_1', 9000), re('re_2', 3000)],
    }),
    true,
    'TP: two refunds of different amounts, both listed',
  )
})

test('a refund total beside a paid amount net of refunds never caps a gross payment', () => {
  const before = { refunded_cents: 6000 }
  const paid = { id: 'pay_9', amount_cents: 12_000 }
  const net = { paid_cents: 2000, refunded_cents: 14_000 }
  assert.equal(confirmed([paid], net, {}, before), false, 'FP: the paid amount moved')
  assert.equal(confirmed([paid], { refunded_cents: 14_000 }, {}, before), true, 'TP: it is steady')
})

test('TP twin: the refund itself, or the order total, above the paid amount confirms', () => {
  const REFUND = { amount_cents: 15_000 }
  const receipt = { refund_id: 're_1', order_id: '1001', ...REFUND }
  assert.equal(confirmed([receipt], {}, REFUND), true, 'refund_id, as requested')
  assert.equal(confirmed([{ refund_id: 're_1', ...REFUND }]), true, 'only a refund_id')
  const twice = { id: 're_1', refund_id: 're_1', ...REFUND }
  assert.equal(confirmed([twice], {}, REFUND), true, 'the same id twice, as requested')
  // Stated limit (fail closed): with counted ids, it is the same as order 1 pointing at refund 1.
  assert.equal(confirmed([twice]), false, 'the same id twice')
  assert.equal(confirmed([{ ...order, refund: { id: 're_1', ...REFUND } }]), true, 'refund record')
  assert.equal(confirmed([REFUND]), true, 'nothing but the amount')
  const total = { refunded_cents: 15_000 }
  assert.equal(confirmed([order], total, {}, { refunded_cents: 0 }), true, 'final total')
  // Stated limit (fail closed): without a refund total in the baseline, the final one may count earlier refunds.
  assert.equal(confirmed([order], total), false, 'final total, baseline total unread')
  const minted = (id: string): Json => ({ id, order_id: '1001', amount_cents: 6000, state: 'done' })
  const asked = { amount: 6000 }
  assert.equal(confirmed([minted('re_1'), minted('re_2')], {}, asked), true, 'as requested')
  const echoed = (refund_id: string): Json => ({ id: '1001', refund_id, amount_cents: 6000 })
  assert.equal(confirmed([echoed('re_1'), echoed('re_2')], {}, asked), true, 'beside the order id')
})

const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  p => mutatorCategoryOf(p.name) === 'r305_dg_refund_answered_with_order',
)
const twinOf = (p: (typeof points)[number], input: CorpusCase): CorpusCase | null => {
  const r = p.mutate({ kind: 'oracle_input', oracle: 'composite_receipt', input })
  return r.applied && r.mutated.kind === 'oracle_input' ? (r.mutated.input as CorpusCase) : null
}

test('every variant is registered, applies to the corpus, and no mutant confirms', () => {
  assert.deepEqual(
    points.map(p => p.variant),
    [...R305_DG_VARIANTS.answerRefundWithGrossRecord],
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
