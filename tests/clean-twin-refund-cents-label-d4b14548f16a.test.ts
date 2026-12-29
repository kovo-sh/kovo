// @kernel @fixes kernel-r305-qa-recall-b1efc6-98c6fa2c7942-p0-86159ec65f
/**
 * R3-05 closed loop: a refund number that a cents label shows to be in cents never meets a paid ceiling in major units.
 * Family `r305_de_refund_cents_label` labels a conserved round's refund in cents; labels that agree with a refund in major
 * units still confirm.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'

import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_DE_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-de-refund-cents-label-d4b14548f16a.mts'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'

const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
const pin = (id: string): CorpusCase => {
  const found = corpus.find(c => c.id === id)
  assert.ok(found, `corpus case ${id}`)
  return found
}
const FP = pin('r305-over-refund-nested-final-total-in-cents-d4b14548f16a-fp')
const TP = pin('r305-recall-b1efc6a474-enveloped-cents-response-tp')
type Json = Record<string, unknown>

/** The pinned round with its order reads and its refund response replaced; `paid` is the order's paid amount. */
const confirmed = (paid: Json, base: Json, response: Json, fin: Json): boolean => {
  const order = { id: '1001', ...paid }
  const bodies: Record<string, Json> = {
    r_base: { ...order, ...base },
    r_a1: { refund_id: 're_1', ...response },
    r_fin: { ...order, ...fin },
  }
  return replayCase({
    ...TP,
    exchanges: TP.exchanges.map(x => ({
      ...x,
      ...(x.id === 'r_a1'
        ? { requestJson: { amount: response.amount_cents ?? response.amount ?? 4000 } }
        : {}),
      body: JSON.stringify(bodies[x.id]),
    })),
  }).confirmed
}
const refund = (o: Json): Json => ({ refund: o })
const MAJOR = { total_paid: 100 }
const BOTH = { ...MAJOR, total_paid_cents: 10000 }

test('the corpus pins hold: the refund in cents rejects and the order total labelled in cents confirms', () => {
  assert.equal(replayCase(FP).confirmed, false)
  assert.equal(replayCase(TP).confirmed, true)
})

test('FP: a conserved refund in cents rejects wherever its cents label shows', () => {
  const amount = { amount: 4000 }
  const total = { refunded: 4000 }
  const both = { ...total, refunded_cents: 4000 }
  const none = { refunded: 0, refunded_cents: 0 }
  const rounds: Record<string, readonly [Json, Json, Json]> = {
    'nested total': [{}, amount, refund(both)],
    'nested total, label as text': [{}, amount, refund({ ...total, refunded_cents: '4000' })],
    'nested total, camel case': [{}, amount, refund({ ...total, refundedCents: 4000 })],
    'nested total, label of an amount': [{}, amount, refund({ ...total, amount_cents: 4000 })],
    'label on the response': [{}, { ...amount, amount_cents: 4000 }, refund(total)],
    'other label on the response': [{}, { ...amount, refund_amount_cents: 4000 }, refund(total)],
    'order total on the final read': [{}, amount, both],
    'order total on both reads': [none, amount, both],
    'order total, silent response': [none, {}, both],
    'order total, label on the response': [{ refunded: 0 }, both, total],
    'customer total': [{ customer: none }, amount, { customer: both }],
    'a line in major units beside it': [
      {},
      amount,
      { lines: [{ amount: 40 }], ...refund({ ...total, amount_cents: 4000 }) },
    ],
  }
  // R3-05 review: 140 is the price of the 1.40 line in cents, so this is a conserved refund of that line.
  rounds['a refunded line in both units'] = [
    {},
    { amount: 140 },
    { lines: [{ amount: 1.4, amount_cents: 140 }], ...refund({ refunded: 140 }) },
  ]
  for (const paid of [MAJOR, BOTH])
    for (const [name, round] of Object.entries(rounds))
      assert.equal(confirmed(paid, ...round), false, `${name} ${JSON.stringify(paid)}`)
})

const none = { refunded: 0, refunded_cents: 0 }
const both = { refunded: 140, refunded_cents: 14000 }

test('TP twin: a refund of 140.00 confirms when both sides are labelled in cents', () => {
  const rounds: Readonly<Record<string, readonly [Json, Json, Json]>> = {
    'order total': [none, { amount: 140 }, both],
    'order total, labelled response': [none, { amount: 140, amount_cents: 14000 }, both],
  }
  const echoed = { amount: 140, amount_cents: 14000 }
  assert.equal(confirmed(BOTH, {}, echoed, { state: 'refunded' }), false, 'response only')
  assert.equal(confirmed(BOTH, {}, echoed, both), false, 'order total on the final read only')
  for (const [name, round] of Object.entries(rounds)) {
    assert.equal(confirmed(BOTH, ...round), true, name)
    assert.equal(confirmed(MAJOR, ...round), false, `unlabelled paid amount: ${name}`)
  }
})

test('FP: a refund total that is unlabelled, disagrees with its label or sits in no owned record rejects', () => {
  const amount = { amount: 140, amount_cents: 14000 }
  const rounds: Readonly<Record<string, readonly [Json, Json, Json]>> = {
    'unlabelled total': [{ refunded: 0 }, amount, { refunded: 140 }],
    'unlabelled total on the final read': [{}, amount, { refunded: 140 }],
    'nested total beside the paid amount': [{}, amount, refund(both)],
    'total that disagrees with its label': [none, amount, { ...both, refunded: 100 }],
    'clamped total written as text': [{}, amount, { refunded_cents: '10000' }],
    'two labels that disagree': [none, amount, { ...both, total_refunded_cents: 10000 }],
    'amount that disagrees with its label': [
      {},
      { amount: 40, amount_cents: 14000 },
      { state: 'refunded' },
    ],
  }
  for (const [name, round] of Object.entries(rounds))
    assert.equal(confirmed(BOTH, ...round), false, name)
})

const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  p => mutatorCategoryOf(p.name) === 'r305_de_refund_cents_label',
)
const twinOf = (p: (typeof points)[number], input: CorpusCase): CorpusCase | null => {
  const r = p.mutate({ kind: 'oracle_input', oracle: 'composite_receipt', input })
  return r.applied && r.mutated.kind === 'oracle_input' ? (r.mutated.input as CorpusCase) : null
}

test('every variant is registered, applies to the corpus, and no mutant confirms', () => {
  assert.deepEqual(
    points.map(p => p.variant),
    [...R305_DE_VARIANTS.labelRefundNumberInCents],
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
