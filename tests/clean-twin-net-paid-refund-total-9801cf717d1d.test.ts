// @kernel @fixes pmr-9801cf717d1d
/**
 * R3-05 closed loop: a cumulative refund total never meets a paid amount that moved in the window, since a shop may show
 * what is left after refunds. Family `r305_dg_net_paid_refund_total` builds such conserved rounds.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'

import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_DG_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-dg-net-paid-refund-total-9801cf717d1d.mts'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'

const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
const pin = (id: string): CorpusCase => {
  const found = corpus.find(c => c.id === id)
  assert.ok(found, `corpus case ${id}`)
  return found
}
const FP = pin('r305-over-refund-net-paid-refund-total-9801cf717d1d-fp')
const TP = pin('r305-c60-23d9a73d48-prewindow-cents-refund-tp')
type Json = Record<string, unknown>

/** The confirming pin with 60.00 refunded before the window; `paid` is the paid amount of the baseline and final read. */
const confirmed = (paid: readonly [number, number], answer: Json, after: number): boolean => {
  const read = (paid_cents: number, refunded_cents: number): Json => ({
    id: '1001',
    paid_cents,
    refunded_cents,
  })
  const bodies: Record<string, Json> = {
    r_base: read(paid[0], 6000),
    r_a1: { refund_id: 're_1', ...answer },
    r_fin: read(paid[1], after),
  }
  return replayCase({
    ...TP,
    exchanges: TP.exchanges.map(x => ({
      ...x,
      // The refund asks for the amount its answer shows (else 80.00).
      ...(x.id === 'r_a1'
        ? { requestJson: { amount: answer.amount_cents ?? answer.amount ?? 8000 } }
        : {}),
      body: JSON.stringify(bodies[x.id]),
    })),
  }).confirmed
}
const ANSWERS: Readonly<Record<string, Json>> = {
  'an unlabelled major-unit amount': { amount: 80 },
  'no amount': {},
  'an amount above the running total': { amount_cents: 8000, refunded_cents: 7000 },
}

test('the corpus pins hold: net of refunds rejects, a steady paid amount confirms', () => {
  assert.equal(replayCase(FP).confirmed, false)
  assert.equal(replayCase(TP).confirmed, true)
})

for (const [name, answer] of Object.entries(ANSWERS)) {
  test(`FP: 80.00 back after 60.00 of 160.00, paid shown net of refunds, answer with ${name}`, () => {
    assert.equal(confirmed([10_000, 2000], answer, 14_000), false)
  })
  test(`TP twin: 80.00 back after 60.00 of 100.00, paid amount steady, answer with ${name}`, () => {
    assert.equal(confirmed([10_000, 10_000], answer, 14_000), true)
  })
}

test('FP: an amount the refund echoes never stands in for a paid amount that moved', () => {
  assert.equal(confirmed([10_000, 0], { amount_cents: 12_000 }, 18_000), false)
  assert.equal(confirmed([10_000, 10_000], { amount_cents: 12_000 }, 18_000), true, 'TP twin')
})

/** 80.00 back after 60.00, no amount in the answer; `shown` is what both reads show beside `refunded_cents`. */
const steadyRound = (shown: Json, wrap: (order: Json) => Json = o => o): boolean => {
  const read = (refunded_cents: number): string =>
    JSON.stringify(wrap({ id: '1001', refunded_cents, ...shown }))
  const bodies: Record<string, string> = {
    r_base: read(6000),
    r_a1: JSON.stringify({ refund_id: 're_1' }),
    r_fin: read(14_000),
  }
  return replayCase({
    ...TP,
    exchanges: TP.exchanges.map(x => ({
      ...x,
      ...(x.id === 'r_a1' ? { requestJson: { amount: 8000 } } : {}),
      body: bodies[x.id] ?? x.body,
    })),
  }).confirmed
}

test('FP: the paid amount of one nested payment never bounds the refund total of the order', () => {
  const latest_payment = { paid_cents: 10_000 }
  assert.equal(steadyRound({ latest_payment }), false)
  assert.equal(steadyRound({ latest_payment, total_cents: 16_000 }), false)
  assert.equal(steadyRound({ latest_payment, paid: true }), false)
})

test("TP twin: the order's own paid amount, its tender rows and an enveloped order still confirm", () => {
  assert.equal(steadyRound({ paid_cents: 10_000 }), true)
  assert.equal(steadyRound({ payments: [{ paid_cents: 4000 }, { paid_cents: 6000 }] }), true)
  assert.equal(
    steadyRound({ paid_cents: 10_000 }, data => ({ data })),
    true,
  )
})

const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  p => mutatorCategoryOf(p.name) === 'r305_dg_net_paid_refund_total',
)
const twinOf = (p: (typeof points)[number], input: CorpusCase): CorpusCase | null => {
  const r = p.mutate({ kind: 'oracle_input', oracle: 'composite_receipt', input })
  return r.applied && r.mutated.kind === 'oracle_input' ? (r.mutated.input as CorpusCase) : null
}

test('every variant is registered', () => {
  assert.deepEqual(
    points.map(p => p.variant),
    [...R305_DG_VARIANTS.showPaidNetOfRefunds],
  )
})
for (const p of points)
  test(`FP: ${p.variant} applies to the corpus and no mutant confirms`, () => {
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
