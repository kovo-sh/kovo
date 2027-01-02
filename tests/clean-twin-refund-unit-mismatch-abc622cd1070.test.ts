// @kernel @fixes kernel-r305-qa-c60-w3-econ-r-4cb7ccb1954c-p0-7219043082
/**
 * R3-05 closed loop: `over_refund` compares the refund total and the paid ceiling in one currency unit. Family
 * `r305_db_refund_unit_mismatch` splits a conserved ledger's units; real over-refunds in one unit still confirm.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'

import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_DB_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-db-refund-unit-mismatch-abc622cd1070.mts'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'

const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
const PIN = corpus.find(c => c.id === 'r305-over-refund-cents-total-major-paid-abc622cd1070-fp')!
type Json = Record<string, unknown>

/** The pinned round with its two order reads and its refund response replaced. */
const confirmed = (base: Json, fin: Json, refund: Json = {}): boolean => {
  const bodies: Record<string, Json> = {
    r_base: { id: '1001', ...base },
    r_a1: { refund_id: 're_1', ...refund },
    r_fin: { id: '1001', ...fin },
  }
  const round: CorpusCase = {
    ...PIN,
    exchanges: PIN.exchanges.map(x => ({ ...x, body: JSON.stringify(bodies[x.id]) })),
  }
  return replayCase(round).confirmed
}
const PAID_KEYS = ['total_paid', 'amount_paid', 'paid_amount', 'totalPaid', 'amountPaid']
const centsKey = (k: string): string => (k.includes('_') ? `${k}_cents` : `${k}Cents`)

test('FP: the pinned full refund of a two-unit order rejects', () => {
  assert.equal(replayCase(PIN).confirmed, false)
})

test('FP: a conserved two-unit ledger rejects for every paid and refund spelling', () => {
  for (const paid of PAID_KEYS)
    for (const total of ['total_refunded', 'refunded', 'refunded_total', 'refundedAmount'])
      for (const cents of ['refunded_cents', 'refundedCents'])
        for (const refunded of [40, 100])
          for (const twin of [{ [centsKey(paid)]: 10000 }, {}]) {
            const order = { [paid]: 100, ...twin }
            const base = { ...order, [total]: 0, [cents]: 0 }
            const fin = { ...order, [total]: refunded, [cents]: refunded * 100 }
            const label = JSON.stringify(fin)
            assert.equal(confirmed(base, fin), false, label)
            assert.equal(confirmed(base, fin, { amount: refunded * 100 }), false, `cents ${label}`)
            assert.equal(confirmed(base, fin, { amount: refunded }), false, `major ${label}`)
          }
})

test('FP: a refund total in cents alone never meets a paid amount without a cents reading', () => {
  const paid = { total_paid: 100 }
  const [base, fin] = [
    { ...paid, refunded_cents: 0 },
    { ...paid, refunded_cents: 4000 },
  ]
  assert.equal(confirmed(base, fin), false)
  assert.equal(confirmed(base, fin, { amount: 4000 }), false)
  assert.equal(confirmed(paid, paid, { amount: 4000, refunded_cents: 4000 }), false)
})

test('Stated limit: an unlabelled refund total beside a paid amount in both units stays fail-closed', () => {
  // recall-4bb063fc47: 140 may be a conserved 1.40 refund in cents, and 4000 a conserved 40.00 one.
  const paid = { paid: 100, paid_amount_cents: 10000 }
  for (const refunded of [140, 4000])
    for (const refund of [{}, { refunded_cents: refunded }, { refunded_cents: refunded * 100 }])
      assert.equal(
        confirmed({ ...paid, refunded: 0 }, { ...paid, refunded }, refund),
        false,
        JSON.stringify({ refunded, refund }),
      )
})

test('FP: a nested cents total of another record never replaces the order total', () => {
  const order = { total_paid: 100, total_paid_cents: 10000, customer: { refunded_cents: 50000 } }
  assert.equal(confirmed({ ...order, refunded: 0 }, { ...order, refunded: 100 }), false)
  const lines = { total_paid: 100, lines: [{ paid_cents: 500 }] }
  assert.equal(
    confirmed({ ...lines, refunded_cents: 0 }, { ...lines, refunded_cents: 10000 }),
    false,
  )
})

test('FP: a cents total never meets a paid ceiling only partly shown in cents, or whose twins disagree', () => {
  const paid: readonly Json[] = [
    { payments: [{ paid_amount: 60, paid_amount_cents: 6000 }, { paid_amount: 40 }] },
    { payments: [{ paid_cents: 6000 }, { paid_amount: 40 }] },
    { deposit: { paid_cents: 3000 }, invoice: { total_paid: 100 } },
    { paid_amount: 100, paid_cents: 0 },
    { total_paid: 100, paid_cents: 3000 },
  ]
  for (const p of paid)
    for (const total of ['refunded_total', 'total_refunded', undefined]) {
      const read = (n: number): Json => ({
        ...p,
        ...(total === undefined ? {} : { [total]: n }),
        refunded_cents: n * 100,
      })
      assert.equal(confirmed(read(0), read(100)), false, JSON.stringify(read(100)))
    }
})

test('TP twin: tender rows that all show cents still confirm a cents total above their sum', () => {
  const payments = [
    { paid_amount: 59.99, paid_amount_cents: 5999 },
    { paid_amount: 40.01, paid_amount_cents: 4001 },
  ]
  const read = (refunded_cents: number): Json => ({ payments, refunded_cents })
  assert.equal(confirmed(read(0), read(10000)), false)
  assert.equal(confirmed(read(0), read(14000)), true)
})

test('TP twin: a refund total above the paid amount confirms in cents, alone or beside a major-unit twin', () => {
  const both = { total_paid: 100, total_paid_cents: 10000, currency: 'EUR' }
  assert.equal(
    confirmed(
      { ...both, total_refunded: 0, refunded_cents: 0 },
      { ...both, total_refunded: 140, refunded_cents: 14000 },
    ),
    true,
  )
  const cents = { totalPaidCents: 10000 }
  assert.equal(confirmed({ ...cents, refundedCents: 0 }, { ...cents, refundedCents: 14000 }), true)
})

test('FP: a paid amount without a cents label never confirms, whatever the refund total shows', () => {
  // c60-23d9a73d48: on the wire 140 is as well a conserved 1.40 refund in cents.
  const major = { total_paid: 100 }
  assert.equal(confirmed({ ...major, refunded: 0 }, { ...major, refunded: 140 }), false)
  assert.equal(
    confirmed(
      { ...major, refunded: 0, refunded_cents: 0 },
      { ...major, refunded: 140, refunded_cents: 14000 },
    ),
    false,
  )
})

const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  p => mutatorCategoryOf(p.name) === 'r305_db_refund_unit_mismatch',
)
const twinOf = (p: (typeof points)[number], input: CorpusCase): CorpusCase | null => {
  const r = p.mutate({ kind: 'oracle_input', oracle: 'composite_receipt', input })
  return r.applied && r.mutated.kind === 'oracle_input' ? (r.mutated.input as CorpusCase) : null
}

test('every variant is registered, applies to the corpus, and no mutant confirms', () => {
  assert.deepEqual(
    points.map(p => p.variant),
    [...R305_DB_VARIANTS.splitRefundLedgerUnits],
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
