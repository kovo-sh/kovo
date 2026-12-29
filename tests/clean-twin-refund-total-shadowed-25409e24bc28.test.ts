// @kernel @fixes kernel-r305-qa-c60-3b17094b1-0a93f9be424c-p0-29d8700407
/**
 * R3-05 closed loop for family DP: no other member hides a refund total or a refunded amount. Every total the order owns
 * must be the same number, or its major-unit twin, or the window is refused; a refund counts as money collected.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'

import { PARAMETERIZED_MUTATOR_VARIANTS } from '../scripts/lib/clean-twin-mutator.mts'
import { R305_DP_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-dp-refund-total-shadowed-25409e24bc28.mts'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import { refundTotalReader } from '../src/server/kernel/support/hydrate-3.ts'

type Json = Record<string, unknown>
const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
const pin = (id: string): CorpusCase => {
  const found = corpus.find(c => c.id === `r305-${id}-25409e24bc28-fp`)
  assert.ok(found, `corpus case ${id}`)
  return found
}
const RESPONSE = pin('over-refund-requested-cents-shadows-total')
const READS = pin('over-refund-money-object-shadows-payment-total')
const NET = pin('underpaid-net-paid-beside-amount-refunded')
const confirms = (c: CorpusCase, bodies: Readonly<Record<string, Json>>): boolean =>
  replayCase({
    ...c,
    exchanges: c.exchanges.map(x =>
      bodies[x.id] ? { ...x, body: JSON.stringify(bodies[x.id]) } : x,
    ),
  }).confirmed

test('the corpus pins reject', () => {
  for (const c of [RESPONSE, READS, NET]) assert.equal(replayCase(c).confirmed, false, c.id)
})

test('TP twin: the same over-refund confirms when both reads show 14000, whatever the response shows', () => {
  const read = (refunded_cents: number): Json => ({
    id: '1001',
    paid_cents: 10_000,
    refunded_cents,
  })
  const answers: readonly Json[] = [
    { total_refunded: 14_000, refunded: { requested_cents: 14_000, currency: 'usd' } },
    { refunded_cents: 14_000, refunded: 'full' },
    {},
  ]
  for (const total of answers) {
    const r_a1 = { refund_id: 're_1', amount_cents: 14_000, ...total }
    const label = JSON.stringify(total)
    assert.equal(confirms(RESPONSE, { r_base: read(0), r_a1, r_fin: read(14_000) }), true, label)
    assert.equal(confirms(RESPONSE, { r_base: read(0), r_a1, r_fin: read(10_000) }), false, label)
    assert.equal(confirms(RESPONSE, { r_a1 }), false, `no total in the reads: ${label}`)
  }
  const nested = (refunded_cents: number): Json => ({ paid_cents: 10_000, refunded_cents })
  const r_base = { id: '1001', payment: nested(0) }
  const fin = (shown: Json): Json => ({ id: '1001', ...shown, payment: nested(14_000) })
  assert.equal(
    confirms(READS, { r_base, r_fin: fin({ refunded_cents: 14_000, total_refunded: 140 }) }),
    true,
  )
  assert.equal(
    confirms(READS, { r_base, r_fin: fin({ refunded: { amount_cents: 14_000 } }) }),
    false,
  )
})

test('TP twin: a net paid order whose refund does not fill the gap is underpaid', () => {
  const fin = { id: 42, amount_paid: 40, order_total: 100, status: 'paid' }
  assert.equal(confirms(NET, { fin: { ...fin, amount_refunded: 0 } }), true)
  assert.equal(confirms(NET, { fin: { ...fin, amount_refunded: 30 } }), true)
  assert.equal(confirms(NET, { fin: { ...fin, amount_refunded: 60 } }), false)
  const card = (total: number) => ({ gift_card: { total, refunded: { paid_amount: 0 } } })
  assert.equal(confirms(NET, { fin: { ...fin, ...card(30) } }), true)
  assert.equal(confirms(NET, { fin: { ...fin, ...card(60) } }), false)
})

test('an order read has one refund total only where all that it owns agree', () => {
  const base = { paid_cents: 10_000 }
  const final = (fin: Json) => refundTotalReader(base, fin)?.final
  const usd = (cents: number) => ({ amount_cents: cents, currency: 'usd' })
  const payment = { ...base, refunded_cents: 9000 }
  // A money object is never read, not even one that agrees.
  assert.equal(final({ refunded: usd(9000), payment }), undefined)
  assert.equal(final({ refunded: usd(8000), payment }), undefined)
  assert.equal(final({ ...payment, refunded: { amount: 90 } }), undefined)
  assert.equal(final({ ...payment, refunded: 90 }), 9000)
  assert.equal(final({ ...payment, customer: { refunded: usd(50_000) } }), 9000)
  assert.equal(final({ ...base, customer: { refunded: usd(50_000) } }), undefined)
  assert.equal(final({ ...base, refunded: { requested_cents: 9000 } }), undefined)
  assert.equal(final({ refunded_cents: 9000, payment }), 9000)
  assert.equal(final({ refunded_cents: 8000, payment }), undefined)
  assert.equal(final({ ...payment, total_refunded: '90.00' }), 9000)
  assert.equal(final({ ...payment, total_refunded: '80.00' }), undefined)
  // A tender row shows its own share of the order's total.
  const rows = [
    { paid_cents: 6000, refunded_cents: 5000 },
    { paid_cents: 4000, refunded_cents: 4000 },
  ]
  assert.equal(final({ refunded_cents: 9000, payments: rows }), 9000)
  const other = (shown: Json) => [{ ...rows[0]!, ...shown }, rows[1]!]
  assert.equal(final({ refunded_cents: 9000, payments: other({ refunded: 50 }) }), 9000)
  assert.equal(final({ refunded_cents: 9000, payments: other({ refunded: usd(4000) }) }), undefined)
})

const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(p => Object.hasOwn(R305_DP_VARIANTS, p.name))
const twinOf = (p: (typeof points)[number], input: CorpusCase): CorpusCase | null => {
  const r = p.mutate({ kind: 'oracle_input', oracle: 'composite_receipt', input })
  return r.applied && r.mutated.kind === 'oracle_input' ? (r.mutated.input as CorpusCase) : null
}
test('every variant is registered', () => {
  assert.equal(points.length, Object.values(R305_DP_VARIANTS).flat().length)
})
for (const p of points)
  test(`FP: ${p.name} ${p.variant} applies to the corpus and no mutant confirms`, () => {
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
