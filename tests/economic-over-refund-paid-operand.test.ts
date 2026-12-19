/**
 * QA-A0D3863D2-ECON-PAID-KEYS: over_refund hydrates paidAmount from the settled charge on the readback order.
 * A gross / pre-discount `order_amount` never stands in for it, so it cannot inflate the ceiling (a missed over-refund)
 * or shrink it below a charge that added tax / shipping (a refund within the charge read as an over-refund).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { hydrateV8OracleInput, type HydratableEntry } from '../src/server/v8-oracle-hydrate.ts'

const SIG = 'host-sig-econ-paid-keys'
let seq = 0
function entry(id: string, method: string, pq: string, json: unknown): HydratableEntry {
  seq += 1
  return {
    exchangeId: id,
    seq,
    timestampMs: 1000 + seq * 100,
    actorPersona: 'member_a',
    hostSignature: SIG,
    step: {
      arm: method === 'GET' ? 'control' : 'probe',
      method,
      pathAndQuery: pq,
      route: pq,
      status: 200,
      json,
      body: JSON.stringify(json),
      actor: { handle: 'member_a', role: 'member', tenant: 'tenant-a', auth: 'bearer' },
      ...(method === 'GET' ? {} : { requestJson: {} }),
      requestHeaders: { authorization: 'Bearer member-a' },
    },
  }
}

function hydrate(order: Record<string, unknown>, refund: number) {
  const pq = '/v1/orders/ord_q7mx'
  const es = [
    entry('p-base', 'GET', pq, { ...order, state: 'paid' }),
    entry('p-a1', 'POST', `${pq}/refund`, { amount: refund }),
    entry('p-fin', 'GET', pq, { ...order, state: 'part' }),
  ]
  return hydrateV8OracleInput(
    'economic_conservation',
    {
      equation: 'over_refund',
      baselineReadback: 'p-base',
      actions: ['p-a1'],
      finalReadback: 'p-fin',
    },
    { entriesById: new Map(es.map(e => [e.exchangeId, e])) },
    SIG,
  )
}

test('over_refund: a gross order_amount above the charge never inflates paidAmount', () => {
  const out = hydrate({ order_amount: 120, amount_paid: 100 }, 110)
  assert.equal(out.paidAmount, 100)
  assert.deepEqual(out.refundedAmounts, [110])
})

test('over_refund: an order_amount below a charge that added tax / shipping never shrinks paidAmount', () => {
  assert.equal(hydrate({ order_amount: 80, amount_paid: 100 }, 90).paidAmount, 100)
})

test('over_refund: an order_amount alone hydrates no paidAmount (fail closed)', () => {
  assert.equal(hydrate({ order_amount: 120 }, 110).paidAmount, undefined)
})

test('over_refund: a numeric settled charge outranks a bare paid field on the same record', () => {
  assert.equal(hydrate({ paid: 1, amount_paid: 100 }, 60).paidAmount, 100)
  assert.equal(hydrate({ total_paid: 100, paid: 1 }, 60).paidAmount, 100)
})

test('over_refund clean twin: a bare numeric paid still hydrates paidAmount', () => {
  assert.equal(hydrate({ paid: 100 }, 60).paidAmount, 100)
})

test('over_refund: a minor-unit paid twin raises, never lowers, the ceiling (R3-05 mixed units)', () => {
  assert.equal(hydrate({ amount_paid: 100, paid_cents: 10000 }, 9000).paidAmount, 10000)
  assert.equal(hydrate({ paid_amount: 100, paid_cents: 10000 }, 9000).paidAmount, 10000)
  assert.equal(hydrate({ paid: true, amount_paid: 100 }, 60).paidAmount, 100)
})
