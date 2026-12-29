// @kernel
/**
 * c60-7638b12f54: no amount in a refund response, repeated or not, ever binds a refund. Only the order's own refund total
 * in both reads does, whatever the response says.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { hydrateV8OracleInput, type HydratableEntry } from '../src/server/v8-oracle-hydrate.ts'

const SIG = 'host-sig-econ-over-refund-act-repeated-key'
let seq = 0
function entry(id: string, method: string, pq: string, body: string): HydratableEntry {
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
      json: JSON.parse(body) as unknown,
      body,
      actor: { handle: 'member_a', role: 'member', tenant: 'tenant-a', auth: 'bearer' },
      ...(method === 'GET' ? {} : { requestJson: {} }),
      requestHeaders: { authorization: 'Bearer member-a' },
    },
  }
}

function hydrate(refundResponseBody: string, before = '', after = '') {
  const pq = '/v1/orders/ord_q7mx'
  const es = [
    entry('r-base', 'GET', pq, `{"amount_paid_cents":100,"state":"paid"${before}}`),
    entry('r-a1', 'POST', `${pq}/refund`, refundResponseBody),
    entry('r-fin', 'GET', pq, `{"amount_paid_cents":100,"state":"part"${after}}`),
  ]
  return hydrateV8OracleInput(
    'economic_conservation',
    {
      equation: 'over_refund',
      baselineReadback: 'r-base',
      actions: ['r-a1'],
      finalReadback: 'r-fin',
    },
    { entriesById: new Map(es.map(e => [e.exchangeId, e])) },
    SIG,
  )
}

const RESPONSES = ['{"amount_cents":100,"amount_cents":1000}', '{"amount_cents":1000}']

test('over_refund: a refund response binds no refund amount, whether or not it repeats its key', () => {
  for (const response of RESPONSES) {
    const out = hydrate(response)
    assert.equal(out.paidAmount, 100, response)
    assert.equal(out.refundedAmounts, undefined, response)
  }
})

test("over_refund clean twin: the order's own total in both reads binds beside either response", () => {
  for (const response of RESPONSES) {
    const out = hydrate(response, ',"refunded_cents":0', ',"refunded_cents":1000')
    assert.equal(out.paidAmount, 100, response)
    assert.deepEqual(out.refundedAmounts, [1000], response)
  }
})
