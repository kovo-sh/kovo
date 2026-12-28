// @kernel
/**
 * Proof (P1 candidate 4, `last-wins-operand`): `hydrateEconomicOperands` over_refund reads each refund action's
 * response amount through `parseRecJson` -> `findNumericField` (a last-wins JSON fold). The baseline / final reads in
 * the same branch fail closed on a repeated JSON key (`repeatsJsonKey`); a refund action response that repeats its
 * amount key (`"amount_cents":100,"amount_cents":1000`) is equally parser-ambiguous (a first-wins server conserves), so it must
 * bind no refund amount. The single-reading clean twin keeps binding its echoed refund.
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

function hydrate(refundResponseBody: string) {
  const pq = '/v1/orders/ord_q7mx'
  const es = [
    entry('r-base', 'GET', pq, '{"amount_paid_cents":100,"state":"paid"}'),
    entry('r-a1', 'POST', `${pq}/refund`, refundResponseBody),
    entry('r-fin', 'GET', pq, '{"amount_paid_cents":100,"state":"part"}'),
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

test('over_refund: a refund response repeating its amount key binds no refund amount (fail closed)', () => {
  const out = hydrate('{"amount_cents":100,"amount_cents":1000}')
  assert.equal(out.paidAmount, 100)
  assert.equal(
    out.refundedAmounts,
    undefined,
    `last-wins refund amount bound: ${JSON.stringify(out.refundedAmounts)}`,
  )
})

test('over_refund clean twin: a single-reading refund response binds its echoed amount', () => {
  const out = hydrate('{"amount_cents":1000}')
  assert.equal(out.paidAmount, 100)
  assert.deepEqual(out.refundedAmounts, [1000])
})
