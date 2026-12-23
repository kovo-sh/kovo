// @kernel
/**
 * Proof (P1 candidate, lossy-adapter): `hydrateEconomicOperands` binds the `ineligible_discount` operands
 * (subtotal, threshold, discount, final total) from a last-wins parse of the final readback even when the wire body
 * repeats a JSON key. Its siblings (`over_refund`, `balance_minting`, `underpaid_fulfillment`) bind no operand on a
 * repeated-key read. A first-wins server reading `"total":40,"total":30` shows the discount but never charges it (a
 * clean twin), yet the last-wins fold reads total=30 and the oracle confirms. Clean twin: a single-reading body still
 * confirms.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { hydrateV8OracleInput, type HydratableEntry } from '../src/server/v8-oracle-hydrate.ts'
import { evaluateLegacyEquationConservation } from '../src/server/v8-oracle-families.ts'

const SIG = 'host-sig-econ-ineligible-discount-repeated-key'
let seq = 0
function entry(
  id: string,
  method: string,
  pq: string,
  body: string,
  req?: unknown,
): HydratableEntry {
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
      ...(req !== undefined ? { requestJson: req } : {}),
      requestHeaders: { authorization: 'Bearer member-a' },
    },
  }
}

function hydrate(finBody: string) {
  const es = [
    entry('e-base', 'GET', '/v1/orders/ord_7', '{"id":7,"subtotal":40,"status":"pending"}'),
    entry('e-act', 'POST', '/v1/orders/ord_7/checkout', '{"ok":true}', { coupon: 'SAVE10' }),
    entry('e-fin', 'GET', '/v1/orders/ord_7', finBody),
  ]
  return hydrateV8OracleInput(
    'economic_conservation',
    {
      equation: 'ineligible_discount',
      baselineExchangeId: 'e-base',
      actionExchangeIds: ['e-act'],
      finalExchangeId: 'e-fin',
    },
    { entriesById: new Map(es.map(e => [e.exchangeId, e])) },
    SIG,
  )
}

const evalOut = (out: Record<string, unknown>) =>
  evaluateLegacyEquationConservation(
    out as unknown as Parameters<typeof evaluateLegacyEquationConservation>[0],
  )

const APPLIED = '"applied":{"code":"SAVE10","discount_amount":10,"min_order_amount":50}'

test('ineligible_discount clean twin: a single-reading charged-discount final read confirms', () => {
  const out = hydrate(`{"id":7,"subtotal":40,"total":30,"status":"paid",${APPLIED}}`)
  assert.equal(out.finalTotalPaid, 30)
  assert.equal(evalOut(out).satisfied, true)
})

test('ineligible_discount: a repeated-key final read binds no operand and never confirms', () => {
  const out = hydrate(`{"id":7,"subtotal":40,"total":40,"total":30,"status":"paid",${APPLIED}}`)
  const d = evalOut(out)
  assert.equal(d.satisfied, false, `oracle confirmed on a parser-ambiguous final read: ${d.reason}`)
  assert.equal(
    out.finalTotalPaid,
    undefined,
    'repeated "total" key must not bind a last-wins final total',
  )
})
