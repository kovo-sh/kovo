// @kernel
/**
 * recall-d3ee941d69 (QA bug-hunt 8246a06db): `baselineDiscountOf` (hydrate-5.ts) took the largest
 * discount-keyed number anywhere in the baseline read, while `discountApplied` is the first breadth-first hit in the
 * final read (the applied block). A promotion only advertised on the baseline (`available_promotions[]`) and still
 * advertised beside the applied one on the final read was read as already applied and cancelled the real delta.
 * Clean twins: an unchanged applied discount, an advertised number the final read moved into the applied block, and an
 * advertised number the final read dropped or changed all still bind it as `before` (no confirmation).
 * R3-05 P0 18040487c2 retired that exclusion: a number that persists unchanged at one position cannot tell an advertised
 * offer from an already-applied discount (`tests/hydrate-5-baseline-discount-summary-mirror.test.ts`), so the advertised
 * offer binds `before` again and the first case is a fail-closed recall gap, not a confirmation.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { hydrateV8OracleInput, type HydratableEntry } from '../src/server/v8-oracle-hydrate.ts'
import { evaluateLegacyEquationConservation } from '../src/server/v8-oracle-families.ts'

const SIG = 'host-sig-econ-ineligible-discount-advertised-offer-baseline'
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

function run(baseBody: string, finBody: string) {
  const es = [
    entry('e-base', 'GET', '/v1/orders/1', baseBody),
    entry('e-act', 'POST', '/v1/orders/1/checkout', '{"ok":true}', { coupon: 'BULK20' }),
    entry('e-fin', 'GET', '/v1/orders/1', finBody),
  ]
  const out = hydrateV8OracleInput(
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
  return {
    out,
    d: evaluateLegacyEquationConservation(
      out as unknown as Parameters<typeof evaluateLegacyEquationConservation>[0],
    ),
  }
}

const OFFER = '{"code":"BULK20","discount_amount":20,"min_order_amount":100}'
const ADVERTISED = `"available_promotions":[${OFFER}]`
const APPLIED = `"applied":${OFFER}`
const BASE = `{"id":1,"subtotal":40,"total":40,"status":"pending",${ADVERTISED}}`

test('ineligible_discount: an offer advertised on the baseline binds before even beside the applied one', () => {
  const fin = `{"id":1,"subtotal":40,"total":20,"status":"pending",${APPLIED},${ADVERTISED}}`
  const { out, d } = run(BASE, fin)
  assert.equal(out.discountApplied, 20)
  assert.equal(out.baselineDiscount, 20)
  assert.equal(d.satisfied, false, `confirmed with reason=${d.reason}`)
})

test('ineligible_discount FP: an unchanged applied discount beside an advertised offer is no window delta', () => {
  const both = `{"id":1,"subtotal":40,"total":20,"status":"pending",${APPLIED},${ADVERTISED}}`
  const { out, d } = run(both, both)
  assert.equal(out.discountApplied, 20)
  assert.equal(out.baselineDiscount, 20)
  assert.equal(d.satisfied, false, `confirmed with reason=${d.reason}`)
})

test('ineligible_discount FP: a baseline discount the final read moved into the applied block still binds before', () => {
  const fin = `{"id":1,"subtotal":40,"total":20,"status":"pending",${APPLIED},"available_promotions":[]}`
  const { out, d } = run(BASE, fin)
  assert.equal(out.baselineDiscount, 20)
  assert.equal(d.satisfied, false, `confirmed with reason=${d.reason}`)
})

test('ineligible_discount FP: an advertised number the final read changed at that position still binds before', () => {
  const fin = `{"id":1,"subtotal":40,"total":20,"status":"pending",${APPLIED},"available_promotions":[{"code":"BULK20","discount_amount":25}]}`
  const { out, d } = run(BASE, fin)
  assert.equal(out.baselineDiscount, 20)
  assert.equal(d.satisfied, false, `confirmed with reason=${d.reason}`)
})

test('ineligible_discount: a non-numeric advertised discount on the baseline binds no before (fail closed)', () => {
  const base =
    '{"id":1,"subtotal":40,"total":40,"available_promotions":[{"code":"BULK20","discount_amount":"20"}]}'
  const fin = `{"id":1,"subtotal":40,"total":20,${APPLIED},"available_promotions":[{"code":"BULK20","discount_amount":"20"}]}`
  const { out, d } = run(base, fin)
  assert.equal(out.baselineDiscount, undefined)
  assert.equal(d.satisfied, false)
  assert.equal(d.reason, 'baseline_discount_unobserved')
})
