// @kernel
/**
 * Proof (P1 candidate 4, absent-baseline-as-delta): `economicOperands` (family-5.ts) builds the `ineligible_discount`
 * equation with a hard-coded `before = 0`, and `hydrateEconomicOperands` (hydrate-5.ts) reads `discountApplied` from
 * the final readback only. A discount already present on the baseline readback (granted before the window) and left
 * unchanged by an unrelated mutating action is then confirmed as a below-threshold discount the probe caused. The
 * sibling `underpaid_fulfillment` equation already reads the baseline (QA-6BADE8AAD). Clean twin: a discount absent at
 * baseline and present on the final readback still confirms.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { hydrateV8OracleInput, type HydratableEntry } from '../src/server/v8-oracle-hydrate.ts'
import { evaluateLegacyEquationConservation } from '../src/server/v8-oracle-families.ts'

const SIG = 'host-sig-econ-ineligible-discount-baseline-preexisting'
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

const APPLIED = '"applied":{"code":"STAFF10","discount_amount":10,"min_order_amount":100}'
const DISCOUNTED = `{"id":1,"subtotal":40,"total":30,"status":"pending",${APPLIED}}`

function run(baseBody: string, actPq: string, actReq: unknown, finBody: string) {
  const es = [
    entry('e-base', 'GET', '/v1/orders/1', baseBody),
    entry('e-act', 'POST', actPq, '{"ok":true}', actReq),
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

test('ineligible_discount clean twin: a discount absent at baseline and applied in the window confirms', () => {
  const { out, d } = run(
    '{"id":1,"subtotal":40,"total":40,"status":"pending"}',
    '/v1/orders/1/checkout',
    { coupon: 'STAFF10' },
    DISCOUNTED,
  )
  assert.equal(out.discountApplied, 10)
  assert.equal(d.satisfied, true)
  assert.equal(d.reason, 'ineligible_discount_applied_below_threshold')
})

test('ineligible_discount FP: an unchanged pre-existing baseline discount is never a probe-caused violation', () => {
  const { out, d } = run(DISCOUNTED, '/v1/orders/1/notes', { note: 'hello' }, DISCOUNTED)
  // Hydration binds every operand, so the verdict rests on the equation alone.
  assert.equal(out.discountApplied, 10)
  assert.equal(out.finalTotalPaid, 30)
  assert.equal(d.satisfied, false, `confirmed with reason=${d.reason}`)
})

test('ineligible_discount: a discount raised in the window above its baseline still confirms', () => {
  const raised = `{"id":1,"subtotal":40,"total":20,"status":"pending","applied":{"code":"STAFF10","discount_amount":20,"min_order_amount":100}}`
  const { out, d } = run(DISCOUNTED, '/v1/orders/1/checkout', { coupon: 'STAFF20' }, raised)
  assert.equal(out.baselineDiscount, 10)
  assert.equal(out.discountApplied, 20)
  assert.equal(d.satisfied, true)
  assert.equal(d.reason, 'ineligible_discount_applied_below_threshold')
})

test('ineligible_discount: a baseline discount the host cannot read as a number binds no before (fail closed)', () => {
  const base = '{"id":1,"subtotal":40,"total":30,"status":"pending","discount":"10.00"}'
  const { out, d } = run(base, '/v1/orders/1/checkout', { coupon: 'STAFF10' }, DISCOUNTED)
  assert.equal(out.baselineDiscount, undefined)
  assert.equal(d.satisfied, false)
  assert.equal(d.reason, 'baseline_discount_unobserved')
})
