// @kernel
/**
 * Lossy identity keys §5 (`c60-7b2d4de90b`): `hydrateEconomicOperands` reads the `underpaid_fulfillment` final order
 * readback and both `balance_minting` readbacks only when their wire body has one reading. A repeated JSON key
 * (`"amount_paid":100,"amount_paid":50`) folds last-wins, so a first-wins server's fully paid order would read as
 * short-paid; such a readback binds no operand (fail closed), like the `over_refund` sibling. Clean twins still bind.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { hydrateV8OracleInput, type HydratableEntry } from '../src/server/v8-oracle-hydrate.ts'

const SIG = 'host-sig-c60-econ-repeated-key'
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

function hydrate(equation: string, baseBody: string, finBody: string, actPath: string) {
  const es = [
    entry('e-base', 'GET', '/v1/orders/ord_7', baseBody),
    entry('e-act', 'POST', actPath, '{"ok":true}', { amount: 10 }),
    entry('e-fin', 'GET', '/v1/orders/ord_7', finBody),
  ]
  return hydrateV8OracleInput(
    'economic_conservation',
    {
      equation,
      baselineExchangeId: 'e-base',
      actionExchangeIds: ['e-act'],
      finalExchangeId: 'e-fin',
    },
    { entriesById: new Map(es.map(e => [e.exchangeId, e])) },
    SIG,
  )
}

const PENDING = '{"id":7,"subtotal":100,"status":"pending"}'

test('underpaid_fulfillment: a repeated-key final order read binds no operand', () => {
  const out = hydrate(
    'underpaid_fulfillment',
    PENDING,
    '{"id":7,"amount_paid":100,"amount_paid":50,"total":100,"status":"paid"}',
    '/v1/orders/ord_7/checkout',
  )
  assert.equal(out.paidAmount, undefined)
  assert.equal(out.fulfilledValue, undefined)
  assert.equal(out.fulfillmentState, undefined)
})

test('underpaid_fulfillment clean twin: a single-reading short-paid final read binds its operands', () => {
  const out = hydrate(
    'underpaid_fulfillment',
    PENDING,
    '{"id":7,"amount_paid":50,"total":100,"status":"paid"}',
    '/v1/orders/ord_7/checkout',
  )
  assert.equal(out.paidAmount, 50)
  assert.equal(out.fulfilledValue, 100)
})

test('balance_minting: a repeated-key baseline or final balance read binds no balance map', () => {
  for (const [base, fin] of [
    ['{"balance":100,"balance":900}', '{"balance":200}'],
    ['{"balance":100}', '{"balance":900,"balance":200}'],
  ] as const) {
    const out = hydrate('balance_minting', base, fin, '/v1/orders/ord_7/credit')
    assert.equal(out.balancesBefore, undefined, `${base} -> ${fin}`)
    assert.equal(out.balancesAfter, undefined, `${base} -> ${fin}`)
  }
})

test('balance_minting clean twin: single-reading balance reads bind both maps', () => {
  const out = hydrate(
    'balance_minting',
    '{"balance":100}',
    '{"balance":200}',
    '/v1/orders/ord_7/credit',
  )
  assert.ok(out.balancesBefore)
  assert.ok(out.balancesAfter)
})
