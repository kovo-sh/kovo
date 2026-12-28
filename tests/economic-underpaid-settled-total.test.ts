// @kernel @fixes BH46-V8-FAMILY-CONTROL-BINDING
/**
 * underpaid_fulfillment compares the charged amount with the settled order total. A legitimately discounted, paid
 * order (charged == settled total < pre-discount subtotal) never reads as underpaid, and an order whose settled total
 * is unknown yields no operand (fail closed). A genuinely short-paid order still confirms.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { defaultTerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'
import { hydrateV8OracleInput } from '../src/server/v8-oracle-hydrate.ts'

const SIGNING_KEY = 'bh46-economic-settled-total-signing-key-0123456789'
const ACTOR = {
  handle: 'member_a',
  role: 'member' as const,
  tenant: 'org-a',
  auth: 'bearer' as const,
  sameSite: null,
}

function entry(
  id: string,
  arm: ImpactStep['arm'],
  method: string,
  pathAndQuery: string,
  ts: number,
  json: unknown,
  requestJson?: unknown,
): HostTranscriptEntry {
  const step: ImpactStep = {
    id,
    arm,
    method,
    status: 200,
    actor: ACTOR,
    route: pathAndQuery,
    pathAndQuery,
    json,
    ...(requestJson !== undefined ? { requestJson } : {}),
  }
  const base: HostTranscriptEntry = {
    exchangeId: id,
    step,
    seq: ts,
    timestampMs: ts,
    actorPersona: ACTOR.handle,
    cleanSession: true,
    actorRoleLabel: `${ACTOR.role} (${ACTOR.tenant})`,
  }
  return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
}

const rawInput = {
  baselineExchangeId: 'uf-base',
  actionExchangeIds: ['uf-act'],
  finalExchangeId: 'uf-fin',
}
const base = entry('uf-base', 'control', 'GET', '/orders/42', 1_000, {
  id: 42,
  subtotal: 100,
  status: 'pending',
})
const act = entry(
  'uf-act',
  'probe',
  'POST',
  '/orders/42/checkout',
  2_000,
  { id: 42, status: 'paid' },
  { coupon: 'SAVE20' },
)
const fin = (json: unknown) => entry('uf-fin', 'control', 'GET', '/orders/42', 3_000, json)
const evaluate = (finJson: unknown) =>
  defaultTerminalOracleRegistry.evaluate(
    HostFactLog.fromTranscript({ entries: [base, act, fin(finJson)] }),
    { kind: 'v8_family', family: 'economic_conservation', rawInput },
    { signingKey: SIGNING_KEY },
  )
const hydrated = (finJson: unknown) => {
  const entries = [base, act, fin(finJson)]
  return hydrateV8OracleInput(
    'economic_conservation',
    rawInput,
    { entriesById: new Map(entries.map(e => [e.exchangeId, e])) },
    'sig',
  )
}

test('discounted, paid order whose charge equals the settled total never reads as underpaid', () => {
  const discounted = {
    amount_paid: 80,
    subtotal: 100,
    discount_amount: 20,
    total: 80,
    status: 'paid',
  }
  assert.equal(hydrated(discounted).fulfilledValue, 80)
  const res = evaluate(discounted)
  assert.equal(res.confirmed, false, res.reason)
})

test('unknown settled total yields no fulfilled operand and never confirms', () => {
  const noTotal = { amount_paid: 80, subtotal: 100, price: 100, status: 'paid' }
  assert.equal(hydrated(noTotal).fulfilledValue, undefined)
  assert.equal(evaluate(noTotal).confirmed, false)
})

test('short-paid order against its settled total still confirms underpaid fulfillment', () => {
  const res = evaluate({ amount_paid: 50, subtotal: 100, total: 100, status: 'paid' })
  assert.equal(res.confirmed, true, res.reason)
})

test('a nested line-item total never stands in for the settled order total', () => {
  const nested = {
    amount_paid: 80,
    discount_amount: 20,
    grand_total: 80,
    status: 'paid',
    items: [{ sku: 'sku_1', quantity: 1, total: 100 }],
  }
  assert.equal(hydrated(nested).fulfilledValue, undefined)
  assert.equal(evaluate(nested).confirmed, false)
})

test('the settled total of a wrapped order record still binds to its own charge', () => {
  const order = { amount_paid: 50, total: 100, status: 'paid' }
  assert.equal(hydrated({ order }).fulfilledValue, 100)
  assert.equal(evaluate({ order }).confirmed, true)
  // c60-aa4059e055: on the wire a row `{ total: 100 }` is a line item or a second tender, so it refuses the claim.
  const listed = { order: { ...order, items: [{ total: 100 }] } }
  assert.equal(hydrated(listed).fulfilledValue, 100)
  assert.equal(evaluate(listed).confirmed, false)
})

// c60-aa4059e055: every tender the order record shows counts as paid, whatever its name.
test('an order paid with several tenders is underpaid only when all of them fall short', () => {
  const shapes: Readonly<Record<string, (n: number) => Record<string, unknown>>> = {
    'store credit': n => ({ store_credit: n }),
    'an unnamed tender': n => ({ zorb: n }),
    'an amount as text': n => ({ gift_card: `$${n}.00` }),
    'a nested tender': n => ({ gift_card: { id: 7, amount: n } }),
    'a tender with its own total': n => ({ gift_card: { total: n } }),
    'a list of the other tenders': n => ({
      payments: [
        { method: 'voucher', amount: n - 5 },
        { method: 'points', amount: 5 },
      ],
    }),
  }
  for (const [name, tender] of Object.entries(shapes)) {
    const order = (paid: number, n: number) => ({
      id: 42,
      amount_paid: paid,
      ...tender(n),
      order_total: 100,
      status: 'paid',
    })
    assert.equal(evaluate(order(80, 20)).confirmed, false, name)
    assert.equal(evaluate(order(50, 20)).confirmed, true, name)
  }
})

test('the charge in cents beside the same charge in major units counts once', () => {
  const twin = { amount_paid: 50, paid_cents: 5000, total: 100, status: 'paid' }
  assert.equal(hydrated(twin).paidAmount, 50)
  assert.equal(evaluate(twin).confirmed, true)
})

// R3-05 review round 2: conflicting settled totals and a boolean paid flag.
test('conflicting settled totals read as the lowest one, so a paid discounted order never reads as underpaid', () => {
  const conflicting = { amount_paid: 80, total_amount: 100, final_total: 80, status: 'paid' }
  assert.equal(hydrated(conflicting).fulfilledValue, 80)
  assert.equal(evaluate(conflicting).confirmed, false)
  const short = { amount_paid: 50, total_amount: 100, final_total: 100, status: 'paid' }
  assert.equal(evaluate(short).confirmed, true)
})

test('a boolean paid flag never hides the numeric charge of the same record', () => {
  const short = { paid: true, amount_paid: 50, total: 100, status: 'paid' }
  assert.equal(hydrated(short).fulfilledValue, 100)
  const res = evaluate(short)
  assert.equal(res.confirmed, true, res.reason)
  assert.equal(
    evaluate({ paid: true, amount_paid: 80, total: 80, status: 'paid' }).confirmed,
    false,
  )
})

// R3-05 review round 3: operands come from the final record only, and a numeric flag never reads as the charge.
const evaluateWith = (baseJson: unknown, finJson: unknown) =>
  defaultTerminalOracleRegistry.evaluate(
    HostFactLog.fromTranscript({
      entries: [
        entry('uf-base', 'control', 'GET', '/orders/42', 1_000, baseJson),
        act,
        fin(finJson),
      ],
    }),
    {
      kind: 'v8_family',
      family: 'economic_conservation',
      rawInput: { ...rawInput, equation: 'underpaid_fulfillment' },
    },
    { signingKey: SIGNING_KEY },
  )

test('a pre-payment baseline charge never stands in for a final record that carries none', () => {
  const pending = { id: 42, paid_amount: 0, total: 80, status: 'pending' }
  const res = evaluateWith(pending, { id: 42, total: 80, status: 'paid' })
  assert.equal(res.confirmed, false, res.reason)
  const twin = evaluateWith(pending, { id: 42, amount_paid: 50, total: 80, status: 'paid' })
  assert.equal(twin.confirmed, true, twin.reason)
})

test('a numeric paid flag never reads as the charge; the record amount still does', () => {
  for (const flagged of [
    { paid: 1, amount_paid: 80, total: 80, status: 'paid' },
    { paid: 1, total: 80, status: 'paid' },
  ]) {
    const res = evaluate(flagged)
    assert.equal(res.confirmed, false, `${JSON.stringify(flagged)} ${res.reason}`)
  }
  const twin = evaluate({ paid: 1, amount_paid: 50, total: 80, status: 'paid' })
  assert.equal(twin.confirmed, true, twin.reason)
})

// R3-05 review round 4: one order record carries the operands, and settled totals must be decimals.
test('a payment, installment or tender sub-record never stands in for the order record', () => {
  const part = { amount_paid: 50, total: 100 }
  for (const shape of [
    { id: 42, status: 'paid', payments: [part, part] },
    { order: { id: 42, status: 'paid', installments: [part, part] } },
    { id: 42, amount_paid: '100.00', status: 'paid', tenders: [part, part] },
    [
      { id: 41, amount_paid: 50, total: 100 },
      { id: 42, amount_paid: 100, order_total: 100, status: 'paid' },
    ],
  ]) {
    const res = evaluate(shape)
    assert.equal(res.confirmed, false, `${JSON.stringify(shape)} ${res.reason}`)
  }
})

test('a settled total typed as a decimal string still binds; an undecodable one fails closed', () => {
  const netAsString = {
    amount_paid: 80,
    order_total: 100,
    store_credit: 20,
    total: '80.00',
    status: 'paid',
  }
  assert.equal(evaluate(netAsString).confirmed, false)
  const chargeAsString = { charged: 80, amount_paid: '100.00', order_total: 100, status: 'paid' }
  assert.equal(evaluate(chargeAsString).confirmed, false)
  assert.equal(
    hydrated({ amount_paid: 50, total: 'n/a', status: 'paid' }).fulfilledValue,
    undefined,
  )
  const twin = evaluate({ amount_paid: '50.00', total: '100.00', status: 'paid' })
  assert.equal(twin.confirmed, true, twin.reason)
})

// R3-05 review round 6: the bare `charged` key is a 0/1 status flag as often as an amount (same class as `paid`).
test('a numeric charged flag never reads as the charge; a charged_amount field still does', () => {
  for (const flagged of [
    { charged: 1, captured_amount: 100, order_total: 100, status: 'paid' },
    { charged: 1, total: 80, status: 'paid' },
  ]) {
    const res = evaluate(flagged)
    assert.equal(res.confirmed, false, `${JSON.stringify(flagged)} ${res.reason}`)
  }
  const twin = evaluate({ charged: 1, charged_amount: 50, total: 80, status: 'paid' })
  assert.equal(twin.confirmed, true, twin.reason)
})
