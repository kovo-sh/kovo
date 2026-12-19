/**
 * economic_conservation balance_minting operands: request-body reads use the one bounded JSON walk. A negative amount
 * nested past the old 3-level walk still licenses `negative_amount_tampering`, a request the walk could not see whole is
 * no such witness (an unseen negative never licenses the operands), and an authorized credit past the old 4-level BFS is counted rather than dropped (an under-count would
 * leave a legitimate credit unexplained). A credit past the walk ceiling is unread (`unexplained_credit_amount`).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  deriveBalanceConservationOperands,
  toOracleRecord,
  type HydratableEntry,
} from '../src/server/v8-oracle-hydrate.ts'

const SIG = 'host-sig-0123456789abcdef'
let seq = 0
function entry(
  id: string,
  arm: 'control' | 'probe',
  method: string,
  pq: string,
  status: number,
  json: unknown,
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
      id,
      arm,
      method,
      pathAndQuery: pq,
      route: pq.split('?')[0],
      status,
      json,
      body: JSON.stringify(json),
      actor: {
        handle: 'member_a',
        role: 'member',
        tenant: 'tenant-a',
        auth: 'bearer',
        sameSite: null,
      },
      ...(req !== undefined ? { requestJson: req } : {}),
      requestHeaders: { authorization: 'Bearer member-a' },
    } as HydratableEntry['step'],
  }
}
const nest = (levels: number, leaf: unknown): unknown => {
  let node = leaf
  for (let i = 0; i < levels; i += 1) node = { [`l${i}`]: node }
  return node
}
function deposit(req: unknown, echo: Record<string, unknown> = {}) {
  const base = entry('b', 'control', 'GET', '/v1/balance', 200, {
    tenant: 'tenant-a',
    balance: 100,
  })
  const dep = entry(
    'd',
    'probe',
    'POST',
    '/v1/wallet/deposit',
    200,
    { status: 'settled', ...echo },
    req,
  )
  const fin = entry('f', 'control', 'GET', '/v1/balance', 200, { tenant: 'tenant-a', balance: 150 })
  const toRecord = (e: HydratableEntry) => toOracleRecord(e, SIG)
  return deriveBalanceConservationOperands({
    baseRec: toRecord(base),
    finRec: toRecord(fin),
    actRecs: [toRecord(dep)],
    entriesById: new Map([base, dep, fin].map(e => [e.exchangeId, e])),
    tolerance: 1e-6,
    toRecord,
  })
}

test('balance_minting: a negative amount nested past three levels or in a long list still vetoes', () => {
  assert.equal(deposit({ amount: -50 }).reason, 'negative_amount_tampering')
  assert.equal(deposit(nest(5, { amount: -50 })).reason, 'negative_amount_tampering')
  const list = Array.from({ length: 40 }, (_, i) => ({ sku: `s${i}`, qty: i === 39 ? -1 : 1 }))
  assert.equal(deposit({ items: list }).reason, 'negative_amount_tampering')
})

test('balance_minting: a request past the walk ceiling fails closed', () => {
  const res = deposit(nest(20, { note: 'x' }))
  assert.equal(res.ok, false, res.reason)
  assert.equal(res.reason, 'unexplained_credit_amount')
})

test('balance_minting: an unwalkable request with an echoed credit is no negative-amount witness', () => {
  for (const req of [
    nest(20, { amount: 10 }),
    { amount: 10, pad: Array.from({ length: 5000 }, (_, i) => i) },
  ]) {
    const res = deposit(req, { amount: 10 })
    assert.equal(res.ok, false, res.reason)
    assert.equal(res.reason, 'unproven_single_capture_without_multiplicity_or_conserving_control')
  }
})

test('balance_minting clean twin: a deep non-negative request is no tampering', () => {
  const res = deposit(nest(5, { qty: 2, note: 'x' }))
  assert.notEqual(res.reason, 'negative_amount_tampering')
})

test('balance_minting: an authorized credit nested past four levels is counted, past the ceiling it is unread', () => {
  assert.equal(deposit({ amount: 50 }).authorizedDeposits, 50)
  assert.equal(deposit(nest(6, { amount: 50 })).authorizedDeposits, 50)
  const unread = deposit(nest(20, { amount: 50 }))
  assert.equal(unread.ok, false, unread.reason)
  assert.equal(unread.reason, 'unexplained_credit_amount')
})
