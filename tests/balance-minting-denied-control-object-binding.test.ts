/**
 * economic_conservation balance_minting operands (adapter boundary): a denied control taints a credit only when it is
 * the same request (concrete object, body, tenant selectors and principal), and race multiplicity needs two accepted
 * requests of one batch on one concrete request. A serialized race (one 2xx, the rest 409) credits exactly once.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  deriveBalanceConservationOperands,
  isControlDeniedAction,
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
  o: { req?: unknown; headers?: Record<string, string>; raceBatchId?: string } = {},
): HydratableEntry {
  seq += 1
  return {
    exchangeId: id,
    seq,
    timestampMs: 1000 + seq * 100,
    actorPersona: 'member_a',
    hostSignature: SIG,
    ...(o.raceBatchId ? { raceBatchId: o.raceBatchId } : {}),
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
      ...(o.req !== undefined ? { requestJson: o.req } : {}),
      requestHeaders: { authorization: 'Bearer member-a', ...(o.headers ?? {}) },
    } as HydratableEntry['step'],
  }
}
const index = (es: HydratableEntry[]) => new Map(es.map(e => [e.exchangeId, e]))

function deniedThenDeposit(ctl: { pq: string; req: unknown; headers?: Record<string, string> }) {
  const c = entry(
    'ctl',
    'control',
    'POST',
    ctl.pq,
    403,
    { error: 'forbidden' },
    { req: ctl.req, headers: ctl.headers },
  )
  const p = entry(
    'dep',
    'probe',
    'POST',
    '/v1/wallets/wal_a417c2/deposit',
    200,
    { status: 'settled' },
    {
      req: { amount: 50 },
      headers: ctl.headers ? { 'x-tenant': 'tenant-a' } : undefined,
    },
  )
  return isControlDeniedAction(p, ['ctl'], index([c, p]))
}

test('balance_minting: a denied control on another wallet, amount or tenant selector never taints the credit', () => {
  assert.equal(
    deniedThenDeposit({ pq: '/v1/wallets/wal_b9e15d/deposit', req: { amount: 50 } }),
    false,
  )
  assert.equal(
    deniedThenDeposit({ pq: '/v1/wallets/wal_a417c2/deposit', req: { amount: 1_000_000 } }),
    false,
  )
  const otherTenant = { 'x-tenant': 'tenant-b' }
  const known = entry('tb', 'control', 'GET', '/v1/me', 200, {}, {})
  known.step.actor = { ...known.step.actor, tenant: 'tenant-b' }
  const c = entry(
    'ctl2',
    'control',
    'POST',
    '/v1/wallets/wal_a417c2/deposit',
    403,
    {},
    { req: { amount: 50 }, headers: otherTenant },
  )
  const p = entry(
    'dep2',
    'probe',
    'POST',
    '/v1/wallets/wal_a417c2/deposit',
    200,
    {},
    { req: { amount: 50 }, headers: { 'x-tenant': 'tenant-a' } },
  )
  assert.equal(isControlDeniedAction(p, ['ctl2'], index([known, c, p])), false)
})

test('balance_minting clean twin: the same denied request then credited still taints the credit', () => {
  assert.equal(
    deniedThenDeposit({ pq: '/v1/wallets/wal_a417c2/deposit', req: { amount: 50 } }),
    true,
  )
})

function race(oks: number, pqOf: (i: number) => string = () => '/api/bonus/claim') {
  const base = entry('r-base', 'control', 'GET', '/v1/balance', 200, {
    tenant: 'tenant-a',
    balance: 100,
  })
  const claims = Array.from({ length: 5 }, (_, i) =>
    entry(
      `r-claim-${i}`,
      'probe',
      'POST',
      pqOf(i),
      i < oks ? 200 : 409,
      i < oks ? { status: 'claimed' } : { error: 'already_claimed' },
      {
        req: {},
        raceBatchId: 'b1',
      },
    ),
  )
  const fin = entry('r-fin', 'control', 'GET', '/v1/balance', 200, {
    tenant: 'tenant-a',
    balance: 100 + 50 * oks,
  })
  const toRecord = (e: HydratableEntry) => toOracleRecord(e, SIG)
  return deriveBalanceConservationOperands({
    baseRec: toRecord(base),
    finRec: toRecord(fin),
    actRecs: claims.map(toRecord),
    entriesById: index([base, ...claims, fin]),
    tolerance: 1e-6,
    toRecord,
  })
}

test('balance_minting: a serialized race (one 2xx, the rest 409) is no multiplicity and fails closed', () => {
  const res = race(1)
  assert.equal(res.ok, false, res.reason)
  assert.equal(res.reason, 'unproven_single_capture_without_multiplicity_or_conserving_control')
})

test('balance_minting: two accepted race requests on different objects are no multiplicity', () => {
  const res = race(2, i => `/api/wallets/wal_${i}/bonus/claim`)
  assert.equal(res.ok, false, res.reason)
})

test('balance_minting clean twin: two accepted requests of one race batch witness multiplicity', () => {
  const res = race(2)
  assert.equal(res.ok, true, res.reason)
  assert.equal(res.reason, 'race_batch_multiplicity')
  assert.equal(res.authorizedDeposits, 0)
})
