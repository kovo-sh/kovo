/**
 * economic_conservation balance_minting (c60-81b2cc5c18): the echoed-credit walk reads a credit the server nests past
 * depth 4 (a GraphQL connection) and never reads an unfinished walk as "no credit". Each case runs the operand
 * derivation and the conservation invariant, so a conserved top-up is rejected and a minted balance still confirms.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  KERNEL_JSON_WALK_MAX_DEPTH,
  KERNEL_JSON_WALK_MAX_NODES,
} from '../src/server/kernel/support/bounded-json-walk.ts'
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
  json: unknown,
  extra: { req?: unknown; batch?: string } = {},
): HydratableEntry {
  seq += 1
  return {
    exchangeId: id,
    seq,
    timestampMs: 1000 + seq * 100,
    actorPersona: 'member_a',
    hostSignature: SIG,
    ...(extra.batch ? { raceBatchId: extra.batch } : {}),
    step: {
      id,
      arm,
      method,
      pathAndQuery: pq,
      route: pq,
      status: 200,
      json,
      body: JSON.stringify(json),
      actor: {
        handle: 'member_a',
        role: 'member',
        tenant: 'tenant-a',
        auth: 'bearer',
        sameSite: null,
      },
      ...(extra.req !== undefined ? { requestJson: extra.req } : {}),
      requestHeaders: { authorization: 'Bearer member-a' },
    } as HydratableEntry['step'],
  }
}
/** Two race-batched top-ups with one response shape between a `0` baseline and a `finBalance` readback. */
function topUps(echo: unknown, finBalance: number, req: unknown = { code: 'ten' }) {
  const read = (id: string, balance: number) =>
    entry(id, 'control', 'GET', '/v1/balance', { tenant: 'tenant-a', balance })
  const racer = (id: string) =>
    entry(id, 'probe', 'POST', '/v1/wallet/top-up', echo, { req, batch: 'rb_1' })
  const base = read('b', 0)
  const racers = [racer('r1'), racer('r2')]
  const fin = read('f', finBalance)
  const toRecord = (e: HydratableEntry) => toOracleRecord(e, SIG)
  const res = deriveBalanceConservationOperands({
    baseRec: toRecord(base),
    finRec: toRecord(fin),
    actRecs: racers.map(toRecord),
    entriesById: new Map([base, ...racers, fin].map(e => [e.exchangeId, e])),
    tolerance: 1e-6,
    toRecord,
  })
  return { ...res, confirmed: res.ok && finBalance > res.authorizedDeposits + 1e-6 }
}
const nest = (levels: number, leaf: unknown): unknown => {
  let node = leaf
  for (let i = 0; i < levels; i += 1) node = { [`l${i}`]: node }
  return node
}
const connection = (node: unknown): unknown => ({ data: { topUp: { edges: [{ node }] } } })

test('@kernel FP: a conserved top-up echoed at depth 5 counts every credit', () => {
  const r = topUps(connection({ amount: 10 }), 20)
  assert.equal(r.authorizedDeposits, 20)
  assert.equal(r.confirmed, false, r.reason)
})

test('@kernel FP: a response nested past the depth ceiling is unread, never "no credit"', () => {
  for (const leaf of [{ amount: 10 }, { note: 'x' }]) {
    const r = topUps(nest(KERNEL_JSON_WALK_MAX_DEPTH + 1, leaf), 20)
    assert.ok(Number.isNaN(r.authorizedDeposits))
    assert.equal(r.reason, 'unexplained_credit_amount')
    assert.equal(r.confirmed, false)
  }
})

test('@kernel FP: a level cut by the node ceiling is unread, even after a credit was seen on it', () => {
  const pad = Array.from({ length: KERNEL_JSON_WALK_MAX_NODES }, (_, i) => i)
  const wide = Object.fromEntries(pad.map(i => [`k${i}`, i]))
  for (const echo of [
    { pad, topUp: { amount: 10 } },
    { amount: 1, ...wide, credit: 10 },
  ]) {
    const r = topUps(echo, 20)
    assert.ok(Number.isNaN(r.authorizedDeposits))
    assert.equal(r.reason, 'unexplained_credit_amount')
    assert.equal(r.confirmed, false)
  }
})

test('@kernel FP: a deep unrelated amount never replaces the amount the request names', () => {
  const echo = connection({ fee: { amount: 1 } })
  for (const req of [{ amount: 10 }, { value: 10 }]) {
    const r = topUps(echo, 20, req)
    assert.equal(r.confirmed, false, `${JSON.stringify(req)}: ${r.reason} ${r.authorizedDeposits}`)
  }
})

test('@kernel TP: a balance raised past the credits echoed at depth 5 still confirms', () => {
  for (const req of [{ code: 'ten' }, { amount: 10 }]) {
    const r = topUps(connection({ amount: 10 }), 30, req)
    assert.equal(r.reason, 'race_batch_multiplicity')
    assert.equal(r.authorizedDeposits, 20)
    assert.equal(r.confirmed, true)
  }
})

test('@kernel TP: a shallow credit beside deep unrelated noise binds at its own level', () => {
  const noise = nest(KERNEL_JSON_WALK_MAX_DEPTH + 1, { amount: 999 })
  const r = topUps({ topUp: { amount: 10 }, meta: noise }, 30)
  assert.equal(r.reason, 'race_batch_multiplicity')
  assert.equal(r.authorizedDeposits, 20)
  assert.equal(r.confirmed, true)
})

test('@kernel TP: a fully walked response naming no credit falls back to the request amount', () => {
  const r = topUps(connection({ status: 'settled' }), 30, { amount: 10 })
  assert.equal(r.authorizedDeposits, 20)
  assert.equal(r.confirmed, true)
})
