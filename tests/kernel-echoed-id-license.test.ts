/**
 * W2A-1 (Lens 9) liveness pin: `serverEchoedEntityId` and its `ENTITY_SCOPE_KEY_RE` scope filter in `hydrate-4.ts` are
 * NOT dead code. The response-echoed id keys `authorizedCreditTotal().keyOf`, which licenses
 * `duplicate_entity_credit_multiplicity` for balance_minting. Deleting either would flip the minting verdict below
 * (`ok: true` -> `false`, a recall loss) and widen the echo key set, so neither is an equivalence-preserving deletion.
 * Clean twins: two distinct echoed ids, or only a scope key (`tenant_id`) echoed, never license multiplicity.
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
      ...(req !== undefined ? { requestJson: req } : {}),
      requestHeaders: { authorization: 'Bearer member-a' },
    } as HydratableEntry['step'],
  }
}

/** Baseline 100, two accepted 30-unit redemptions on one route echoing `first` / `second`, final balance `fin`. */
function derive(first: unknown, second: unknown, fin: number) {
  const base = entry('b', 'control', 'GET', '/v1/balance', { tenant: 'tenant-a', balance: 100 })
  const d1 = entry('d1', 'probe', 'POST', '/v1/vouchers/redeem', first, { code: 'X' })
  const d2 = entry('d2', 'probe', 'POST', '/v1/vouchers/redeem', second, { code: 'X' })
  const f = entry('f', 'control', 'GET', '/v1/balance', { tenant: 'tenant-a', balance: fin })
  const all = [base, d1, d2, f]
  const toRecord = (e: HydratableEntry) => toOracleRecord(e, SIG)
  return deriveBalanceConservationOperands({
    baseRec: toRecord(base),
    finRec: toRecord(f),
    actRecs: [d1, d2].map(toRecord),
    entriesById: new Map(all.map(e => [e.exchangeId, e])),
    tolerance: 1e-6,
    toRecord,
  })
}

test('@kernel one response-echoed entity id on two accepted credits licenses duplicate multiplicity', () => {
  for (const echo of [
    { id: 'vch_1', amount: 30 },
    { voucherId: 'vch_1', amount: 30 },
  ]) {
    const r = derive(echo, echo, 190)
    assert.deepEqual(r, {
      ok: true,
      authorizedDeposits: 60,
      reason: 'duplicate_entity_credit_multiplicity',
    })
  }
})

test('@kernel clean twin: two distinct echoed ids never license multiplicity', () => {
  const r = derive({ id: 'vch_1', amount: 30 }, { id: 'vch_2', amount: 30 }, 190)
  assert.equal(r.ok, false)
  assert.equal(r.reason, 'unproven_single_capture_without_multiplicity_or_conserving_control')
})

test('@kernel clean twin: an echoed scope key (tenant_id) names no credited entity', () => {
  const echo = { tenant_id: 't1', amount: 30 }
  const r = derive(echo, echo, 190)
  assert.equal(r.ok, false)
  assert.equal(r.reason, 'unproven_single_capture_without_multiplicity_or_conserving_control')
})
