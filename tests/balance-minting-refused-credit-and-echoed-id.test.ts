/**
 * economic_conservation balance_minting authorized credits (QA-55351BC6B n5 + promoted id collision): a credit the
 * server did not refuse on the wire (5xx, redirect, missing status) may have committed and stays authorized, so a
 * race licensed by two 2xx racers never mints value from a third racer's committed credit; a refused racer (409) stays
 * out. A response-echoed id never merges unrelated credits on other routes into one lifecycle maximum.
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
  raceBatchId?: string,
): HydratableEntry {
  seq += 1
  return {
    exchangeId: id,
    seq,
    timestampMs: 1000 + seq * 100,
    actorPersona: 'member_a',
    hostSignature: SIG,
    ...(raceBatchId ? { raceBatchId } : {}),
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
function derive(middle: readonly HydratableEntry[], finBalance: number) {
  const base = entry('b', 'control', 'GET', '/v1/balance', 200, {
    tenant: 'tenant-a',
    balance: 100,
  })
  const fin = entry('f', 'control', 'GET', '/v1/balance', 200, {
    tenant: 'tenant-a',
    balance: finBalance,
  })
  const all = [base, ...middle, fin]
  const toRecord = (e: HydratableEntry) => toOracleRecord(e, SIG)
  return deriveBalanceConservationOperands({
    baseRec: toRecord(base),
    finRec: toRecord(fin),
    actRecs: middle.map(toRecord),
    entriesById: new Map(all.map(e => [e.exchangeId, e])),
    tolerance: 1e-6,
    toRecord,
  })
}
const racer = (id: string, status: number) =>
  entry(id, 'probe', 'POST', '/v1/wallet/deposit', status, { status: 'ok' }, { amount: 30 }, 'rb_1')

test('@kernel a committed credit behind a 5xx / redirect stays authorized; a refused racer does not', () => {
  for (const status of [500, 303]) {
    const r = derive([racer('r1', 200), racer('r2', 200), racer('r3', status)], 190)
    assert.equal(r.authorizedDeposits, 90, `${status}: the third racer's credit may have committed`)
  }
  const refused = derive([racer('r1', 200), racer('r2', 200), racer('r3', 409)], 160)
  assert.equal(refused.ok, true, refused.reason)
  assert.equal(refused.reason, 'race_batch_multiplicity')
  assert.equal(refused.authorizedDeposits, 60, 'a 409 refusal credited nothing')
})

test('@kernel a response-echoed id never collapses credits on two routes into one lifecycle maximum', () => {
  const dep = entry('d1', 'probe', 'POST', '/v1/deposits', 201, { id: 'rec_4401', amount: 30 })
  const top = entry('d2', 'probe', 'POST', '/v1/topups', 201, { id: 'rec_4401', amount: 30 })
  assert.equal(derive([dep, top], 160).authorizedDeposits, 60, 'two credits sum')
})
