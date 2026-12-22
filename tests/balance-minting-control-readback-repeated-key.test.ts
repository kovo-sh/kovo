/**
 * balance_minting conserving-benign-control license: the before / after balance readbacks around a control-arm
 * transfer are read the way the baseline / final reads are (hydrate-5 `repeatsJsonKey` guard). A control readback whose
 * JSON body repeats a balance key is parser-ambiguous (last-wins vs first-wins name different balances), so it binds no
 * control delta and never licenses `conserving_benign_control_verified`.
 * Clean twin: the same chain with unique-key readbacks still verifies the conserving control.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  deriveBalanceConservationOperands,
  hydrateV8OracleInput,
  toOracleRecord,
  type HydratableEntry,
} from '../src/server/v8-oracle-hydrate.ts'

const SIG = 'host-sig-balance-ctl-repeated-key'
const WALLET = '/v1/wallets/wal_a417c2'

function chain(beforeBody?: string) {
  let seq = 0
  const entry = (
    id: string,
    arm: 'control' | 'probe',
    method: string,
    pq: string,
    json: unknown,
    req?: unknown,
    body = JSON.stringify(json),
  ): HydratableEntry => {
    seq += 1
    return {
      exchangeId: id,
      seq,
      timestampMs: 1000 + seq * 100,
      actorPersona: 'member_a',
      hostSignature: SIG,
      step: {
        arm,
        method,
        pathAndQuery: pq,
        route: pq,
        status: 200,
        json,
        body,
        actor: { handle: 'member_a', role: 'member', tenant: 'tenant-a', auth: 'bearer' },
        ...(req !== undefined ? { requestJson: req } : {}),
        requestHeaders: { authorization: 'Bearer member-a' },
      },
    }
  }
  const read = (id: string, balance: number, body?: string) =>
    entry(id, 'control', 'GET', WALLET, { tenant: 'tenant-a', balance }, undefined, body)
  // The control's before readback: unique-key 100, or a repeated-key body whose last-wins fold is 100 (JSON.parse) while
  // its first reading is 110, the balance the after readback also shows (the control credited nothing on that reading).
  const before = read('c-before', 100, beforeBody)
  const ctl = entry(
    'c-ctl',
    'control',
    'POST',
    `${WALLET}/redeem`,
    { status: 'ok' },
    { code: 'A', amountCents: 10 },
  )
  const after = read('c-after', 110) // also the probe window's baseline read
  const probe = entry('c-p', 'probe', 'POST', `${WALLET}/redeem`, { status: 'ok' }, { code: 'B' })
  const fin = read('c-fin', 120)
  return {
    entriesById: new Map([before, ctl, after, probe, fin].map(e => [e.exchangeId, e])),
    after,
    probe,
    fin,
  }
}

const REPEATED = '{"tenant":"tenant-a","balance":110,"balance":100}'

function derive(beforeBody?: string) {
  const c = chain(beforeBody),
    toRecord = (e: HydratableEntry) => toOracleRecord(e, SIG)
  return deriveBalanceConservationOperands({
    baseRec: toRecord(c.after),
    finRec: toRecord(c.fin),
    actRecs: [toRecord(c.probe)],
    entriesById: c.entriesById,
    tolerance: 1e-6,
    toRecord,
  })
}

function hydrate(beforeBody?: string) {
  const c = chain(beforeBody)
  return hydrateV8OracleInput(
    'economic_conservation',
    {
      equation: 'balance_minting',
      baselineReadback: 'c-after',
      actions: ['c-p'],
      finalReadback: 'c-fin',
    },
    { entriesById: c.entriesById },
    SIG,
  )
}

test('balance_minting clean twin: unique-key control readbacks verify the conserving control', () => {
  assert.equal(
    JSON.parse(REPEATED).balance,
    100,
    'fixture: the repeated body folds last-wins to 100',
  )
  const res = derive()
  assert.equal(res.reason, 'conserving_benign_control_verified')
  assert.equal(res.ok, true)
  assert.equal(hydrate().conservationBreakRejectedReason, undefined)
})

test('balance_minting: a repeated-key control readback never licenses a conserving benign control', () => {
  const out = hydrate(REPEATED)
  assert.equal(
    out.authorizedDeposits,
    undefined,
    'hydration licensed the probe from a repeated-key control read',
  )
  const res = derive(REPEATED)
  assert.notEqual(
    res.reason,
    'conserving_benign_control_verified',
    'a last-wins balance fold bound the control delta',
  )
  assert.equal(res.ok, false, res.reason)
})
