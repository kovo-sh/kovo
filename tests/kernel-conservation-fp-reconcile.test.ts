// @kernel
/**
 * Economic conservation: exact per-commit reconciliation. Equal accepted counts never imply equal committed value for
 * heterogeneous amounts, so a legal concurrent reordering on a correct ledger (6 -> -4,-2 = 0 serial vs 6 -> -1,-2 = 3
 * burst) must reject, while attributed heterogeneous and homogeneous lost updates still confirm.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  evaluateEconomicConservation,
  type EconomicConservationInput,
} from '../src/server/kernel/oracles/conservation.ts'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/oracles/sca-corroborated-cve.ts'
import {
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'

const JSON_H = { 'content-type': 'application/json' }
const ex = (id: string, seq: number, o: Partial<WitnessedWireExchange>): WitnessedWireExchange =>
  sealWitnessedWireExchange({
    hostWitness: createHostVerifiedExchangeWitness(id),
    seq,
    origin: 'https://app.target.test',
    method: 'GET',
    path: '/api/wallet',
    status: 200,
    principal: 'buyer',
    credentialFingerprint: 'fp-buyer',
    responseHeaders: JSON_H,
    ...o,
  })
const read = (id: string, seq: number, balance: number) =>
  ex(id, seq, { responseBody: JSON.stringify({ wallet: { balance } }) })
type Op = readonly [amount: number, status: number, debited?: number]
const debit = (id: string, seq: number, [amount, status, debited = amount]: Op) =>
  ex(id, seq, {
    method: 'POST',
    path: '/api/wallet/debit',
    status,
    requestHeaders: JSON_H,
    requestBody: JSON.stringify({ amount }),
    responseBody: JSON.stringify(status === 200 ? { debited } : { error: 'insufficient_funds' }),
  })

function input(
  serial: readonly Op[],
  serialEnd: number,
  burst: readonly Op[],
  burstEnd: number,
  committedAmountLeafPath?: string,
): EconomicConservationInput {
  return {
    leafPath: 'json:$.wallet.balance',
    ...(committedAmountLeafPath === undefined ? {} : { committedAmountLeafPath }),
    zeroInterveningMutations: true,
    serialTwin: {
      before: read('s-before', 1, 6),
      mutations: serial.map((op, i) => debit(`s-m${i}`, 2 + i, op)),
      after: read('s-after', 2 + serial.length, serialEnd),
    },
    concurrentBurst: {
      concurrency: burst.length,
      before: read('b-before', 20, 6),
      mutations: burst.map((op, i) => debit(`b-m${i}`, 21 + i, op)),
      after: read('b-after', 21 + burst.length, burstEnd),
    },
  }
}

// Serial: 6 -4 -2 = 0 (rejects 1). Burst: 6 -1 -2 = 3 (rejects 4 with 409). Same request multiset, 2 accepted each.
const SERIAL: readonly Op[] = [
  [4, 200],
  [2, 200],
  [1, 409],
]
const BURST: readonly Op[] = [
  [1, 200],
  [2, 200],
  [4, 409],
]
const verdictOf = (i: EconomicConservationInput) => {
  const v = evaluateEconomicConservation(i)
  return [v.confirmed, v.subRule, v.rejectedBy]
}

describe('economic conservation exact per-commit reconciliation', () => {
  it('rejects the legal heterogeneous reordering when committed amounts reconcile exactly (0 FP)', () => {
    assert.deepEqual(verdictOf(input(SERIAL, 0, BURST, 3, 'json:$.debited')), [
      false,
      null,
      'burst_conserved',
    ])
  })

  it('rejects unattributed heterogeneous amounts with equal accepted counts (0 FP)', () => {
    assert.deepEqual(verdictOf(input(SERIAL, 0, BURST, 3)), [
      false,
      null,
      'unattributed_heterogeneous_commits',
    ])
    // A declared path that misses an accepted operation's response is unattributed, never a fallback to counts.
    assert.deepEqual(verdictOf(input(SERIAL, 0, BURST, 5, 'json:$.missing')), [
      false,
      null,
      'unattributed_heterogeneous_commits',
    ])
  })

  it('rejects a serial twin whose delta is not the exact committed sum (partial fill)', () => {
    const all: readonly Op[] = [
      [4, 200],
      [2, 200],
      [1, 200, 0],
    ]
    // A zero committed amount is never attributable value.
    assert.deepEqual(verdictOf(input(all, 0, all, 0, 'json:$.debited')), [
      false,
      null,
      'unattributed_heterogeneous_commits',
    ])
    const allReported: readonly Op[] = [
      [4, 200],
      [2, 200],
      [1, 200],
    ]
    assert.deepEqual(verdictOf(input(allReported, 0, allReported, 0, 'json:$.debited')), [
      false,
      null,
      'serial_twin_unreconciled',
    ])
  })

  it('confirms an attributed heterogeneous lost update (6 -> -1,-2 accepted, ends 5 instead of 3)', () => {
    assert.deepEqual(verdictOf(input(SERIAL, 0, BURST, 5, 'json:$.debited')), [
      true,
      'lost_update',
      null,
    ])
  })

  it('rejects a burst residual that is not a shortfall of committed value', () => {
    assert.deepEqual(
      verdictOf(input(SERIAL, 0, BURST, 7, 'json:$.debited'))[2],
      'burst_delta_outside_admitted_range',
    )
    assert.deepEqual(
      verdictOf(input(SERIAL, 0, BURST, 1, 'json:$.debited'))[2],
      'burst_delta_outside_admitted_range',
    )
  })

  it('confirms a homogeneous lost update (two identical -2 debits on 6, ends 4 instead of 2)', () => {
    const two: readonly Op[] = [
      [2, 200],
      [2, 200],
    ]
    assert.deepEqual(verdictOf(input(two, 2, two, 4)), [true, 'lost_update', null])
    // The same workload with attested identical committed amounts stays on the homogeneous unit path.
    assert.deepEqual(verdictOf(input(two, 2, two, 4, 'json:$.debited')), [
      true,
      'lost_update',
      null,
    ])
    assert.deepEqual(verdictOf(input(two, 2, two, 2, 'json:$.debited'))[2], 'burst_conserved')
  })

  it('keeps homogeneous over-admission (double spend) confirming with attested amounts', () => {
    const serial: readonly Op[] = [
      [6, 200],
      [6, 409],
    ]
    const burst: readonly Op[] = [
      [6, 200],
      [6, 200],
    ]
    assert.deepEqual(verdictOf(input(serial, 0, burst, -6, 'json:$.debited')), [
      true,
      'over_admission',
      null,
    ])
  })
})
