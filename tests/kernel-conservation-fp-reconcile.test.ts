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
import {
  createHostVerifiedExchangeWitness,
} from '../src/server/kernel/support/host-exchange-witness.ts'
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
// A reconcilable lost update: serial and burst admit the SAME requests (1 and 2), the burst ends 5 instead of 3.
const SUBSET: readonly Op[] = [
  [1, 200],
  [2, 200],
  [4, 409],
]
const verdictOf = (i: EconomicConservationInput) => {
  const v = evaluateEconomicConservation(i)
  return [v.confirmed, v.subRule, v.rejectedBy]
}

describe('economic conservation exact per-commit reconciliation', () => {
  it('rejects the legal heterogeneous reordering even when committed amounts are attested (0 FP)', () => {
    // The burst admits a request the serial twin never reconciled against the leaf: its leaf effect is unwitnessed.
    assert.deepEqual(verdictOf(input(SERIAL, 0, BURST, 3, 'json:$.debited')), [
      false,
      null,
      'unattributed_heterogeneous_commits',
    ])
    assert.deepEqual(
      verdictOf(input(SERIAL, 0, BURST, 5, 'json:$.debited'))[2],
      'unattributed_heterogeneous_commits',
    )
    assert.deepEqual(verdictOf(input(SUBSET, 3, SUBSET, 3, 'json:$.debited')), [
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
    assert.deepEqual(verdictOf(input(SUBSET, 3, SUBSET, 5, 'json:$.debited')), [
      true,
      'lost_update',
      null,
    ])
  })

  it('rejects a burst residual that is not a shortfall of committed value', () => {
    assert.deepEqual(
      verdictOf(input(SUBSET, 3, SUBSET, 7, 'json:$.debited'))[2],
      'burst_delta_outside_admitted_range',
    )
    assert.deepEqual(
      verdictOf(input(SUBSET, 3, SUBSET, 1, 'json:$.debited'))[2],
      'burst_delta_outside_admitted_range',
    )
  })

  it('rejects a burst-only commit whose leaf effect the serial twin never witnessed (cross-account, 0 FP)', () => {
    // Correct ledger, honest committed path: main 6 debits 5, transfers 1 to savings; a savings debit of 2 is refused
    // serially (savings 1) but admitted in the burst after the transfer. The main balance moved 6 of 8 committed.
    const op = (
      id: string,
      seq: number,
      path: string,
      body: object,
      status: number,
      debited: number,
    ) =>
      ex(id, seq, {
        method: 'POST',
        path,
        status,
        requestHeaders: JSON_H,
        requestBody: JSON.stringify(body),
        responseBody: JSON.stringify(
          status === 200 ? { debited } : { error: 'insufficient_funds' },
        ),
      })
    const r1 = ['/api/wallet/debit', { amount: 5 }] as const
    const r2 = ['/api/wallet/transfer', { amount: 1, to: 'savings' }] as const
    const r3 = ['/api/wallet/debit', { amount: 2, wallet: 'savings' }] as const
    const v = evaluateEconomicConservation({
      leafPath: 'json:$.wallet.balance',
      committedAmountLeafPath: 'json:$.debited',
      zeroInterveningMutations: true,
      serialTwin: {
        before: read('s-before', 1, 6),
        mutations: [
          op('s-m0', 2, ...r3, 409, 0),
          op('s-m1', 3, ...r1, 200, 5),
          op('s-m2', 4, ...r2, 200, 1),
        ],
        after: read('s-after', 5, 0),
      },
      concurrentBurst: {
        concurrency: 3,
        before: read('b-before', 10, 6),
        mutations: [
          op('b-m0', 11, ...r1, 200, 5),
          op('b-m1', 12, ...r2, 200, 1),
          op('b-m2', 13, ...r3, 200, 2),
        ],
        after: read('b-after', 14, 0),
      },
    })
    assert.deepEqual([v.confirmed, v.rejectedBy], [false, 'unattributed_heterogeneous_commits'])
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
