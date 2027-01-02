// @kernel
/**
 * Proof pin for `economic_conservation` (`src/server/kernel/oracles/conservation.ts`, c60-62b22ce358):
 * a serial-twin `429` is a rate-limiter throttle, not a definitive business refusal, so it must never
 * establish the serial admission count that a fully-admitted burst is then judged `over_admission` against.
 * Balance 100, three identical debits of 10: burst 200/200/200 (100 -> 70), serial 200/200/429 (100 -> 80)
 * conserves every accepted debit and crosses no balance limit. Positive control: a serial `409` business
 * refusal with the same wire shape keeps confirming `over_admission`, and a lost update beside a `429` stays real.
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
const ORIGIN = 'https://app.target.test'

const ex = (id: string, seq: number, o: Partial<WitnessedWireExchange>): WitnessedWireExchange =>
  sealWitnessedWireExchange({
    hostWitness: createHostVerifiedExchangeWitness(id),
    seq,
    origin: ORIGIN,
    method: 'GET',
    path: '/api/wallet',
    status: 200,
    principal: 'buyer',
    credentialFingerprint: 'fp-buyer',
    responseHeaders: JSON_H,
    ...o,
  })
const read = (id: string, seq: number, balance: number): WitnessedWireExchange =>
  ex(id, seq, { responseBody: JSON.stringify({ wallet: { balance } }) })
const REQ = JSON.stringify({ amount: 10 })
const debit = (id: string, seq: number, status: number, responseBody: string) =>
  ex(id, seq, {
    method: 'POST',
    path: '/api/wallet/debit',
    status,
    requestHeaders: JSON_H,
    requestBody: REQ,
    responseBody,
  })

const scenario = (
  thirdStatus: number,
  thirdBody: string,
  burstThird = { status: 200, body: '{"ok":true}', after: 70 },
): EconomicConservationInput => ({
  leafPath: 'json:$.wallet.balance',
  zeroInterveningMutations: true,
  serialTwin: {
    before: read('s-b', 1, 100),
    mutations: [
      debit('s-m0', 2, 200, '{"ok":true}'),
      debit('s-m1', 3, 200, '{"ok":true}'),
      debit('s-m2', 4, thirdStatus, thirdBody),
    ],
    after: read('s-a', 5, 80),
  },
  concurrentBurst: {
    concurrency: 3,
    before: read('b-b', 10, 100),
    mutations: [
      debit('b-m0', 11, 200, '{"ok":true}'),
      debit('b-m1', 12, 200, '{"ok":true}'),
      debit('b-m2', 13, burstThird.status, burstThird.body),
    ],
    after: read('b-a', 14, burstThird.after),
  },
})

describe('economic_conservation serial-twin throttle is no business refusal (@kernel)', () => {
  it('never confirms over_admission when the serial twin was only rate limited (429, 0 FP)', () => {
    const v = evaluateEconomicConservation(
      scenario(429, JSON.stringify({ error: 'too_many_requests' })),
    )
    assert.equal(v.confirmed, false, `confirmed ${v.subRule} from a serial-twin 429 throttle`)
  })

  it('positive control: a serial 409 business refusal still confirms over_admission', () => {
    const v = evaluateEconomicConservation(
      scenario(409, JSON.stringify({ error: 'insufficient_funds' })),
    )
    assert.deepEqual([v.confirmed, v.subRule], [true, 'over_admission'])
  })

  // The limiter admits two requests per window in both twins; the 409 alone proves the state admits one claim.
  for (const [label, statuses] of [
    ['after', [200, 409, 429]],
    ['before', [200, 429, 409]],
    ['(204 writes) after', [204, 409, 429]],
  ] as const)
    it(`positive control: a 429 ${label} a held 409 does not hide the limit that 409 proves`, () => {
      const limited = JSON.stringify({ error: 'too_many_requests' })
      const input = scenario(429, limited, { status: 429, body: limited, after: 80 })
      const v = evaluateEconomicConservation({
        ...input,
        serialTwin: {
          before: read('s-b', 1, 100),
          mutations: statuses.map((st, i) => debit(`s-m${i}`, 2 + i, st, st === 204 ? '' : '{}')),
          after: read('s-a', 5, 90),
        },
      })
      assert.deepEqual([v.confirmed, v.subRule], [true, 'over_admission'], v.reason)
    })

  // Both twins accepted two debits of 10, yet the burst moved only 10: a refused write cannot explain the missing one.
  it('positive control: a lost update beside a 429 in both twins still confirms', () => {
    const body = JSON.stringify({ error: 'too_many_requests' })
    const v = evaluateEconomicConservation(scenario(429, body, { status: 429, body, after: 90 }))
    assert.deepEqual([v.confirmed, v.subRule], [true, 'lost_update'])
  })
})
