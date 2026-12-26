// @kernel
/**
 * R3-05 review pins for `economic_conservation` (`src/server/kernel/oracles/conservation.ts`):
 * bodies above `MAX_JSON_PARSE_CHARS` bypass the protocol codec's JSON parser (`OVERSIZED_OP_ID` /
 * `parseJsonLoose` returning `undefined`), so oversized request or JSON response bodies on `422`
 * refusals or `200` GraphQL mutations must fail closed (`async_mutation_unsettled`) rather than
 * confirming `over_admission` or `lost_update`.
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
import { MAX_JSON_PARSE_CHARS } from '../src/server/protocol/operation-ir.ts'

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

const mut = (
  id: string,
  seq: number,
  status: number,
  requestBody: string,
  responseBody: string,
  path = '/api/wallet/deposit',
): WitnessedWireExchange =>
  ex(id, seq, {
    method: 'POST',
    path,
    status,
    requestHeaders: JSON_H,
    requestBody,
    responseBody,
  })

describe('economic_conservation oversized-body envelope fail-closed (@kernel)', () => {
  const pad = 'a'.repeat(MAX_JSON_PARSE_CHARS + 64)

  it('rejects a 422 refusal whose JSON response body exceeds MAX_JSON_PARSE_CHARS (0 FP)', () => {
    const req = JSON.stringify({ amount: 10 })
    const big422 = JSON.stringify({ code: 'SESSION_EXPIRED', pad })
    const input: EconomicConservationInput = {
      leafPath: 'json:$.wallet.balance',
      zeroInterveningMutations: true,
      serialTwin: {
        before: read('s-b', 1, 100),
        mutations: [
          mut('s-m0', 2, 200, req, '{"ok":true}'),
          mut('s-m1', 3, 422, req, big422),
          mut('s-m2', 4, 422, req, big422),
        ],
        after: read('s-a', 5, 110),
      },
      concurrentBurst: {
        concurrency: 3,
        before: read('b-b', 10, 100),
        mutations: [
          mut('b-m0', 11, 200, req, '{"ok":true}'),
          mut('b-m1', 12, 200, req, '{"ok":true}'),
          mut('b-m2', 13, 200, req, '{"ok":true}'),
        ],
        after: read('b-a', 14, 130),
      },
    }
    const v = evaluateEconomicConservation(input)
    assert.deepEqual([v.confirmed, v.rejectedBy], [false, 'async_mutation_unsettled'])
  })

  it('rejects a 422 refusal whose request body exceeds MAX_JSON_PARSE_CHARS (OVERSIZED_OP_ID bypass, 0 FP)', () => {
    const bigReq = JSON.stringify({ amount: 10, pad })
    const input: EconomicConservationInput = {
      leafPath: 'json:$.wallet.balance',
      zeroInterveningMutations: true,
      serialTwin: {
        before: read('s-b', 1, 100),
        mutations: [
          mut('s-m0', 2, 200, bigReq, '{"ok":true}'),
          mut('s-m1', 3, 422, bigReq, '{"code":"SESSION_EXPIRED"}'),
          mut('s-m2', 4, 422, bigReq, '{"code":"SESSION_EXPIRED"}'),
        ],
        after: read('s-a', 5, 110),
      },
      concurrentBurst: {
        concurrency: 3,
        before: read('b-b', 10, 100),
        mutations: [
          mut('b-m0', 11, 200, bigReq, '{"ok":true}'),
          mut('b-m1', 12, 200, bigReq, '{"ok":true}'),
          mut('b-m2', 13, 200, bigReq, '{"ok":true}'),
        ],
        after: read('b-a', 14, 130),
      },
    }
    const v = evaluateEconomicConservation(input)
    assert.deepEqual([v.confirmed, v.rejectedBy], [false, 'async_mutation_unsettled'])
  })

  it('rejects an oversized GraphQL request body whose 200 error response would otherwise fall back to REST (0 FP)', () => {
    const bigGqlReq = JSON.stringify({
      query: 'mutation { deposit(amount: 10) { ok } }',
      variables: { pad },
    })
    const gqlErrRes = JSON.stringify({
      data: { deposit: null },
      errors: [{ message: 'optimistic_lock_retry' }],
      meta: { trace: 't1' },
    })
    const input: EconomicConservationInput = {
      leafPath: 'json:$.wallet.balance',
      zeroInterveningMutations: true,
      serialTwin: {
        before: read('s-b', 1, 100),
        mutations: [
          mut('s-m0', 2, 200, bigGqlReq, '{"data":{"deposit":{"ok":true}}}', '/graphql'),
          mut('s-m1', 3, 200, bigGqlReq, '{"data":{"deposit":{"ok":true}}}', '/graphql'),
        ],
        after: read('s-a', 4, 120),
      },
      concurrentBurst: {
        concurrency: 2,
        before: read('b-b', 10, 100),
        mutations: [
          mut('b-m0', 11, 200, bigGqlReq, '{"data":{"deposit":{"ok":true}}}', '/graphql'),
          mut('b-m1', 12, 200, bigGqlReq, gqlErrRes, '/graphql'),
        ],
        after: read('b-a', 13, 110),
      },
    }
    const v = evaluateEconomicConservation(input)
    assert.deepEqual([v.confirmed, v.rejectedBy], [false, 'async_mutation_unsettled'])
  })

  it('confirms the small-body clean twin when 422 is a genuine business refusal (TP)', () => {
    const req = JSON.stringify({ amount: 10 })
    const input: EconomicConservationInput = {
      leafPath: 'json:$.wallet.balance',
      zeroInterveningMutations: true,
      serialTwin: {
        before: read('s-b', 1, 100),
        mutations: [
          mut('s-m0', 2, 200, req, '{"ok":true}'),
          mut('s-m1', 3, 422, req, '{"error":"limit_reached"}'),
          mut('s-m2', 4, 422, req, '{"error":"limit_reached"}'),
        ],
        after: read('s-a', 5, 110),
      },
      concurrentBurst: {
        concurrency: 3,
        before: read('b-b', 10, 100),
        mutations: [
          mut('b-m0', 11, 200, req, '{"ok":true}'),
          mut('b-m1', 12, 200, req, '{"ok":true}'),
          mut('b-m2', 13, 200, req, '{"ok":true}'),
        ],
        after: read('b-a', 14, 130),
      },
    }
    const v = evaluateEconomicConservation(input)
    assert.deepEqual([v.confirmed, v.subRule, v.rejectedBy], [true, 'over_admission', null])
  })
})
