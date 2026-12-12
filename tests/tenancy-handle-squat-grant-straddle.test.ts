// @kernel
/**
 * BH94 `tenancy_handle_squat` grant window vs host event order. Fact-log order is completion order, so a principal_b
 * share of P that the host sent while the probe M2 was in flight lands after M2 (`fl(share) > fl(M2)`) yet may have
 * committed before M2 was served: `grantInWindow` must overlap-check host stamps through the shared `mayLieInWindow`.
 * Clean twin: the same share sent only after M2 completed keeps confirming.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/oracles/tenancy-canary.ts'
import {
  evaluateTenancyHandleSquat,
  type SequentialPredictionInput,
} from '../src/server/kernel/oracles/tenancy-handle-squat.ts'

const ORIGIN = 'http://127.0.0.1:4471'
const JSON_HDR = { 'content-type': 'application/json' }
const CANARY = 'kovo_tc_W4nB8qT2xK6vR9mZ3pL7dH5jF1'
const P = '8842'
const ORDER = `/api/orders/${P}`
const PERSONAS: Record<string, { tenant: string; role: string; token: string }> = {
  member_a: { tenant: 'tenant-a', role: 'member', token: 'Bearer tok-member-a-48r' },
  owner_b: { tenant: 'tenant-b', role: 'owner', token: 'Bearer tok-owner-b-73m' },
  outsider_c: { tenant: 'tenant-c', role: 'member', token: 'Bearer tok-outsider-c-19w' },
}
type Over = Partial<TenancyCanaryExchange>
type Order = readonly [sent: number, done: number]
function ex(id: string, fl: number, order: Order, persona: string, o: Over): TenancyCanaryExchange {
  const p = PERSONAS[persona]!
  return {
    exchangeId: id,
    seq: fl,
    factLogSeq: fl,
    sentOrder: order[0],
    doneOrder: order[1],
    origin: ORIGIN,
    method: 'GET',
    path: '/',
    status: 200,
    responseHeaders: JSON_HDR,
    actorPersona: persona,
    actorTenant: p.tenant,
    actorRole: p.role,
    ...o,
    requestHeaders: { authorization: p.token, ...o.requestHeaders },
  }
}
const notFound = { status: 404, responseJson: { error: 'not_found' } }

function input(share: TenancyCanaryExchange | null): SequentialPredictionInput {
  return {
    witness: 'sequential_prediction',
    handle: P,
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'owner_b',
        ownerTenant: 'tenant-b',
        purpose: 'victim_seed',
        mintedInExchangeId: 'bc',
      },
    ],
    commitExchange: ex('m1', 10, [1, 2], 'member_a', { path: ORDER, ...notFound }),
    victimSetupExchange: ex('bc', 20, [3, 4], 'owner_b', {
      method: 'POST',
      path: '/api/orders',
      requestHeaders: JSON_HDR,
      requestBody: { note: CANARY },
      status: 201,
      responseJson: { id: Number(P), note: CANARY },
    }),
    probeExchange: ex('m2', 30, [5, 8], 'member_a', {
      path: ORDER,
      responseJson: { id: Number(P), note: CANARY },
    }),
    controlExchange: ex('d', 40, [12, 13], 'outsider_c', { path: ORDER, ...notFound }),
    transcript: share ? [share] : [],
    priorRunGrants: [],
    originQuiesceProof: {
      kind: 'broker_origin_quiesced',
      epochStart: 10,
      epochEnd: 11,
      ownMutatingExchanges: 1,
      foreignMutationsInWindow: 0,
      uncertainEpoch: false,
    },
  }
}
const share = (order: Order) =>
  ex('share', 35, order, 'owner_b', {
    method: 'POST',
    path: `${ORDER}/shares`,
    requestHeaders: JSON_HDR,
    requestBody: { grantee: 'member_a' },
    status: 201,
    responseJson: { ok: true },
  })

describe('tenancy_handle_squat grant window uses host event order (BH94)', () => {
  it('clean twin: no share confirms', () => {
    const v = evaluateTenancyHandleSquat(input(null))
    assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
  })
  it('clean twin: a share sent after the probe completed confirms', () => {
    const v = evaluateTenancyHandleSquat(input(share([9, 10])))
    assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
  })
  it('a share sent while the probe was in flight (landing after it) vetoes', () => {
    const v = evaluateTenancyHandleSquat(input(share([6, 9])))
    assert.equal(v.confirmed, false, 'a grant straddling the probe must not confirm a handle squat')
    assert.equal(v.rejectedBy, 'intervening_share_or_grant', v.reason)
  })
})
