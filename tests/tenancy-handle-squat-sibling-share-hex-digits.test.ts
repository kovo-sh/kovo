// @kernel
/**
 * recall-bf17eb02fa `tenancy_handle_squat`: `grantInWindow` reads "does this grant name P" through `namesHandle`, like
 * every other mention scan of the oracle. A pre-anchor share of an unrelated order whose ETag / digest / longer number
 * merely holds the digits of the short decimal handle `42` is not a grant of order 42. Clean twins: a grant that does
 * name 42, and a refused probe, still reject.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import {
  evaluateTenancyHandleSquat,
  type SequentialPredictionInput,
} from '../src/server/kernel/oracles/tenancy-handle-squat.ts'

const JSON_HDR = { 'content-type': 'application/json' }
const CANARY = 'kovo_tc_W4nB8qT2xK6vR9mZ3pL7dH5jF1'
const ORDER = '/api/orders/42'
const PERSONAS = {
  member_a: { tenant: 'tenant-a', token: 'Bearer tok-member-a-48r' },
  owner_b: { tenant: 'tenant-b', token: 'Bearer tok-owner-b-73m' },
  outsider_c: { tenant: 'tenant-c', token: 'Bearer tok-outsider-c-19w' },
}
type Over = Partial<TenancyCanaryExchange>
function ex(
  id: string,
  fl: number,
  persona: keyof typeof PERSONAS,
  o: Over,
): TenancyCanaryExchange {
  const p = PERSONAS[persona]
  return {
    exchangeId: id,
    seq: fl,
    factLogSeq: fl,
    sentOrder: fl,
    doneOrder: fl + 1,
    origin: 'http://127.0.0.1:4471',
    method: 'GET',
    path: ORDER,
    status: 200,
    responseHeaders: JSON_HDR,
    actorPersona: persona,
    actorTenant: p.tenant,
    actorRole: 'member',
    ...o,
    requestHeaders: { authorization: p.token, ...o.requestHeaders },
  }
}
const notFound = { status: 404, responseJson: { error: 'not_found' } }

function run(transcript: TenancyCanaryExchange[], probe: Over = {}) {
  const input: SequentialPredictionInput = {
    witness: 'sequential_prediction',
    handle: '42',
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
    commitExchange: ex('m1', 10, 'member_a', notFound),
    victimSetupExchange: ex('bc', 20, 'owner_b', {
      method: 'POST',
      path: '/api/orders',
      requestHeaders: JSON_HDR,
      requestBody: { note: CANARY },
      status: 201,
      responseJson: { id: 42, note: CANARY },
    }),
    probeExchange: ex('m2', 30, 'member_a', {
      responseJson: { id: 42, note: CANARY },
      ...probe,
    }),
    controlExchange: ex('d', 40, 'outsider_c', notFound),
    transcript,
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
  return evaluateTenancyHandleSquat(input)
}
/** A share of order 17 completed before the anchor `bc` was sent. */
const share = (o: Over = {}, persona: keyof typeof PERSONAS = 'owner_b') =>
  ex('share', 5, persona, {
    method: 'POST',
    path: '/api/orders/17/shares',
    requestBody: { grantee: 'unrelated@tenant-z.test' },
    status: 201,
    responseJson: { ok: true },
    ...o,
    requestHeaders: JSON_HDR,
  })
const etag = (tag: string): Over => ({ responseHeaders: { ...JSON_HDR, etag: tag } })

describe('tenancy_handle_squat pre-anchor sibling share vs a short decimal handle', () => {
  it('TP: a sibling share holding 42 only inside a hex or longer digit run stays open', () => {
    for (const [label, o] of [
      ['no 42 at all', etag('"5dbd17b7ed"')],
      ['hex ETag', etag('"5dbd42b7ed"')],
      ['hex body digest', { responseJson: { ok: true, sha: 'a9c42fe1' } }],
      ['longer number', { responseJson: { ok: true, total: 91420 } }],
    ] as const) {
      const v = run([share(o)])
      assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.reason}`)
      assert.equal(v.evidence.interveningShareFree, true, label)
    }
  })

  it('FP twin: a hex-ETag owner grant that does reach the proof still vetoes without naming 42', () => {
    for (const o of [
      { path: '/api/orders/shares', requestBody: { grantee: 'member_a' } },
      { path: '/api/members', requestBody: { member: 'member_a', role: 'viewer' } },
    ]) {
      const v = run([share({ ...o, ...etag('"5dbd42b7ed"'), isShareOrGrantMutation: true })])
      assert.equal(v.confirmed, false, o.path)
      assert.equal(v.rejectedBy, 'intervening_share_or_grant', `${o.path}: ${v.reason}`)
    }
  })

  // A third-tenant write grant vetoes on reach alone, so these pin the verdict, not the `namesHandle` arm by itself.
  it('FP twin: a third-tenant pre-anchor share naming 42 in any handle spelling vetoes', () => {
    for (const o of [
      { path: `${ORDER}/shares` },
      { path: '/api/orders/0042/shares' },
      { requestBody: { order: 42, grantee: 'unrelated@tenant-z.test' } },
      { requestBody: { order: 'inv42', grantee: 'unrelated@tenant-z.test' } },
      { requestBody: { order: 'inv0042', grantee: 'unrelated@tenant-z.test' } },
    ]) {
      const v = run([share(o, 'outsider_c')])
      assert.equal(v.confirmed, false, JSON.stringify(o))
      assert.equal(v.rejectedBy, 'intervening_share_or_grant', `${JSON.stringify(o)}: ${v.reason}`)
    }
  })

  it('FP twin: an owner pre-anchor share naming 42 rejects as a prior appearance', () => {
    for (const o of [{ path: `${ORDER}/shares` }, { responseJson: { ref: 'inv42' } }]) {
      const v = run([share(o)])
      assert.equal(v.confirmed, false)
      assert.equal(v.rejectedBy, 'handle_prior_appearance', v.reason)
    }
  })

  it('FP twin: a refused probe rejects beside the hex-ETag sibling share', () => {
    const v = run([share(etag('"5dbd42b7ed"'))], notFound)
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'probe_not_ok_or_empty_data', v.reason)
  })
})
