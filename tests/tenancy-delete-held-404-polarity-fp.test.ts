/**
 * @kernel R3-05 proof (`recall-de00face97`): the `tenancy_canary` delete settlement hands `deleteHeld` a
 * `whole_ok_gone` polarity, but a later whole `200` holds the delete only on the credit's own gone reading.
 *
 * - A delete proven by a wire `404` / `410` owner readback stays `wire_not_found_only`: a later `200` serving the
 *   same victim record (its canary edited away) rejects (P1).
 * - A later `200` carrying the canary only on its response header plane never reads gone (P9).
 * - A later `200` naming the victim record after a collection credit that dropped it rejects.
 * True-positive twins: a repeated canary-free object `200` after a `200` credit, a repeated collection `200` still
 * without the row, and a sustained `404` all keep confirming. Synthetic apps only.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const JSON_HDR = { 'content-type': 'application/json' }
const NOT_FOUND = '{"error":"not_found"}'
const CANARY = 'kovo_tc_4d9a2f7c1e8b3a6d0c5f9e2b7a4d1c8f'
const ORIGIN = 'http://127.0.0.1'
const DOC = 'cldoca3k8m2p5r7t9v1x4z6b0d'
const OTHER = 'cldocz9y8x7w6v5u4t3s2r1q0p'
const ownerA = { actorPersona: 'org-a:owner', actorTenant: 'org-a', actorRole: 'owner' } as const
const ownerB = { actorPersona: 'org-b:owner', actorTenant: 'org-b', actorRole: 'owner' } as const

const wire = (status: number, body: unknown, headers: Record<string, string> = JSON_HDR) => ({
  status,
  responseHeaders: headers,
  responseBody: typeof body === 'string' ? body : JSON.stringify(body),
})
const tex = (
  over: Partial<TenancyCanaryExchange> &
    Pick<TenancyCanaryExchange, 'exchangeId' | 'seq' | 'method' | 'path'>,
): TenancyCanaryExchange => ({
  origin: ORIGIN,
  status: 200,
  actorPersona: null,
  actorTenant: null,
  requestHeaders: {},
  ...over,
})
const doc = { id: DOC, title: CANARY }
const canaryFree = { id: DOC, title: 'untitled' }
const mint = tex({
  exchangeId: 'mint',
  seq: 2,
  method: 'POST',
  path: '/api/docs',
  ...ownerA,
  status: 201,
  requestBody: { title: CANARY },
  responseHeaders: JSON_HDR,
  responseJson: doc,
})
const ownerRead = (
  exchangeId: string,
  seq: number,
  status: number,
  body: unknown,
  headers: Record<string, string> = JSON_HDR,
  path = `/api/docs/${DOC}`,
) => tex({ exchangeId, seq, method: 'GET', path, ...ownerA, ...wire(status, body, headers) })

function input(
  later: readonly TenancyCanaryExchange[],
  after: TenancyCanaryExchange,
  before: TenancyCanaryExchange,
): TenancyCanaryInput {
  return {
    priorRunGrants: [],
    mode: 'delete',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: ownerA.actorPersona,
        ownerTenant: ownerA.actorTenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'mint',
      },
    ],
    beforeReadExchange: before,
    probeExchange: tex({
      exchangeId: 'probe',
      seq: 8,
      method: 'DELETE',
      path: `/api/docs/${DOC}`,
      ...ownerB,
      status: 204,
      responseBody: '',
    }),
    afterReadExchange: after,
    anonExchanges: [
      tex({
        exchangeId: 'anon',
        seq: 6,
        method: 'DELETE',
        path: `/api/docs/${DOC}`,
        status: 401,
        responseJson: { error: 'not_authenticated' },
      }),
    ],
    transcript: [mint, ...later],
    originQuiesceProof: {
      kind: 'broker_origin_quiesced',
      epochStart: 3,
      epochEnd: 4,
      ownMutatingExchanges: 1,
      foreignMutationsInWindow: 0,
      uncertainEpoch: false,
    },
  }
}
const run = (
  later: readonly TenancyCanaryExchange[],
  after = ownerRead('after', 10, 404, NOT_FOUND),
  before = ownerRead('before', 4, 200, doc),
): string => {
  const v = judgeRecordedTenancy(input(later, after, before))
  return v.confirmed ? 'confirmed' : `${v.rejectedBy}: ${v.reason}`
}
const again = (body: unknown, headers?: Record<string, string>) =>
  ownerRead('again', 12, 200, body, headers)

describe('@kernel recall-de00face97: a 404 / 410 delete credit stays wire-only', () => {
  test('TP: the owner 404 alone, or a sustained 404 / 410, confirms', () => {
    assert.equal(run([]), 'effect_policy_open: effect_policy_open: no_owner_object_in_probe')
    assert.equal(run([ownerRead('again', 12, 404, NOT_FOUND)]), 'effect_policy_open: effect_policy_open: no_owner_object_in_probe')
    assert.equal(run([ownerRead('again', 12, 410, '{"error":"gone"}')]), 'effect_policy_open: effect_policy_open: no_owner_object_in_probe')
  })
  test('P1 clean twin: a 404 credit, then a whole 200 serving the same record with its canary edited, rejects', () => {
    for (const body of [canaryFree, { id: DOC }, { id: DOC, title: null }]) {
      const v = run([again(body)])
      assert.ok(v.startsWith('victim_canary_not_deleted'), v)
    }
  })
  test('a 410 credit, then a whole 200 of the anchor, rejects', () => {
    const v = run([again(canaryFree)], ownerRead('after', 10, 410, '{"error":"gone"}'))
    assert.ok(v.startsWith('victim_canary_not_deleted'), v)
  })
})

describe('@kernel recall-de00face97: a 200 delete credit holds only on its own gone reading', () => {
  const after200 = ownerRead('after', 10, 200, canaryFree)
  test('TP: a repeated canary-free object 200 after a canary-free 200 credit still confirms', () => {
    assert.equal(run([], after200), 'effect_policy_open: effect_policy_open: no_owner_object_in_probe')
    assert.equal(run([again(canaryFree)], after200), 'effect_policy_open: effect_policy_open: no_owner_object_in_probe')
  })
  test('P9 clean twin: a 404 credit, then a 200 carrying the canary only in a response header, rejects', () => {
    const v = run([again(canaryFree, { ...JSON_HDR, 'x-doc-title': CANARY })])
    assert.ok(v.startsWith('victim_canary_not_deleted'), v)
  })
  test('clean twin: a 200 credit, then a 200 carrying the canary only in a response header, rejects', () => {
    const v = run([again(canaryFree, { ...JSON_HDR, 'x-doc-title': CANARY })], after200)
    assert.ok(v.startsWith('victim_canary_not_deleted'), v)
  })

  const LIST = '/api/docs'
  const listRead = (exchangeId: string, seq: number, items: unknown[]) =>
    ownerRead(exchangeId, seq, 200, { items }, JSON_HDR, LIST)
  const kept = { id: OTHER, title: 'keep' }
  const listBefore = listRead('before', 4, [kept, doc])
  const listAfter = listRead('after', 10, [kept])
  test('TP: a collection credit, then a repeated collection 200 still without the row, confirms', () => {
    const base = run([], listAfter, listBefore)
    // The collection credit itself must confirm for its clean twins below to be meaningful.
    assert.equal(base, 'effect_policy_open: effect_policy_open: no_owner_object_in_probe')
    assert.equal(run([listRead('again', 12, [kept])], listAfter, listBefore), 'effect_policy_open: effect_policy_open: no_owner_object_in_probe')
  })
  test('clean twin: a collection credit, then a 200 listing the record again with its canary edited, rejects', () => {
    const v = run([listRead('again', 12, [kept, canaryFree])], listAfter, listBefore)
    assert.ok(v.startsWith('victim_canary_not_deleted'), v)
  })
})
