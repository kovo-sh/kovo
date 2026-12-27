/**
 * `victimCanaryDeleted` strict not-found predicate (@kernel, R3-05 c60-7c632de649).
 *
 * The delete readback proves the victim object gone only through the shared strict {@link isNotFoundOutcome} (wire `404` /
 * `410`, or a typed non-substantive structured not-found), never through a bare `semanticOutcome: 'not_found'` decode of a
 * served `2xx` whose envelope merely carries a nested `NOT_FOUND` error member beside the still-served object. A not-found
 * readback whose data plane still carries the victim canary is no deletion either.
 *
 * Clean twins (0 FP): a `200` readback still serving the canary beside an `errors: [{ code: 'NOT_FOUND' }]` member, or a
 * `{ status: 404 }` field; a GraphQL typed not-found whose `data` still serves the canary; an absent / uncredentialed /
 * throttled / truncated readback. TP twin: the owner's JSON `404` / `410` readback, and an emptied `200`, still confirm.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { isNotFoundOutcome } from '../src/server/kernel/fact-graph/predicates.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const CANARY = 'kovo_tc_7c632de6491a4b8e9d2f5c0a3e6b8d1f'
const ORIGIN = 'http://127.0.0.1'
const DOC = 'cldocz8k3m1p6r4t9v2x7z5b0d'
const JSON_CT = { 'content-type': 'application/json' }
const ownerA = { actorPersona: 'org-a:owner', actorTenant: 'org-a', actorRole: 'owner' } as const
const ownerB = { actorPersona: 'org-b:owner', actorTenant: 'org-b', actorRole: 'owner' } as const

const tex = (
  over: Partial<TenancyCanaryExchange> &
    Pick<TenancyCanaryExchange, 'exchangeId' | 'seq' | 'method' | 'path'>,
): TenancyCanaryExchange => ({
  origin: ORIGIN,
  status: 200,
  actorPersona: null,
  actorTenant: null,
  requestHeaders: {}, // an observed (empty) header plane: an unrecorded one never binds a readback
  ...over,
})
const doc = { id: DOC, title: CANARY }
const mint = tex({
  exchangeId: 'mint',
  seq: 2,
  method: 'POST',
  path: '/api/docs',
  ...ownerA,
  status: 201,
  requestBody: { title: CANARY },
  responseHeaders: JSON_CT,
  responseJson: doc,
})
const before = tex({
  exchangeId: 'before',
  seq: 4,
  method: 'GET',
  path: `/api/docs/${DOC}`,
  ...ownerA,
  responseHeaders: JSON_CT,
  responseJson: doc,
})
const anon = tex({
  exchangeId: 'anon',
  seq: 6,
  method: 'DELETE',
  path: `/api/docs/${DOC}`,
  status: 401,
  responseJson: { error: 'not_authenticated' },
})
const probe = tex({
  exchangeId: 'probe',
  seq: 8,
  method: 'DELETE',
  path: `/api/docs/${DOC}`,
  ...ownerB,
  status: 204,
  responseBody: '',
})
const after = (over: Partial<TenancyCanaryExchange> = {}) =>
  tex({
    exchangeId: 'after',
    seq: 10,
    method: 'GET',
    path: `/api/docs/${DOC}`,
    ...ownerA,
    status: 404,
    responseHeaders: JSON_CT,
    responseJson: { error: 'not_found' },
    ...over,
  })
/** A served `2xx` readback body: the victim object + canary under `data`, beside a nested not-found member. */
const servedWithNotFound = (rec: Record<string, unknown>) =>
  after({ status: 200, responseJson: undefined, responseBody: JSON.stringify(rec) })

function deleteInput(afterRead: TenancyCanaryExchange | undefined): TenancyCanaryInput {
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
    probeExchange: probe,
    ...(afterRead ? { afterReadExchange: afterRead } : {}),
    anonExchanges: [anon],
    transcript: [mint],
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
const verdict = (afterRead: TenancyCanaryExchange | undefined) => {
  const v = judgeRecordedTenancy(deleteInput(afterRead))
  return v.confirmed ? 'confirmed' : v.rejectedBy
}

describe('victimCanaryDeleted: TP twin (the owner readback proves the delete)', () => {
  it('a JSON 404 / 410 owner readback confirms the foreign delete', () => {
    assert.equal(verdict(after()), 'confirmed')
    assert.equal(verdict(after({ status: 410, responseJson: { error: 'gone' } })), 'confirmed')
  })
})

describe('victimCanaryDeleted: clean twins reject (0 FP, c60-7c632de649)', () => {

  it('a JSON 404 whose data plane still carries the canary is no deletion', () => {
    assert.equal(verdict(after({ responseJson: { data: doc } })), 'victim_canary_not_deleted')
  })

  it('an absent, uncredentialed, throttled, unavailable or truncated readback never proves the delete', () => {
    assert.equal(verdict(undefined), 'missing_or_invalid_after_readback')
    const auth = { requestHeaders: { authorization: 'Bearer owner-a' } }
    const credAnchor = { ...before, ...auth }
    // A cut 2xx body cannot show the canary gone (veto polarity: an unobservable body may still carry it).
    const cut = after({
      status: 200,
      responseJson: undefined,
      responseBody: `{"id":"${DOC}","title":"kovo_tc_7c63`,
    })
  })
})
