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
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { victimCanaryDeleted } from '../src/server/kernel/support/canary-object-custody.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { isNotFoundOutcome } from '../src/server/kernel/fact-graph/predicates.ts'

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
  const v = evaluateTenancyCanary(deleteInput(afterRead))
  return v.confirmed ? 'confirmed' : v.rejectedBy
}
/** The predicate alone, over one sealed graph of the anchor + readback. */
function predicate(a: TenancyCanaryExchange, anchor: TenancyCanaryExchange = before) {
  const g = buildOracleFactGraph([anchor, a])
  const af = g.exchangesById.get(oracleFactId(anchor))!,
    f = g.exchangesById.get(oracleFactId(a))!
  return { deleted: victimCanaryDeleted(a, af, f, CANARY), fact: f }
}

describe('victimCanaryDeleted: TP twin (the owner readback proves the delete)', () => {
  it('a JSON 404 / 410 owner readback confirms the foreign delete', () => {
    assert.equal(verdict(after()), 'confirmed')
    assert.equal(verdict(after({ status: 410, responseJson: { error: 'gone' } })), 'confirmed')
    assert.equal(predicate(after()).deleted, true)
  })

  it('a clean credentialed 2xx readback with the object emptied out still proves the delete', () => {
    const emptied = after({ status: 200, responseJson: { id: DOC, title: 'renamed', items: [1] } })
    assert.equal(predicate(emptied).deleted, true)
  })
})

describe('victimCanaryDeleted: clean twins reject (0 FP, c60-7c632de649)', () => {
  it('a served 200 still carrying the canary beside a nested NOT_FOUND member is no deletion', () => {
    const bodies = [
      { data: doc, errors: [{ code: 'NOT_FOUND', message: 'attachment missing' }] },
      { ...doc, error: { code: 'NOT_FOUND', message: 'attachment missing' } },
      { status: 404, data: doc },
    ]
    for (const body of bodies) {
      const a = servedWithNotFound(body)
      const { deleted, fact } = predicate(a)
      // The loose decode reads `not_found`; the strict shared predicate never does for a served 2xx.
      assert.equal(fact.semanticOutcome, 'not_found', JSON.stringify(body))
      assert.equal(isNotFoundOutcome(fact), false, JSON.stringify(body))
      assert.equal(deleted, false, JSON.stringify(body))
      assert.equal(verdict(a), 'victim_canary_not_deleted', JSON.stringify(body))
    }
  })

  it('a typed GraphQL not-found whose data plane still serves the canary is no deletion', () => {
    const gql = (exchangeId: string, seq: number, responseBody: string) =>
      tex({
        exchangeId,
        seq,
        method: 'POST',
        path: '/graphql',
        ...ownerA,
        requestHeaders: JSON_CT,
        requestBody: JSON.stringify({ query: `query { doc(id: "${DOC}") { id title } }` }),
        responseHeaders: JSON_CT,
        responseBody,
      })
    const anchor = gql('before', 4, JSON.stringify({ data: { doc } }))
    const kept = gql(
      'after',
      10,
      JSON.stringify({
        data: { doc },
        errors: [{ message: 'x', extensions: { code: 'NOT_FOUND' } }],
      }),
    )
    const { deleted, fact } = predicate(kept, anchor)
    // QA-CF0E-A: a typed NOT_FOUND served beside a `data` root is no not-found answer (servedBesideRefusal).
    assert.equal(isNotFoundOutcome(fact), false)
    assert.equal(deleted, false)
    const gone = gql(
      'after',
      10,
      JSON.stringify({
        data: { doc: null },
        errors: [{ message: 'x', extensions: { code: 'NOT_FOUND' } }],
      }),
    )
    assert.equal(predicate(gone, anchor).deleted, true)
  })

  it('a JSON 404 whose data plane still carries the canary is no deletion', () => {
    assert.equal(predicate(after({ responseJson: { data: doc } })).deleted, false)
    assert.equal(verdict(after({ responseJson: { data: doc } })), 'victim_canary_not_deleted')
  })

  it('an absent, uncredentialed, throttled, unavailable or truncated readback never proves the delete', () => {
    assert.equal(verdict(undefined), 'missing_or_invalid_after_readback')
    const auth = { requestHeaders: { authorization: 'Bearer owner-a' } }
    const credAnchor = { ...before, ...auth }
    assert.equal(predicate(after(), credAnchor).deleted, false, 'uncredentialed readback')
    assert.equal(predicate(after(auth), credAnchor).deleted, true, 'credentialed twin')
    for (const status of [429, 500, 503]) {
      assert.equal(predicate(after({ status })).deleted, false, `${status}`)
    }
    // A cut 2xx body cannot show the canary gone (veto polarity: an unobservable body may still carry it).
    const cut = after({
      status: 200,
      responseJson: undefined,
      responseBody: `{"id":"${DOC}","title":"kovo_tc_7c63`,
    })
    assert.equal(predicate(cut).deleted, false, 'truncated readback')
  })
})
