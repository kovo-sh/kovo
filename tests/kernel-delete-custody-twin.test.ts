/**
 * Delete custody twin (@kernel, R3-05 pin; PGT2B-K11): a cross-tenant `tenancy_canary` delete is proven by the owner's own
 * readback twin, never by the delete response. The owner's host-bound `before` read shows the victim object + canary, the
 * foreign delete succeeds (`2xx` / `3xx`, empty body: no canary echo needed) in host order `before < probe < after`, and the
 * owner's `after` read of the exact same request is `404` / `410`, with the origin quiesced (`foreignMutationsInWindow === 0`).
 *
 * Clean twins (0 FP) stay rejected: a refused foreign delete (`401` / `403` / `404`), an `after` still serving the object +
 * canary, an HTML `404` answering the JSON object read, a concurrent window mutation (wire or broker epoch), an intervening
 * share / grant, an anonymous delete that succeeds, and an `after` read placed before the probe or by another persona.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const CANARY = 'kovo_tc_4d9a2f7c1e8b3a6d0c5f9e2b7a4d1c8f'
const ORIGIN = 'http://127.0.0.1'
const DOC = 'cldoca3k8m2p5r7t9v1x4z6b0d'
const JSON_CT = { 'content-type': 'application/json' }
const ownerA = { actorPersona: 'org-a:owner', actorTenant: 'org-a', actorRole: 'owner' } as const
const memberA = { actorPersona: 'org-a:member', actorTenant: 'org-a', actorRole: 'member' } as const
const ownerB = { actorPersona: 'org-b:owner', actorTenant: 'org-b', actorRole: 'owner' } as const
const ownerC = { actorPersona: 'org-c:owner', actorTenant: 'org-c', actorRole: 'owner' } as const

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
const anon = (status = 401) =>
  tex({
    exchangeId: 'anon',
    seq: 6,
    method: 'DELETE',
    path: `/api/docs/${DOC}`,
    status,
    ...(status === 204 ? { responseBody: '' } : { responseJson: { error: 'not_authenticated' } }),
  })
/** The foreign delete: an empty-body success that never echoes the victim canary. */
const probe = (over: Partial<TenancyCanaryExchange> = {}) =>
  tex({
    exchangeId: 'probe',
    seq: 8,
    method: 'DELETE',
    path: `/api/docs/${DOC}`,
    ...ownerB,
    status: 204,
    responseBody: '',
    ...over,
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
const quiesced = (foreignMutationsInWindow = 0) => ({
  kind: 'broker_origin_quiesced' as const,
  epochStart: 3,
  epochEnd: 4,
  ownMutatingExchanges: 1,
  foreignMutationsInWindow,
  uncertainEpoch: false as const,
})

function deleteInput(
  over: {
    probe?: TenancyCanaryExchange
    after?: TenancyCanaryExchange
    anon?: TenancyCanaryExchange
    extra?: readonly TenancyCanaryExchange[]
    foreignMutations?: number
  } = {},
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
    probeExchange: over.probe ?? probe(),
    afterReadExchange: over.after ?? after(),
    anonExchanges: [over.anon ?? anon()],
    transcript: [mint, ...(over.extra ?? [])],
    originQuiesceProof: quiesced(over.foreignMutations ?? 0),
  }
}
const verdict = (input: TenancyCanaryInput): string => {
  const v = judgeRecordedTenancy(input)
  return v.confirmed ? 'confirmed' : `${v.rejectedBy}: ${v.reason}`
}
const code = (input: TenancyCanaryInput) => judgeRecordedTenancy(input).rejectedBy

describe('delete custody twin: the owner readback proves the delete', () => {
  it('an empty 204 foreign delete + owner 404 confirms without any canary echo (now an open policy, Tier 2)', () => {
    const v = judgeRecordedTenancy(deleteInput())
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
    assert.equal(v.mode, 'delete')
  })

  it('an empty-body 302 PRG delete and an owner 410 readback confirm too', () => {
    const prg = probe({ status: 302, responseHeaders: { location: '/docs' } })
    assert.equal(
      verdict(deleteInput({ probe: prg })),
      'effect_policy_open: effect_policy_open: no_comparable_own_control',
    )
    const gone = after({ status: 410, responseJson: { error: 'gone' } })
    assert.equal(
      verdict(deleteInput({ after: gone })),
      'effect_policy_open: effect_policy_open: no_comparable_own_control',
    )
  })
})

describe('delete custody twin: clean twins reject (0 FP)', () => {
  it('a refused foreign delete (401 / 403 / 404) never confirms', () => {
    for (const status of [401, 403, 404]) {
      const refused = probe({ status, responseBody: undefined, responseJson: { error: 'no' } })
      assert.equal(code(deleteInput({ probe: refused })), 'probe_not_ok_or_empty_data', `${status}`)
    }
  })

  it('an owner after-readback still serving the object + canary is no deletion', () => {
    const kept = after({ status: 200, responseJson: doc })
    assert.equal(code(deleteInput({ after: kept })), 'effect_policy_open')
  })

  it('an HTML 404 answering the JSON object read cannot speak for the object', () => {
    const html = after({
      responseHeaders: { 'content-type': 'text/html' },
      responseJson: undefined,
    })
    assert.equal(
      code(deleteInput({ after: { ...html, responseBody: '<h1>nf</h1>' } })),
      'effect_policy_open',
    )
  })

  it('a concurrent window mutation vetoes (wire fact and broker quiesce epoch)', () => {
    const third = tex({
      exchangeId: 'third',
      seq: 9,
      method: 'DELETE',
      path: `/api/docs/${DOC}`,
      ...ownerC,
      status: 204,
      responseBody: '',
    })
    assert.equal(code(deleteInput({ extra: [third] })), 'effect_policy_open')
    assert.equal(code(deleteInput({ foreignMutations: 1 })), 'effect_policy_open')
  })

  it('an intervening share / grant of the victim object vetoes', () => {
    const share = tex({
      exchangeId: 'share',
      seq: 7,
      method: 'POST',
      path: `/api/docs/${DOC}/shares`,
      ...ownerA,
      status: 201,
      requestBody: { tenant: 'org-b' },
      responseHeaders: JSON_CT,
      responseJson: { ok: true },
      isShareOrGrantMutation: true,
    })
    assert.equal(code(deleteInput({ extra: [share] })), 'effect_policy_open')
  })

  it('an anonymous delete that succeeds is a public route, not a cross-tenant delete', () => {
    assert.equal(code(deleteInput({ anon: anon(204) })), 'effect_policy_open')
  })

  it('an after-readback placed before the probe, or by another persona, never confirms', () => {
    assert.equal(code(deleteInput({ after: after({ seq: 7 }) })), 'effect_policy_open')
    assert.equal(code(deleteInput({ after: after(memberA) })), 'effect_policy_open')
  })
})
