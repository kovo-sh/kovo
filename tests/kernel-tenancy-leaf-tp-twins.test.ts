/**
 * @kernel
 * The support leaves the anonymous private read and the authorization cores still share after the tenancy kernel is gone
 * (`AKS-M4-READ-IDOR: a`, `AUTH-KERNEL-SIMPLIFICATION-H2-WRITES: a`), each asked directly: the reading that credits or
 * clears a real leak (`TP twin`) beside the one-change reading that must refuse it (`FP`).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { AttestedExchangeRef } from '../src/shared/brands.ts'
import { hostDraw } from '../src/server/kernel/causal/db-row-create-binding.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/index.ts'
import {
  dataPayloadContainsCanary,
  isValidBaselineObjectId,
} from '../src/server/kernel/oracles/tenancy-secondary-fk.ts'
import { requestSends } from '../src/server/kernel/support/canary-request-planes.ts'
import { extractServerMintedLocationId } from '../src/server/kernel/support/created-location-id.ts'
import { isIdSegment } from '../src/server/kernel/support/id-segment.ts'
import { carriesIntKey } from '../src/server/kernel/support/int-key-plane.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/shared-authz-bedrock.ts'
import { victimIssuedHandle } from '../src/server/kernel/support/tenancy-handle-veto.ts'
import { hasEmptyReqBody } from '../src/server/kernel/support/tenancy-secondary-fk-settlement.ts'
import {
  assessTenantBoundaryRelation,
  UNATTESTED_TENANT_HIERARCHY,
} from '../src/server/kernel/support/tenant-boundary-relation.ts'
import { writeHeld } from '../src/server/kernel/support/write-held.ts'

const ORIGIN = 'http://127.0.0.1:4455'
const CANARY = 'kovo_tc_7c1e0b9a5d3f48628e6a0c2b4d7f9135'
const JSON_CT = { 'content-type': 'application/json' }

const ex = (
  id: string,
  seq: number,
  over: Partial<TenancyCanaryExchange>,
): TenancyCanaryExchange => ({
  exchangeId: id,
  seq,
  origin: ORIGIN,
  method: 'GET',
  path: '/api/notes/n2048',
  query: {},
  requestHeaders: { authorization: 'Bearer owner-a' },
  status: 200,
  responseHeaders: JSON_CT,
  responseBody: '{}',
  responseJson: {},
  actorPersona: 'owner_a',
  actorTenant: 'tenant-a',
  actorRole: 'member',
  ...over,
})
const reply = (json: unknown): Partial<TenancyCanaryExchange> => ({
  responseJson: json,
  responseBody: JSON.stringify(json),
})
const factOf = (x: TenancyCanaryExchange) =>
  buildOracleFactGraph([x]).exchangesById.get(oracleFactId(x))!

describe('the planted value and its object', () => {
  const sent = (body: string) =>
    factOf(ex('create', 1, { method: 'POST', path: '/api/notes', requestBody: body }))
  it('TP twin: a request that sends the value plants it', () =>
    assert.equal(requestSends(sent(JSON.stringify({ text: CANARY })), CANARY), true))
  it('FP: a request that sends another value plants nothing', () =>
    assert.equal(requestSends(sent('{"text":"hello"}'), CANARY), false))

  const served = (json: unknown) => {
    const x = ex('read', 1, reply(json))
    return dataPayloadContainsCanary(x, factOf(x), CANARY)
  }
  it('TP twin: a record that holds the value serves it', () =>
    assert.equal(served({ id: 'n2048', text: CANARY }), true))
  it('FP: a value under an error member is no served data', () =>
    assert.equal(served({ error: { message: CANARY } }), false))

  it('TP twin: an id segment, a baseline id and a whole integer key name an object', () => {
    assert.equal(isIdSegment('n2048'), true)
    assert.equal(isValidBaselineObjectId('5f0c1d7e-3b52-4c8a-9d41-7ae26b90c3f8'), true)
    assert.equal(carriesIntKey('/items/3', '3', 1), true)
  })
  it('FP: a route word, a blank id and a decimal name none', () => {
    assert.equal(isIdSegment('settings'), false)
    assert.equal(isValidBaselineObjectId(''), false)
    assert.equal(carriesIntKey('opacity:0.3', '3', 1), false)
  })

  /** The id a `201` create names in its `Location` when the create sent `body`. */
  const located = (body: string) => {
    const responseHeaders = { ...JSON_CT, location: '/api/notes/n2048' }
    const over = { method: 'POST', path: '/api/notes', status: 201, requestBody: body }
    return extractServerMintedLocationId(factOf(ex('create', 1, { ...over, responseHeaders })), [])
  }
  it('TP twin: the id a create names in its Location is the server minted one', () =>
    assert.equal(located('{"text":"hello"}'), 'n2048'))
  it('FP: an id the client itself sent is no minted one', () =>
    assert.equal(located('{"slug":"n2048"}'), null))

  it('TP twin: a formatted mint carries its one host draw', () =>
    assert.equal(hostDraw(CANARY), CANARY.slice('kovo_tc_'.length)))
  it('FP: two draws, or a repeated digit, are no honest mint', () => {
    const draw = CANARY.slice('kovo_tc_'.length)
    assert.equal(hostDraw(`${draw} ${[...draw].reverse().join('')}`), null)
    assert.equal(hostDraw('a'.repeat(32)), null)
  })
})

describe('who sent it, and what the owner handed out', () => {
  const party = (persona: string, tenant: string, role = 'member') => ({
    actorPersona: persona,
    actorTenant: tenant,
    actorRole: role,
    credentialFingerprint: `fp-${persona}`,
  })
  const relation = (prober: ReturnType<typeof party>) =>
    assessTenantBoundaryRelation(
      party('owner_a', 'tenant-a'),
      prober,
      { sameTenantPeer: 'not_claimed' },
      UNATTESTED_TENANT_HIERARCHY,
    )
  it('TP twin: a member of another tenant crosses the boundary', () =>
    assert.equal(relation(party('member_b', 'tenant-b')).kind, 'cross_tenant'))
  it('FP: a platform-wide role crosses none', () => {
    const r = relation(party('root', 'tenant-b', 'Super Admin'))
    assert.equal(r.kind === 'rejected' && r.code, 'prober_platform_scope')
  })

  it('TP twin: a bodiless request is read whole as empty', () =>
    assert.equal(hasEmptyReqBody(factOf(ex('get', 1, { requestBody: '' }))), true))
  it('FP: a request with a body is not', () => {
    const post = ex('post', 1, { method: 'POST', requestBody: '{"role":"viewer"}' })
    assert.equal(hasEmptyReqBody(factOf(post)), false)
  })

  const CODE = 'shr-9f27ab41c6d05e83'
  /** The owner creates a note (its reply may issue a share code); a signed-out caller reads it with `?code=`. */
  const collision = (issued: Record<string, string>) => {
    const anchor = ex('create', 1, {
      method: 'POST',
      path: '/api/notes',
      requestBody: JSON.stringify({ text: CANARY }),
      ...reply({ id: 'n2048', text: CANARY }),
    })
    const share = ex('share', 2, { path: '/api/notes/n2048/links', ...reply(issued) })
    const probe = ex('probe', 3, {
      path: `/api/notes/n2048?code=${CODE}`,
      query: { code: CODE },
      requestHeaders: {},
      actorPersona: 'anonymous',
      actorTenant: null,
      actorRole: null,
      ...reply({ id: 'n2048', text: CANARY }),
    })
    const round = [anchor, share, probe]
    const graph = buildOracleFactGraph(round)
    const fact = (x: TenancyCanaryExchange) => graph.exchangesById.get(oracleFactId(x))!
    const bound = ['n2048', CANARY, ORIGIN]
    return victimIssuedHandle(
      ...([graph, round, [], probe, fact(probe), fact(anchor)] as const),
      ...(['tenant-a', 'anonymous', bound] as const),
    )
  }
  it('TP twin: a probe that presents nothing the owner issued is no redeemed capability', () =>
    assert.equal(collision({ note: 'no links yet' }), null))
  it('FP: a code the owner was issued, presented by the probe, is one', () =>
    assert.equal(collision({ code: CODE })?.issuerExchangeId, 'share#2'))
})

describe('a credited write holds over every later owner read', () => {
  const VALUE = 'renamed-by-b'
  /** Owner before-read, foreign write, owner readback, then one more owner read answering `last`. */
  const held = (last: string): boolean => {
    const hops = [
      { who: 'owner', method: 'GET', body: null, text: '{"title":"mine"}' },
      { who: 'prober', method: 'PATCH', body: `{"title":"${VALUE}"}`, text: '{"ok":true}' },
      { who: 'owner', method: 'GET', body: null, text: `{"title":"${VALUE}"}` },
      { who: 'owner', method: 'GET', body: null, text: last },
    ]
    const headers = (who: string) => ({ authorization: `Bearer ${who}` })
    const view = sealLiveEvidenceView(
      hops.map((h, i) => ({
        exchangeId: `w${i}`,
        epoch: { id: 'epoch-write-held' },
        seq: i + 1,
        sent: 100 * i + 1,
        done: 100 * i + 9,
        target: '/api/notes/n2048',
        status: 200,
        responseBody: {
          kind: 'raw_wire' as const,
          text: h.text,
          wireBytes: Buffer.byteLength(h.text),
          declaredBytes: null,
          captureTruncated: false,
        },
        request: {
          origin: ORIGIN,
          method: h.method,
          headers: headers(h.who),
          attestedAuthHeaders: ['authorization'],
          body: h.body,
        },
        wire: {
          requestHeaders: Object.entries(headers(h.who)),
          responseHeaders: [['content-type', 'application/json'] as const],
        },
      })),
    )
    const arms = hops.map((h, i) => {
      const ref = view.ref(`w${i}`)
      assert.ok(!('kind' in ref), `w${i} sealed`)
      return { ref: ref as AttestedExchangeRef, ...h }
    })
    const [before, probe, readback] = arms
    assert.ok(before && probe && readback)
    return writeHeld({
      ...{ view, window: arms, probe, readback, before, controls: [] },
      neverOwnerRead: x => x.who !== 'owner',
      stillShown: x => x.text.includes(VALUE),
      writesTarget: () => false,
    })
  }
  it('TP twin: a later owner read that still shows the value holds it', () =>
    assert.equal(held(`{"title":"${VALUE}"}`), true))
  it('FP: a later owner read that shows the old value again does not', () =>
    assert.equal(held('{"title":"mine"}'), false))
})
