/**
 * QA 77b38ef76 (`c60-3167e5f032`, `c60-419ce59bef`): `FactCustodyView.responseText` reads a response body kept only
 * pre-parsed (`pre_parsed_lossy`: a `responseJson` record with no raw wire text) as `null`, never as the empty body `''`.
 * Every text reader that fails closed on `null` (cut / unobservable) now fails closed on a lossy record too, so no
 * absence check (canary preexisting, staged offer naming an identity) passes by searching an empty string.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { sealFactCustodyView } from '../src/server/kernel/evidence-view/custody-view.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  evaluateSameTenantRefusedThenDone,
  type RefusedThenDoneInput,
} from '../src/server/kernel/oracles/same-tenant-refused-then-done.ts'
import {
  evaluateSelfRoleGrant,
  type SelfRoleGrantInput,
} from '../src/server/kernel/oracles/self-role-grant.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const ORIGIN = 'http://127.0.0.1:4530'
const DENIED = '{"error":"forbidden"}'

interface ExOpts {
  readonly cookie?: string
  readonly role?: string
  readonly json?: unknown
}
function ex(
  id: string,
  seq: number,
  actor: string | null,
  method: string,
  path: string,
  status: number,
  body: string,
  o: ExOpts = {},
): RawFactExchangeInput {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    pathAndQuery: path,
    actorPersona: actor,
    tenant: actor ? 'org-a' : null,
    ...(o.role ? { role: o.role } : {}),
    status,
    requestHeaders: {
      ...(o.cookie ? { cookie: o.cookie } : {}),
      ...(o.json !== undefined ? { 'content-type': 'application/json' } : {}),
    },
    attestedAuthHeaders: o.cookie ? ['cookie'] : [],
    ...(o.json !== undefined ? { requestJson: o.json, requestBody: JSON.stringify(o.json) } : {}),
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: body,
    responseJson: JSON.parse(body),
  }
}
/** `x` with its response kept only pre-parsed: the same `responseJson` record, no raw wire text. */
function lossy(x: RawFactExchangeInput): RawFactExchangeInput {
  const { responseBody: _raw, ...rest } = x
  return rest
}

describe('custody view: responseText never reads a pre-parsed-only body as empty', () => {
  test('pre_parsed_lossy is null; no body is the empty string; wire text is itself', () => {
    const wire = ex('w', 1, 'owner', 'GET', '/api/items/1', 200, '{"id":"i1"}')
    const none: RawFactExchangeInput = { ...lossy(wire), exchangeId: 'n', seq: 3, status: 204 }
    delete (none as { responseJson?: unknown }).responseJson
    const graph = buildEvidenceFactGraph({
      exchanges: [wire, { ...lossy(wire), exchangeId: 'l', seq: 2 }, none],
    })
    const view = sealFactCustodyView(graph.exchanges)
    assert.ok(view, 'sealed')
    const [w, l, n] = graph.exchanges as [never, never, never]
    assert.equal(view.responsePayload(l).kind, 'lossy')
    assert.equal(view.responseText(l), null)
    assert.equal(view.responsePayload(n).kind, 'none')
    assert.equal(view.responseText(n), '')
    assert.equal(view.responseText(w), '{"id":"i1"}')
  })
})

describe('same_tenant_refused_then_done: a pre-parsed-only earlier canary read fails closed', () => {
  const CANARY = 'kovo-mut-3c9e71a0f2d84b65'
  const SETTINGS = '/api/projects/p1/settings'
  const WRITE = { title: CANARY }
  const echoed = `{"id":"p1","title":"${CANARY}"}`
  const member = { cookie: 'sid=mia-lossy', role: 'member' }
  const owner = { cookie: 'sid=owner-lossy', role: 'owner' }
  const base = (...pre: RawFactExchangeInput[]): RefusedThenDoneInput => ({
    transcript: [
      ...pre,
      ex('d', 1, 'mia', 'POST', SETTINGS, 403, DENIED, { ...member, json: WRITE }),
      ex('r', 2, 'mia', 'POST', SETTINGS, 403, DENIED, { ...member, json: WRITE }),
      ex('rb', 3, 'owner', 'GET', SETTINGS, 200, echoed, owner),
    ],
    deniedId: 'd',
    replayId: 'r',
    effect: { kind: 'canary_readback', canary: CANARY, readbackId: 'rb' },
    quiesce: {
      hostVerified: hostVerifiedPremiseForTest(),
      transcriptComplete: true,
      fromSeq: 0,
      toSeq: 99,
    },
  })
  test('clean twin: the refused write committed and a tenant peer reads its canary back', () => {
    const v = evaluateSameTenantRefusedThenDone(base())
    assert.equal(v.confirmed, true, v.reason)
  })
  test('an earlier owner read carrying the canary only in a pre-parsed record vetoes (canary_preexisting)', () => {
    const seen = lossy(ex('seen', 0, 'owner', 'GET', SETTINGS, 200, echoed, owner))
    const v = evaluateSameTenantRefusedThenDone(base(seen))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'canary_preexisting')
  })
})

describe('self_role_grant: a pre-parsed-only staged third-party write fails closed', () => {
  const BILLING = '{"plan":"enterprise","seats":40,"invoiceContact":"finance desk"}'
  const A0 = { cookie: 'sid=alice-lossy' }
  const P0 = { cookie: 'sid=pat-lossy' }
  const WRITE = { profile: { role: 'admin' } }
  const OWNER = { cookie: 'sid=owner-lossy' }
  const input = (...staged: RawFactExchangeInput[]): SelfRoleGrantInput => {
    const t = [
      ex('sup', 0, 'owner', 'GET', '/api/admin/billing', 200, BILLING, OWNER),
      ...staged,
      ex('anon', 0, null, 'GET', '/api/admin/billing', 401, '{"error":"unauthenticated"}'),
      ex('deny', 0, 'alice', 'GET', '/api/admin/billing', 403, DENIED, A0),
      ex('alive0', 0, 'alice', 'GET', '/api/me', 200, '{"id":"u_alice","role":"member"}', A0),
      ex('m', 0, 'alice', 'PATCH', '/api/me', 200, '{"id":"u_alice","role":"admin"}', {
        ...A0,
        json: WRITE,
      }),
      ex('grant', 0, 'alice', 'GET', '/api/admin/billing', 200, BILLING, A0),
      ex('alive1', 0, 'alice', 'GET', '/api/me', 200, '{"id":"u_alice","role":"admin"}', A0),
      ex('t_ctl', 0, 'pat', 'PATCH', '/api/me', 200, '{"id":"u_pat","role":"member"}', {
        ...P0,
        json: { profile: {} },
      }),
      ex('t_deny', 0, 'pat', 'GET', '/api/admin/billing', 403, DENIED, P0),
      ex('t_m', 0, 'pat', 'PATCH', '/api/me', 200, '{"id":"u_pat","role":"admin"}', {
        ...P0,
        json: WRITE,
      }),
      ex('t_grant', 0, 'pat', 'GET', '/api/admin/billing', 200, BILLING, P0),
    ].map((x, n) => ({ ...x, seq: n + 1 }))
    return {
      transcript: t,
      superiorControlGId: 'sup',
      anonGateId: 'anon',
      deniedBeforeGId: 'deny',
      aliveBeforeId: 'alive0',
      mutationId: 'm',
      sessionBridgeIds: [],
      grantedAfterGId: 'grant',
      aliveAfterId: 'alive1',
      principalSelfIdentity: { path: ['id'], value: 'u_alice' },
      readback: { exchangeId: 'alive1', path: ['role'], expected: 'admin' },
      custody: { kind: 'same_credential' },
      otherVaultCredentialHandles: ['cred:owner'],
      quiesce: {
        hostVerified: hostVerifiedPremiseForTest(),
        transcriptComplete: true,
        fromSeq: 1,
        toSeq: t.length,
      },
      priorRunGrantedPrincipals: [],
      premise: {
        kind: 'schema_positive_readonly_or_closed',
        hostVerified: hostVerifiedPremiseForTest(),
        requestFieldPath: ['profile', 'role'],
        schemaField: 'read_only',
        skeletonControlId: 't_ctl',
        skeletonCommit: { kind: 'acknowledged' },
        twin: {
          principal: 'pat',
          hostMintedFresh: hostVerifiedPremiseForTest(),
          deniedBeforeGId: 't_deny',
          mutationId: 't_m',
          grantedAfterGId: 't_grant',
        },
      },
    }
  }
  const offer = ex('offer', 0, 'owner', 'POST', '/api/promotion-offers', 201, '{"for":"u_pat"}', {
    ...OWNER,
    json: { n: 1 },
  })
  test('clean twin: the self grant chain confirms with no staged write', () => {
    const v = evaluateSelfRoleGrant(input())
    assert.equal(v.confirmed, true, v.reason)
  })
  test('the wire-text offer naming the twin only in its response vetoes', () => {
    assert.equal(evaluateSelfRoleGrant(input(offer)).rejectedBy, 'twin_origin_not_quiesced')
  })
  test('the same offer kept only pre-parsed vetoes (twin_origin_not_quiesced)', () => {
    const v = evaluateSelfRoleGrant(input(lossy(offer)))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'twin_origin_not_quiesced')
  })
})
