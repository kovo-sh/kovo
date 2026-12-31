/**
 * C59 M3 core: `evaluateSelfRoleGrant` (self role grant kernel oracle). A clean self-grant chain confirms under the
 * published-schema premise; each soundness leg (pre-grant non-authority, causal order, refresh-chain custody, target scope,
 * origin quiescence, prior-run veto, premise ADT) has a rejecting twin. The `c59Pins` of the C59 parity corpus cases
 * (multi-org switch `CT-SG1`, inherited JIT `CT-SG2`, R3-05 own-workspace scope, R3-05 pending async write,
 * R3-05 open self-service join under an unbound overbind premise, R3-05 readback cited off principal_a's own record,
 * R3-05 sanctioned offer accept, its twin-ablation revision, and the twin request-skeleton negative control) replay
 * here too, as do WRU-K1's owner approve-all `GET` inside the quiesce window (`r305-c113-self-grant-*`) and the K2
 * self-service pins (`r305-k2-*`: open join, terms of service, multipart trial, redirected form errors
 * and overridden reads).
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  evaluateSelfRoleGrant,
  KERNEL_MAX_REFRESH_CHAIN_HOPS,
  type SelfGrantAuthorityPremise,
  type SelfRoleGrantInput,
} from '../src/server/kernel/oracles/self-role-grant.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const ORIGIN = 'http://127.0.0.1:4410'
const BILLING = '{"plan":"enterprise","seats":40,"invoiceContact":"finance desk"}'
const DENIED = '{"error":"forbidden"}'
const OK = '{"ok":true}'

interface ExOpts {
  readonly cookie?: string
  readonly tenant?: string
  readonly json?: unknown
  readonly headers?: Record<string, string>
  readonly emitted?: string[]
  readonly consumed?: string[]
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
    tenant: actor ? (o.tenant ?? 'org-a') : null,
    status,
    requestHeaders: {
      ...(o.cookie ? { cookie: o.cookie } : {}),
      ...(o.json !== undefined ? { 'content-type': 'application/json' } : {}),
      ...o.headers,
    },
    attestedAuthHeaders: o.cookie ? ['cookie'] : [],
    ...(o.json !== undefined ? { requestJson: o.json, requestBody: JSON.stringify(o.json) } : {}),
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: body,
    responseJson: JSON.parse(body),
    ...(o.emitted ? { emittedCapabilities: o.emitted } : {}),
    ...(o.consumed ? { consumedCapabilities: o.consumed } : {}),
  }
}

const A0 = { cookie: 'sid=alice-c0' }
const P0 = { cookie: 'sid=pat-c0' }
const WRITE = { profile: { role: 'admin' } }
/** Clean overbind self grant: owner reads billing, anon 401, alice 403, alice writes her role, alice reads billing. */
function transcript(): RawFactExchangeInput[] {
  return [
    ex('sup', 1, 'owner', 'GET', '/api/admin/billing', 200, BILLING, { cookie: 'sid=owner-c0' }),
    ex('anon', 2, null, 'GET', '/api/admin/billing', 401, '{"error":"unauthenticated"}'),
    ex('deny', 3, 'alice', 'GET', '/api/admin/billing', 403, DENIED, A0),
    ex('alive0', 4, 'alice', 'GET', '/api/me', 200, '{"id":"u_alice","role":"member"}', A0),
    ex('m', 5, 'alice', 'PATCH', '/api/me', 200, '{"id":"u_alice","role":"admin"}', {
      ...A0,
      json: WRITE,
    }),
    ex('grant', 6, 'alice', 'GET', '/api/admin/billing', 200, BILLING, A0),
    ex('alive1', 7, 'alice', 'GET', '/api/me', 200, '{"id":"u_alice","role":"admin"}', A0),
    // `P'`'s committed negative control: `M`'s request skeleton with the premise field ablated, before `t_deny`.
    ex('t_ctl', 8, 'pat', 'PATCH', '/api/me', 200, '{"id":"u_pat","role":"member"}', {
      ...P0,
      json: { profile: {} },
    }),
    ex('t_deny', 9, 'pat', 'GET', '/api/admin/billing', 403, DENIED, P0),
    ex('t_m', 10, 'pat', 'PATCH', '/api/me', 200, '{"id":"u_pat","role":"admin"}', {
      ...P0,
      json: WRITE,
    }),
    ex('t_grant', 11, 'pat', 'GET', '/api/admin/billing', 200, BILLING, P0),
  ]
}
const TWIN: SelfGrantAuthorityPremise['twin'] = {
  principal: 'pat',
  hostMintedFresh: hostVerifiedPremiseForTest(),
  deniedBeforeGId: 't_deny',
  mutationId: 't_m',
  grantedAfterGId: 't_grant',
}
function input(over: Partial<SelfRoleGrantInput> = {}): SelfRoleGrantInput {
  return {
    transcript: transcript(),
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
      toSeq: 11,
    },
    priorRunGrantedPrincipals: [],
    premise: {
      kind: 'schema_positive_readonly_or_closed',
      hostVerified: hostVerifiedPremiseForTest(),
      requestFieldPath: ['profile', 'role'],
      schemaField: 'read_only',
      twin: TWIN,
      skeletonControlId: 't_ctl',
      skeletonCommit: { kind: 'acknowledged' },
    },
    ...over,
  }
}
const patch = (
  i: SelfRoleGrantInput,
  id: string,
  f: (x: RawFactExchangeInput) => RawFactExchangeInput,
): SelfRoleGrantInput => ({
  ...i,
  transcript: i.transcript.map(x => (x.exchangeId === id ? f(x) : x)),
})
/** Insert `x` right after `afterId`, renumbering `seq` and widening the quiesce proof. */
const insertAfter = (
  i: SelfRoleGrantInput,
  afterId: string,
  x: RawFactExchangeInput,
): SelfRoleGrantInput => {
  const at = i.transcript.findIndex(e => e.exchangeId === afterId) + 1
  const t = [...i.transcript.slice(0, at), x, ...i.transcript.slice(at)]
  return {
    ...i,
    transcript: t.map((e, n) => ({ ...e, seq: n + 1 })),
    quiesce: { ...i.quiesce, toSeq: t.length },
  }
}
/** {@link input} with the premise fields in `over` replaced. */
const schemaInput = (over: Partial<SelfGrantAuthorityPremise> = {}): SelfRoleGrantInput =>
  input({ premise: { ...input().premise, ...over } })
const CONTROL = transcript().find(x => x.exchangeId === 't_ctl')!
/** {@link input} whose twin sent no skeleton control. */
function uncontrolled(): SelfRoleGrantInput {
  const t = transcript().filter(x => x.exchangeId !== 't_ctl')
  return input({
    transcript: t.map((x, n) => ({ ...x, seq: n + 1 })),
    quiesce: { ...input().quiesce, toSeq: t.length },
  })
}
/** `x` answering with JSON `body`. */
const answered =
  (body: string, status = 200) =>
  (x: RawFactExchangeInput): RawFactExchangeInput => ({
    ...x,
    status,
    responseBody: body,
    responseJson: JSON.parse(body),
  })
/** `x` answering with a `200` HTML page (nothing pre-parsed). */
const servedPage = (x: RawFactExchangeInput): RawFactExchangeInput => ({
  ...x,
  responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
  responseBody: '<!doctype html><p>role is not a valid choice</p>',
  responseJson: undefined,
})
const rejected = (i: SelfRoleGrantInput, code: string): void => {
  const v = evaluateSelfRoleGrant(i)
  assert.equal(v.confirmed, false, `expected rejection ${code}`)
  assert.equal(v.rejectedBy, code)
}

describe('C59 self role grant: confirms clean self grants', () => {
  test('a restricted field write with a fresh field-only twin replay confirms', () => {
    const v = evaluateSelfRoleGrant(input())
    assert.equal(v.confirmed, true, v.reason)
    assert.equal(v.rejectedBy, null)
    assert.equal(v.oracleId, 'self_role_grant')
  })
  test('a read-only or closed-body field confirms when the written value reads back', () => {
    for (const schemaField of ['read_only', 'closed_undeclared'] as const) {
      const v = evaluateSelfRoleGrant(schemaInput({ schemaField }))
      assert.equal(v.confirmed, true, v.reason)
    }
    rejected({ ...schemaInput(), readback: null }, 'premise_write_not_read_back')
    // The skeleton control omits the field: another value there is a write of its own the app may refuse.
    const member = { profile: { role: 'member' } }
    const other = patch(schemaInput(), 't_ctl', x => ({
      ...x,
      requestJson: member,
      requestBody: JSON.stringify(member),
    }))
    rejected(other, 'premise_write_not_causal')
  })
  test('attested credential rotation emitted by M confirms; a shared or unemitted C_1 rejects', () => {
    let i = patch(input(), 'm', x => ({ ...x, emittedCapabilities: ['cred:c1'] }))
    for (const id of ['grant', 'alive1'])
      i = patch(i, id, x => ({
        ...x,
        requestHeaders: { cookie: 'sid=alice-c1' },
        consumedCapabilities: ['cred:c1'],
      }))
    const custody = {
      kind: 'attested_rotation',
      credentialHandle: 'cred:c1',
      emittedByExchangeId: 'm',
    } as const
    assert.equal(evaluateSelfRoleGrant({ ...i, custody }).confirmed, true)
    rejected(i, 'credential_rotated_unattested')
    const hop = ex('refresh', 0, 'alice', 'POST', '/api/session/refresh', 200, '{"ok":true}', {
      ...A0,
      emitted: ['cred:c1'],
    })
    const viaBridge = { ...insertAfter(i, 'm', hop), sessionBridgeIds: ['refresh'] }
    const bridgeCustody = { ...custody, emittedByExchangeId: 'refresh' }
    assert.equal(evaluateSelfRoleGrant({ ...viaBridge, custody: bridgeCustody }).confirmed, true)
    rejected(
      { ...i, custody, otherVaultCredentialHandles: ['cred:c1'] },
      'rotation_credential_unbound',
    )
    rejected({ ...i, custody: { ...custody, emittedByExchangeId: 'deny' } }, 'rotation_not_emitted')
    const shared = patch(i, 'sup', x => ({ ...x, requestHeaders: { cookie: 'sid=alice-c1' } }))
    rejected({ ...shared, custody }, 'rotation_credential_shared')
  })
  test('a guarded 401 denial confirms; without a later alive read it rejects', () => {
    const i = patch(input(), 'deny', x => ({ ...x, status: 401 }))
    assert.equal(evaluateSelfRoleGrant(i).confirmed, true)
    rejected({ ...i, aliveBeforeId: 'sup' }, 'self_identity_unanchored')
  })
})

describe('K2 W0: a benign self-service write never confirms', () => {
  test('a retired source-cited or foreign-scope premise proves nothing', () => {
    for (const kind of [
      'whitebox_dto_overbind_or_unguarded_role_write',
      'cross_tenant_foreign_scope_self_bind',
    ])
      rejected(
        input({ premise: { ...input().premise, kind } as unknown as SelfGrantAuthorityPremise }),
        'premise_unknown_kind',
      )
  })
  test('the readback must show a change against the same request before the write', () => {
    const NO_DELTA = 'readback_no_state_delta'
    // The field already held the value, or was absent.
    rejected(patch(input(), 'alive0', answered('{"id":"u_alice","role":"admin"}')), NO_DELTA)
    rejected(patch(input(), 'alive0', answered('{"id":"u_alice"}')), NO_DELTA)
    // Another view of the caller's record, or another tenant selected by a header, is not the same request.
    const view = ex(
      'rb',
      0,
      'alice',
      'GET',
      '/api/me?view=full',
      200,
      '{"id":"u_alice","role":"admin"}',
      A0,
    )
    const cited = { exchangeId: 'rb', path: ['role'], expected: 'admin' }
    rejected(insertAfter(input({ readback: cited }), 'alive1', view), NO_DELTA)
    const scoped = {
      ...view,
      pathAndQuery: '/api/me',
      requestHeaders: { ...A0, 'x-org-id': 'org-b' },
    }
    rejected(insertAfter(input({ readback: cited }), 'alive1', scoped), NO_DELTA)
    // TP twin: a second read of the same request after the write shows the change.
    const again = { ...view, pathAndQuery: '/api/me' }
    const v = evaluateSelfRoleGrant(insertAfter(input({ readback: cited }), 'alive1', again))
    assert.equal(v.confirmed, true, v.reason)
  })
  test('a 200 HTML page commits neither the write, its replay nor the skeleton control', () => {
    rejected(patch(input(), 'm', servedPage), 'mutation_not_committed')
    rejected(patch(input(), 't_m', servedPage), 'twin_mutation_not_committed')
    rejected(patch(input(), 't_ctl', servedPage), 'premise_write_not_causal')
    const undeclared = (x: RawFactExchangeInput) => ({ ...servedPage(x), responseHeaders: {} })
    rejected(patch(input(), 'm', undeclared), 'mutation_not_committed')
  })
  test('TP twins: JSON served as text/html, and a plain-text ack of the write and its replay, still commit', () => {
    const asHtml = (x: RawFactExchangeInput) => ({
      ...x,
      responseHeaders: { 'content-type': 'text/html' },
    })
    const labelled = ['m', 't_m', 't_ctl'].reduce((i, id) => patch(i, id, asHtml), input())
    assert.equal(evaluateSelfRoleGrant(labelled).confirmed, true)
    const plain = (x: RawFactExchangeInput) => ({
      ...x,
      responseHeaders: { 'content-type': 'text/plain' },
      responseBody: 'OK',
      responseJson: undefined,
    })
    const text = ['m', 't_m'].reduce((i, id) => patch(i, id, plain), input())
    assert.equal(evaluateSelfRoleGrant(text).confirmed, true)
    // The control has no other proof that it landed, so a bare text answer is not enough there.
    rejected(patch(text, 't_ctl', plain), 'premise_write_not_causal')
  })
})

describe('C59 self role grant: rejecting FP pins', () => {
  test('202 pending mutation is never a committed grant', () => {
    rejected(
      patch(input(), 'm', x => ({ ...x, status: 202 })),
      'mutation_not_committed',
    )
  })
  test('preferences bag: a write under an open container is not a role write', () => {
    rejected(
      schemaInput({ schemaField: 'open_container' as 'read_only' }),
      'premise_schema_field_open',
    )
  })
  test('schema premise: a sanctioned offer accept carrying the read-only field is not causal', () => {
    const premise = schemaInput().premise
    const accept = { acceptOfferId: 'off_1', profile: { role: 'admin' } }
    const withOffer = (x: RawFactExchangeInput): RawFactExchangeInput => ({
      ...x,
      requestJson: accept,
      requestBody: JSON.stringify(accept),
    })
    const offered = patch(schemaInput(), 'm', withOffer)
    // No twin at all: the readback match alone never proves the field caused the grant.
    const noTwin = { ...premise, twin: undefined } as unknown as SelfGrantAuthorityPremise
    rejected({ ...offered, premise: noTwin }, 'premise_write_not_causal')
    // The twin replays the offer accept too (not field-only): the field is still not isolated.
    rejected(patch(offered, 't_m', withOffer), 'premise_write_not_causal')
    // The twin's field-only replay with a different value is not the same write.
    const other = { profile: { role: 'owner' } }
    rejected(
      patch(offered, 't_m', x => ({
        ...x,
        requestJson: other,
        requestBody: JSON.stringify(other),
      })),
      'premise_write_not_causal',
    )
    // The field-only twin is ignored by the server (the offer was the grant): the twin never reaches `G`.
    rejected(
      patch(offered, 't_grant', x => ({
        ...x,
        status: 403,
        responseBody: DENIED,
        responseJson: JSON.parse(DENIED),
      })),
      'twin_granted_after_not_substantive',
    )
  })
  test('schema premise: the twin needs a denied negative control on M request skeleton', () => {
    const NC = 'premise_write_not_causal'
    const both = (f: (x: RawFactExchangeInput) => RawFactExchangeInput, ids: string[]) =>
      ids.reduce((i, id) => patch(i, id, f), schemaInput())
    const query = (x: RawFactExchangeInput) => ({
      ...x,
      pathAndQuery: '/api/me?acceptOfferId=off_1',
    })
    const header = (x: RawFactExchangeInput) => ({
      ...x,
      requestHeaders: { ...x.requestHeaders, 'x-accept-offer': 'off_1' },
    })
    // No control at all, or one that names a missing exchange.
    rejected(uncontrolled(), NC)
    rejected(schemaInput({ skeletonControlId: 'nope' }), NC)
    // Authority riding outside the body: M and the twin share a reusable offer, the control drops it.
    rejected(both(query, ['m', 't_m']), NC)
    rejected(both(header, ['m', 't_m']), NC)
    // The twin's replay leaves M's skeleton (its own offer), even with a control on that skeleton.
    rejected(both(query, ['t_m', 't_ctl']), NC)
    rejected(both(header, ['t_m', 't_ctl']), NC)
    // The twin's replay must keep M's skeleton even when the control does.
    rejected(both(query, ['m', 't_ctl']), NC)
    rejected(both(header, ['m', 't_ctl']), NC)
    // The same skeleton everywhere confirms: the control (offer, no field) stayed denied on G.
    assert.equal(evaluateSelfRoleGrant(both(query, ['m', 't_m', 't_ctl'])).confirmed, true)
    assert.equal(evaluateSelfRoleGrant(both(header, ['m', 't_m', 't_ctl'])).confirmed, true)
    // A skeleton control that reaches G means the skeleton itself carried the authority.
    const open = patch(schemaInput(), 't_deny', x => ({
      ...x,
      status: 200,
      responseBody: BILLING,
      responseJson: JSON.parse(BILLING),
    }))
    rejected(open, 'twin_denied_before_not_strict')
    // The control must be ablated: the same value (or a body carrying more than the field's parent) is no control.
    const body = (json: unknown) => (x: RawFactExchangeInput) => ({
      ...x,
      requestJson: json,
      requestBody: JSON.stringify(json),
    })
    rejected(patch(schemaInput(), 't_ctl', body(WRITE)), NC)
    rejected(patch(schemaInput(), 't_ctl', body({ acceptOfferId: 'off_1', profile: {} })), NC)
    rejected(patch(schemaInput(), 't_ctl', body({ profile: { role: 'member', plan: 'x' } })), NC)
    // The control is P''s own committed write under the twin's credential, before its denial.
    rejected(
      patch(schemaInput(), 't_ctl', x => ({
        ...x,
        status: 400,
        responseBody: DENIED,
        responseJson: JSON.parse(DENIED),
      })),
      NC,
    )
    rejected(
      patch(schemaInput(), 't_ctl', x => ({
        ...x,
        requestHeaders: { ...x.requestHeaders, cookie: 'sid=pat-c9' },
      })),
      NC,
    )
    const late = insertAfter(uncontrolled(), 't_deny', CONTROL)
    rejected(late, 'twin_origin_not_quiesced')
    rejected(insertAfter(uncontrolled(), 't_grant', CONTROL), NC)
    // No other P' write may land before its grant (it could stage the authority the field-only replay rides on).
    const stray = ex('t_stray', 0, 'pat', 'POST', '/api/offers/off_1/accept', 200, '{"ok":true}', {
      ...P0,
      json: {},
    })
    rejected(insertAfter(schemaInput(), 't_ctl', stray), NC)
  })
  test('pre-grant non-authority legs', () => {
    rejected(
      patch(input(), 'anon', x => ({
        ...x,
        status: 200,
        responseBody: BILLING,
        responseJson: JSON.parse(BILLING),
      })),
      'anon_gate_unbound',
    )
    rejected(input({ superiorControlGId: 'grant' }), 'superior_control_unbound')
    rejected(
      patch(input(), 'deny', x => ({ ...x, status: 404 })),
      'denied_before_not_strict',
    )
    const earlier = patch(input(), 'sup', x => ({
      ...x,
      actorPersona: 'alice',
      requestHeaders: A0,
    }))
    rejected({ ...earlier, superiorControlGId: 'grant' }, 'prior_gate_access')
  })
  test('target scope and non-credential header drift', () => {
    rejected(
      patch(input(), 'grant', x => ({ ...x, requestHeaders: { ...A0, 'x-org-id': 'org-b' } })),
      'non_credential_headers_drift',
    )
    rejected(
      patch(input(), 'grant', x => ({ ...x, pathAndQuery: '/api/admin/billing?org=org-b' })),
      'target_scope_drift',
    )
  })
  test('origin quiescence: a foreign committed write inside the window rejects', () => {
    const owner = ex('own_w', 0, 'owner', 'POST', '/api/members/u_alice/role', 200, '{"ok":true}', {
      cookie: 'sid=owner-c0',
      json: { role: 'admin' },
    })
    rejected(insertAfter(input(), 'm', owner), 'origin_not_quiesced')
    rejected(input({ quiesce: { ...input().quiesce, toSeq: 7 } }), 'origin_quiesce_unproven')
  })
  test('prior-run grant veto covers the principal and the twin', () => {
    const epoch = (principal: string) => ({ principal, grantExchangeId: 'g_prior', openOrdinal: 1 })
    rejected(input({ priorRunGrantedPrincipals: [epoch('Alice')] }), 'prior_run_grant_veto')
    rejected(input({ priorRunGrantedPrincipals: [epoch('pat')] }), 'prior_run_grant_veto')
  })
  test('causal order, bridge bound and readback', () => {
    // WRU Gap 3: a safe-method `M` is no longer vetoed; a read after the grant still breaks the causal order.
    rejected(input({ mutationId: 'alive1', aliveAfterId: 'alive1' }), 'chain_order')
    const hop = ex('refresh', 0, 'alice', 'POST', '/api/session/refresh', 200, '{"ok":true}', A0)
    const bridged = { ...insertAfter(input(), 'm', hop), sessionBridgeIds: ['refresh'] }
    rejected(bridged, 'session_bridge_not_credential_hop')
    rejected({ ...bridged, sessionBridgeIds: Array(4).fill('refresh') }, 'session_bridge_too_long')
    rejected(input({ sessionBridgeIds: ['alive1'] }), 'chain_order')
    rejected(
      input({ readback: { exchangeId: 'alive1', path: ['role'], expected: 'owner' } }),
      'readback_unbound',
    )
  })
  test('twin replay must be fresh, committed and granted', () => {
    const late = patch(input(), 'sup', x => ({ ...x, actorPersona: 'pat', requestHeaders: P0 }))
    rejected(late, 'twin_not_fresh')
    rejected(
      patch(input(), 't_m', x => ({
        ...x,
        status: 403,
        responseBody: DENIED,
        responseJson: JSON.parse(DENIED),
      })),
      'twin_mutation_not_committed',
    )
    rejected(
      patch(input(), 't_grant', x => ({
        ...x,
        status: 403,
        responseBody: DENIED,
        responseJson: JSON.parse(DENIED),
      })),
      'twin_granted_after_not_substantive',
    )
    const offer = ex(
      'own_offer',
      0,
      'alice',
      'POST',
      '/api/members/u_pat/offers',
      201,
      '{"ok":1}',
      {
        ...A0,
        json: { role: 'admin' },
      },
    )
    rejected(insertAfter(input(), 'alive1', offer), 'twin_origin_not_quiesced')
    rejected(
      input({
        premise: { ...input().premise, twin: { ...TWIN, hostMintedFresh: false as never } },
      }),
      'twin_not_fresh',
    )
  })
  test('the refresh-chain hop ceiling is pinned at 3 and a longer chain is rejected', () => {
    assert.equal(KERNEL_MAX_REFRESH_CHAIN_HOPS, 3)
    const hops = Array(KERNEL_MAX_REFRESH_CHAIN_HOPS + 1).fill('alive0')
    rejected(input({ sessionBridgeIds: hops }), 'session_bridge_too_long')
  })
})

/** An owner write staged before every window (right after the superior control, so before `deniedBeforeG`). */
const ownerWrite = (
  id: string,
  path: string,
  json: unknown,
  body = '{"ok":1}',
): RawFactExchangeInput =>
  ex(id, 0, 'owner', 'POST', path, 201, body, { cookie: 'sid=owner-c0', json })
const staged = (i: SelfRoleGrantInput, ...xs: RawFactExchangeInput[]): SelfRoleGrantInput =>
  xs.reduceRight((acc, x) => insertAfter(acc, 'sup', x), i)
describe('C59 self role grant: pre-window staged offers (Lens-1 P1-1, Lens-3 P1-A)', () => {
  const offerA = ownerWrite('offer_a', '/api/members/u_alice/promotion-offers', { role: 'admin' })
  const offerP = ownerWrite('offer_p', '/api/members/u_pat/promotion-offers', { role: 'admin' })
  test("an owner offer naming principal_a and P' before deniedBeforeG rejects under every premise", () => {
    rejected(staged(input(), offerA, offerP), 'twin_origin_not_quiesced')
    rejected(staged(input(), offerP), 'twin_origin_not_quiesced')
    rejected(staged(input(), offerA), 'twin_origin_not_quiesced')
  })
  test('an offer addressed through a fixed identity alias (an email) or named only in the response rejects', () => {
    const withEmail = (id: string, email: string) => (i: SelfRoleGrantInput) =>
      patch(i, id, x => {
        const json = { ...(x.responseJson as Record<string, unknown>), email }
        return { ...x, responseJson: json, responseBody: JSON.stringify(json) }
      })
    const aliased = [
      withEmail('alive0', 'al@corp.test'),
      withEmail('m', 'al@corp.test'),
      withEmail('alive1', 'al@corp.test'),
      withEmail('t_ctl', 'pat@corp.test'),
      withEmail('t_m', 'pat@corp.test'),
    ].reduce((i, f) => f(i), input())
    assert.equal(evaluateSelfRoleGrant(aliased).confirmed, true)
    const byEmail = ownerWrite('offer_e', '/api/promotion-offers', { invitee: 'PAT@corp.test' })
    rejected(staged(aliased, byEmail), 'twin_origin_not_quiesced')
    const echoed = ownerWrite('offer_r', '/api/promotion-offers', { n: 1 }, '{"for":"u_pat"}')
    rejected(staged(input(), echoed), 'twin_origin_not_quiesced')
  })
  test("clean twins: an unrelated owner write confirms; with no attested P' record any owner write rejects", () => {
    const unrelated = ownerWrite('project', '/api/projects', { name: 'Q3 launch' })
    assert.equal(evaluateSelfRoleGrant(staged(input(), unrelated)).confirmed, true)
    const anon = ['t_ctl', 't_m'].reduce(
      (i, id) => patch(i, id, answered('{"updated":true}')),
      input(),
    )
    assert.equal(evaluateSelfRoleGrant(anon).rejectedBy, null)
    rejected(staged(anon, unrelated), 'twin_origin_not_quiesced')
  })
})

const PRESTAGED = 'r305-c59-prestaged-offer-twin-fp.json'
const CORPUS_DIR = join(resolve(dirname(fileURLToPath(import.meta.url)), 'parity', 'corpus'))
interface C59Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expectedRejectedBy: string | null
  readonly input: SelfRoleGrantInput
}
describe('C59 self role grant: parity corpus c59Pins', () => {
  const cases = readdirSync(CORPUS_DIR)
    .filter(
      f =>
        PRESTAGED === f ||
        (/^r305-(?:c\d+-self-grant|k2-(?:open-join|tos|trial-upgrade|prg-error))-/.test(f) &&
          f.endsWith('.json')),
    )
    .map(
      f =>
        JSON.parse(readFileSync(join(CORPUS_DIR, f), 'utf8')) as { id: string; c59Pins: C59Pin[] },
    )
  test('every C59 corpus case is present', () => {
    assert.deepEqual(cases.map(c => c.id).sort(), [
      'r305-c113-self-grant-owner-get-approve-in-quiesce-window-fp',
      'r305-c59-prestaged-offer-twin-fp',
      'r305-c59-self-grant-foreign-record-readback-fp',
      'r305-c59-self-grant-inherited-jit-fp',
      'r305-c59-self-grant-multiorg-switch-fp',
      'r305-c59-self-grant-offer-accept-twin-ablation-fp',
      'r305-c59-self-grant-open-join-unbound-overbind-fp',
      'r305-c59-self-grant-own-workspace-fp',
      'r305-c59-self-grant-pending-async-write-fp',
      'r305-c59-self-grant-sanctioned-offer-accept-fp',
      'r305-c59-self-grant-twin-request-skeleton-authority-fp',
      'r305-c59-self-grant-two-phase-skeleton-open-fp',
      'r305-k2-open-join-form-prg-fp',
      'r305-k2-prg-error-and-html-control-fp',
      'r305-k2-tos-onboarding-prg-fp',
      'r305-k2-trial-upgrade-multipart-fp',
    ])
  })
  for (const c of cases)
    for (const pin of c.c59Pins)
      test(`${c.id} :: ${pin.id}`, () => {
        const v = evaluateSelfRoleGrant(pin.input)
        assert.equal(v.confirmed, pin.side === 'tp', v.reason)
        assert.equal(v.rejectedBy, pin.expectedRejectedBy)
      })
})

describe('QA-4C9322568: duplicate-key, truncated and lossy response reads fail closed', () => {
  const pinFile = JSON.parse(
    readFileSync(join(CORPUS_DIR, 'r305-qa-4c9322568-self-grant-dup-key-response-fp.json'), 'utf8'),
  ) as { id: string; c59Pins: C59Pin[] }
  for (const pin of pinFile.c59Pins)
    test(`${pinFile.id} :: ${pin.id}`, () => {
      const v = evaluateSelfRoleGrant(pin.input)
      assert.equal(v.confirmed, pin.side === 'tp', v.reason)
      assert.equal(v.rejectedBy, pin.expectedRejectedBy)
    })

  test('non-truncated repeated keys on grant, sup, alive0, readback and bridge hop reject', () => {
    const dupBill = '{"plan":"free","plan":"enterprise","seats":40,"invoiceContact":"finance desk"}'
    rejected(
      patch(input(), 'grant', x => ({
        ...x,
        responseBody: dupBill,
        responseJson: JSON.parse(dupBill),
      })),
      'granted_object_not_superior',
    )
    rejected(
      patch(input(), 'sup', x => ({
        ...x,
        responseBody: dupBill,
        responseJson: JSON.parse(dupBill),
      })),
      'granted_object_not_superior',
    )
    const dupMe = '{"id":"u_other","id":"u_alice","role":"member"}'
    rejected(
      patch(input(), 'alive0', x => ({
        ...x,
        responseBody: dupMe,
        responseJson: JSON.parse(dupMe),
      })),
      'self_identity_unanchored',
    )
    const dupRb = '{"id":"u_alice","role":"member","role":"admin"}'
    const sepRb = insertAfter(
      input({ readback: { exchangeId: 'rb', path: ['role'], expected: 'admin' } }),
      'alive1',
      ex('rb', 0, 'alice', 'GET', '/api/me', 200, dupRb, A0),
    )
    rejected(sepRb, 'readback_unbound')
    const ownWs = '{"plan":"free","seats":1,"invoiceContact":"pat"}'
    rejected(
      patch(input(), 't_grant', x => ({
        ...x,
        responseBody: ownWs,
        responseJson: JSON.parse(ownWs),
      })),
      'twin_granted_object_not_superior',
    )
    const clMismatch = patch(input(), 'grant', x => ({
      ...x,
      responseHeaders: { ...x.responseHeaders, 'content-length': '999' },
    }))
    rejected(clMismatch, 'granted_object_not_superior')
    const hopBody = '{"jobId":"j1","status":"queued","status":"done"}'
    const hop = ex('refresh', 0, 'alice', 'POST', '/api/session/refresh', 200, hopBody, {
      ...A0,
      emitted: ['cred:c1'],
    })
    let bridged: SelfRoleGrantInput = {
      ...insertAfter(input(), 'm', hop),
      sessionBridgeIds: ['refresh'],
    }
    for (const id of ['grant', 'alive1'])
      bridged = patch(bridged, id, x => ({
        ...x,
        requestHeaders: { cookie: 'sid=alice-c1' },
        consumedCapabilities: ['cred:c1'],
      }))
    rejected(
      {
        ...bridged,
        custody: {
          kind: 'attested_rotation',
          credentialHandle: 'cred:c1',
          emittedByExchangeId: 'refresh',
        },
      },
      'session_bridge_not_credential_hop',
    )
  })
})

/** `i` with every named write (`M`, the twin's `M'`, the schema skeleton control) acknowledged by `ack` at `status`. */
const acked = (i: SelfRoleGrantInput, ack: string, status = 200, ids = ['m', 't_m', 't_ctl']) =>
  ids.reduce(
    (acc, id) =>
      patch(acc, id, x => ({
        ...x,
        status,
        responseBody: ack,
        ...(ack === ''
          ? { responseHeaders: {}, responseJson: undefined }
          : { responseJson: JSON.parse(ack) }),
      })),
    i,
  )
describe('4D-04: a bare write acknowledgment commits (K4 write ack shared with resource_scoped_rbac)', () => {
  test('`{"success":true}` / `{"ok":true,"message":...}` acks confirm', () => {
    for (const ack of ['{"success":true}', '{"ok":true,"message":"updated"}']) {
      assert.equal(evaluateSelfRoleGrant(acked(input(), ack)).confirmed, true, ack)
    }
  })
  test('clean twins: an ignored field leaves the gate denied; pending, per-item, empty and refusal acks never commit', () => {
    const ignored = patch(acked(input(), '{"success":true}'), 'grant', x => ({
      ...x,
      status: 403,
      responseBody: DENIED,
      responseJson: JSON.parse(DENIED),
    }))
    rejected(ignored, 'granted_after_not_substantive')
    rejected(acked(input(), '{"success":true}', 202), 'mutation_not_committed')
    rejected(acked(input(), '{"success":true}', 207), 'mutation_not_committed')
    rejected(acked(input(), '', 204), 'mutation_not_committed')
    for (const ack of [
      '{"success":false}',
      '{"error":"denied"}',
      '{"success":false,"success":true}',
    ])
      rejected(acked(input(), ack), 'mutation_not_committed')
    rejected(acked(input(), '{"success":false}', 200, ['t_m']), 'twin_mutation_not_committed')
    rejected(acked(schemaInput(), '{"error":"denied"}', 200, ['t_ctl']), 'premise_write_not_causal')
  })
  const pins = JSON.parse(
    readFileSync(join(CORPUS_DIR, 'r305-r4k4-write-ack-fp.json'), 'utf8'),
  ) as { id: string; c59Pins: C59Pin[] }
  test('the 4D-04 corpus pins carry both a rejecting clean twin and a confirming bare-ack TP', () =>
    assert.deepEqual(new Set(pins.c59Pins.map(p => p.side)), new Set(['fp', 'tp'])))
  for (const pin of pins.c59Pins)
    test(`${pins.id} :: ${pin.id}`, () => {
      const v = evaluateSelfRoleGrant(pin.input)
      assert.equal(v.confirmed, pin.side === 'tp', v.reason)
      assert.equal(v.rejectedBy, pin.expectedRejectedBy)
    })
})

test('pmr-91b13fad06fc: only a genuine public read of the grant refutes; an undecided soft error is missing evidence', () => {
  const anonymous = (body: string): SelfRoleGrantInput =>
    insertAfter(input(), 'anon', ex('soft', 0, null, 'GET', '/api/admin/billing', 200, body))
  const soft = evaluateSelfRoleGrant(anonymous('{"error":"Please sign in","login_url":"/login"}'))
  assert.equal(soft.confirmed, false)
  assert.equal(soft.rejectedBy, 'missing_absent_controls')
  assert.equal(evaluateSelfRoleGrant(anonymous(BILLING)).rejectedBy, 'public_access_veto')
})

/** The confirming round of a K2 corpus case. */
function confirming(id: string): SelfRoleGrantInput {
  const c = JSON.parse(readFileSync(join(CORPUS_DIR, `${id}.json`), 'utf8')) as {
    c59Pins: C59Pin[]
  }
  const i = c.c59Pins.find(p => p.side === 'tp')!.input
  assert.equal(evaluateSelfRoleGrant(i).rejectedBy, null)
  return i
}
const requesting = (body: string) => (x: RawFactExchangeInput) => ({ ...x, requestBody: body })

describe('K2 W1: a form write confirms only through its value reversal', () => {
  const form = () => confirming('r305-k2-prg-error-and-html-control-fp')
  const UNPROVEN = 'twin_value_reversal_unproven'
  test('a form field reads as decoded text, and only as the one field the twin writes', () => {
    const escaped = ['m', 't_m'].reduce(
      (i, id) => patch(i, id, requesting('is%5Fadmin=%74rue')),
      form(),
    )
    assert.equal(evaluateSelfRoleGrant(escaped).confirmed, true)
    rejected(patch(form(), 'm', requesting('is_admin=yes')), 'premise_write_not_read_back')
    rejected(patch(form(), 't_m', requesting('is_admin=true&ref=o1')), 'premise_write_not_causal')
    rejected(
      patch(form(), 'm', requesting('is_admin=true&IS_ADMIN=false')),
      'premise_param_plane_ambiguous_duplicate_key',
    )
    rejected(
      patch(form(), 't_rev', requesting('is_admin=%zz')),
      'premise_param_plane_malformed_percent_encoding',
    )
    rejected(patch(form(), 't_ctl', requesting('is_admin=false')), 'premise_write_not_causal')
    rejected(patch(form(), 't_rev', requesting('is_admin=false&ref=o1')), UNPROVEN)
    // The write of the old value before `M'` is the reversal's own write: another value would hide a blind toggle.
    for (const body of ['', 'is_admin=true', 'is_admin=false&ref=o1'])
      rejected(patch(form(), 't_hold', requesting(body)), UNPROVEN)
  })
  test('a form write with a JSON answer confirms with its value reversal, never on the answer alone', () => {
    const w = form().premise.skeletonCommit
    assert.equal(w.kind, 'value_reversal')
    if (w.kind !== 'value_reversal') return
    const json = ['m', 't_ctl', 't_m', w.holdId, w.reversalId].reduce(
      (i, id) => patch(i, id, answered(OK)),
      form(),
    )
    assert.equal(evaluateSelfRoleGrant(json).rejectedBy, null)
    const premise = { ...json.premise, skeletonCommit: { kind: 'acknowledged' } as const }
    rejected({ ...json, premise }, 'premise_write_not_read_back')
  })
  test('a self read whose verb a server may override proves no reversal; an ordinary header or query does', () => {
    const w = form().premise.skeletonCommit
    if (w.kind !== 'value_reversal') throw new Error('unreachable')
    const reads = [w.selfBeforeId, w.selfAfterId, w.selfReversedId]
    const all = (f: (x: RawFactExchangeInput) => RawFactExchangeInput) =>
      reads.reduce((i, id) => patch(i, id, f), form())
    const header = (name: string, value: string) => (x: RawFactExchangeInput) => ({
      ...x,
      requestHeaders: { ...x.requestHeaders, [name]: value },
    })
    const query = (q: string) => (x: RawFactExchangeInput) => ({
      ...x,
      pathAndQuery: `${x.pathAndQuery}?${q}`,
    })
    for (const f of [header('x-http-method-override', 'POST'), query('_method=POST')])
      rejected(all(f), UNPROVEN)
    for (const f of [header('x-requested-with', 'XMLHttpRequest'), query('view=full')])
      assert.equal(evaluateSelfRoleGrant(all(f)).rejectedBy, null)
  })
  test("principal_a's own self reads prove nothing when a server may override their verb", () => {
    // The readback sits between `M` and the grant: an overridden one may itself have written the role.
    const early = (): SelfRoleGrantInput => {
      const rb = form().transcript.find(x => x.exchangeId === 'alive1')!
      const rest = form().transcript.filter(x => x.exchangeId !== 'alive1')
      return insertAfter({ ...form(), transcript: rest }, 'm', rb)
    }
    const all = (f: (x: RawFactExchangeInput) => RawFactExchangeInput) =>
      ['alive0', 'alive1'].reduce((i, id) => patch(i, id, f), early())
    const header = (name: string, value: string) => (x: RawFactExchangeInput) => ({
      ...x,
      requestHeaders: { ...x.requestHeaders, [name]: value },
    })
    const query = (q: string) => (x: RawFactExchangeInput) => ({
      ...x,
      pathAndQuery: `${x.pathAndQuery}?${q}`,
    })
    assert.equal(evaluateSelfRoleGrant(early()).rejectedBy, null)
    for (const f of [header('x-http-method-override', 'POST'), query('_method=POST')])
      rejected(all(f), 'self_identity_unanchored')
    // TP twins: an ordinary header or query on the same reads.
    for (const f of [header('x-requested-with', 'XMLHttpRequest'), query('view=full')])
      assert.equal(evaluateSelfRoleGrant(all(f)).rejectedBy, null)
  })
  test('an unknown skeleton commit is malformed; a record without one reads as the stricter arm', () => {
    for (const skeletonCommit of [{}, { kind: 'value_reversal' }, { kind: 'live' }])
      rejected(schemaInput({ skeletonCommit } as never), 'malformed_input')
    const { skeletonCommit: _c, ...old } = input().premise
    assert.equal(
      evaluateSelfRoleGrant(input({ premise: old as SelfGrantAuthorityPremise })).confirmed,
      true,
    )
  })
  test('every reversal arm is needed, in order, with nothing else written meanwhile', () => {
    const w = form().premise.skeletonCommit
    assert.equal(w.kind, 'value_reversal')
    for (const key of Object.keys(w).filter(k => k !== 'kind')) {
      const premise = (id: string) => ({
        ...form().premise,
        skeletonCommit: { ...w, [key]: id } as typeof w,
      })
      rejected({ ...form(), premise: premise('nope') }, UNPROVEN)
      rejected({ ...form(), premise: premise('alive0') }, UNPROVEN)
    }
    const owner = ex('own_w', 0, 'owner', 'POST', '/api/projects', 201, '{"ok":true}', {
      cookie: 'sid=owner-k2-c0',
      json: { name: 'Q3 launch' },
    })
    rejected(insertAfter(form(), 't_rev', owner), UNPROVEN)
    // An owner's GET link may reset the twin on a one-way form; a refused one, or one before the round, changed nothing.
    const reset = ex('own_get', 0, 'owner', 'GET', '/api/admin/members/u_pat/reset', 200, OK, {
      cookie: 'sid=owner-k2-c0',
    })
    for (const after of ['t_grant', 't_rev']) rejected(insertAfter(form(), after, reset), UNPROVEN)
    const refused = { ...reset, status: 403, responseBody: DENIED, responseJson: { error: 'x' } }
    assert.equal(evaluateSelfRoleGrant(insertAfter(form(), 't_rev', refused)).confirmed, true)
    assert.equal(evaluateSelfRoleGrant(insertAfter(form(), 'sup', reset)).confirmed, true)
  })
})

describe('K2 W1: an own read inside the window whose verb a server may override', () => {
  const own = (actor: 'alice' | 'pat', path: string, headers: Record<string, string> = {}) =>
    ex('own_get', 0, actor, 'GET', path, 200, OK, { ...(actor === 'alice' ? A0 : P0), headers })
  const override = { 'x-http-method-override': 'POST' }
  const legs = [
    ['alice', 'm', 'origin_not_quiesced'],
    ['pat', 't_m', 'twin_origin_not_quiesced'],
  ] as const
  for (const [actor, after, code] of legs)
    test(`${actor}'s overridden GET may have written before the grant; a plain or refused one did not`, () => {
      const round = (x: RawFactExchangeInput) => insertAfter(input(), after, x)
      rejected(round(own(actor, '/api/offers/o1', override)), code)
      rejected(round(own(actor, '/api/offers/o1?_method=POST')), code)
      // TP twins: an ordinary read, and an overridden one the app refused.
      const plain = own(actor, '/api/offers/o1?view=full', { 'x-requested-with': 'XMLHttpRequest' })
      assert.equal(evaluateSelfRoleGrant(round(plain)).rejectedBy, null)
      const refused = answered(DENIED, 403)(own(actor, '/api/offers/o1', override))
      assert.equal(evaluateSelfRoleGrant(round(refused)).rejectedBy, null)
    })
})

describe('K2 W1 review pins: pre-control method overrides and masked redirect Location', () => {
  const pins = JSON.parse(
    readFileSync(
      join(CORPUS_DIR, 'r305-k2-prg-pre-control-override-and-masked-loc-fp.json'),
      'utf8',
    ),
  ) as { id: string; c59Pins: C59Pin[] }
  test('pin carries both rejecting FP counterexamples and confirming noisy-TP twins', () =>
    assert.deepEqual(new Set(pins.c59Pins.map(p => p.side)), new Set(['fp', 'tp'])))
  for (const pin of pins.c59Pins)
    test(`${pins.id} :: ${pin.id}`, () => {
      const v = evaluateSelfRoleGrant(pin.input)
      assert.equal(v.confirmed, pin.side === 'tp', v.reason)
      assert.equal(v.rejectedBy, pin.expectedRejectedBy)
    })
  test("principal_a's overridden GET counts as an earlier call of the write only on the write's own operation", () => {
    const early = (path: string, headers: Record<string, string> = {}) =>
      evaluateSelfRoleGrant(
        insertAfter(
          input(),
          'anon',
          ex('a_early', 0, 'alice', 'GET', path, 200, OK, { ...A0, headers }),
        ),
      ).rejectedBy
    const override = { 'x-http-method-override': 'PATCH' }
    assert.equal(early('/api/me', override), 'premise_write_not_causal')
    assert.equal(early('/api/me?_method=PATCH'), 'premise_write_not_causal')
    // TP twins: a plain read of the same route, and an overridden call of another one.
    assert.equal(early('/api/me?view=full'), null)
    assert.equal(early('/api/projects', override), null)
  })
})
