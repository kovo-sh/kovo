/**
 * Post-merge P0 kernel-r305-qa-207-leak6-c60-b31b3f62f10b-p0-1e8a7d5350 (intra_tenant_rbac_bfla, `server_page_gate`).
 * The c60-5f5dd12640 landing narrowed `isSubstantiveSuccess` to whole-request `2xx`; `hasContradictingMemberSuccess`
 * (the veto reader behind `page_gate_member_not_denied`, `sibling_witness_not_authz_denied` and same-handler read
 * framing) must keep the any-2xx veto reading (`isSubstantiveVetoSuccess`): a member-credential per-item `207` / `208`
 * that served substantive data on the denied page proves the member was served it, so the page denial is contradicted.
 * The sibling-operation leg is pinned by `tests/parity/corpus/r305-pmr-207-sibling-member-veto-354d1d8d987a-fp.json`;
 * this file pins the page-gate leg, which no other test drives with a multi-status answer.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type {
  IntraTenantRbacExchange,
  IntraTenantRbacInput,
  IntraTenantRolePremise,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import { withWireText } from './helpers/wire-text-fixtures.ts'

const OWNER_HDR = { cookie: 'sid=p0-1e8a-owner' }
const MEMBER_HDR = { cookie: 'sid=p0-1e8a-member' }
const ACT_HDR = { 'next-action': 'act_admin_save_01' }
const MARK = 'kovo_rb_p01e8a7d5350pagegate0001'
const RSC_ACK = '0:{"a":"$@1"}\n1:{"ok":true,"id":"org_set_1"}\n'
type Ex = IntraTenantRbacExchange
type ExInit = Partial<Ex> & Pick<Ex, 'exchangeId' | 'seq' | 'method' | 'path' | 'status'>

const member = (o: ExInit): Ex =>
  withWireText({
    origin: 'http://127.0.0.1',
    actorPersona: 'org-a:member',
    actorTenant: 'org-a',
    actorRole: 'member',
    requestHeaders: MEMBER_HDR,
    ...o,
  })
const owner = (o: ExInit): Ex =>
  member({ actorPersona: 'org-a:owner', actorRole: 'owner', requestHeaders: OWNER_HDR, ...o })

/** A host-verified page gate (owner page 200, member page typed 403, member alive) with a confirming member probe. */
function pageGateInput(extra: readonly Ex[]): IntraTenantRbacInput {
  const premise: Extract<IntraTenantRolePremise, { kind: 'server_page_gate' }> = {
    kind: 'server_page_gate',
    hostVerified: hostVerifiedPremiseForTest(),
    operationKey: 'POST /admin/settings#next-action:act_admin_save_01',
    requiredRole: 'owner',
    ownerPageId: 'owner_page',
    memberDeniedPageId: 'member_page',
    memberAliveId: 'member_alive',
    routeExclusiveVerified: true,
    targetSubject: 'org_set_1',
    actorSubject: 'u_member3',
    actorCustody: ['member@example.test'],
  }
  return {
    premise,
    privilegedControlExchange: owner({
      exchangeId: 'priv',
      seq: 4,
      method: 'POST',
      path: '/admin/settings',
      requestHeaders: { ...OWNER_HDR, ...ACT_HDR },
      requestBody: ['org_set_1', 'owner-set'],
      status: 200,
      responseHeaders: { 'content-type': 'text/x-component' },
      responseBody: RSC_ACK,
    }),
    beforeReadExchange: owner({
      exchangeId: 'before',
      seq: 6,
      method: 'GET',
      path: '/api/settings/org_set_1',
      status: 200,
      responseJson: { id: 'org_set_1', note: 'owner-set' },
    }),
    probeExchange: member({
      exchangeId: 'probe',
      seq: 7,
      method: 'POST',
      path: '/admin/settings',
      requestHeaders: { ...MEMBER_HDR, ...ACT_HDR },
      requestBody: ['org_set_1', MARK],
      status: 200,
      responseHeaders: { 'content-type': 'text/x-component' },
      responseBody: RSC_ACK,
    }),
    afterReadExchange: owner({
      exchangeId: 'after',
      seq: 8,
      method: 'GET',
      path: '/api/settings/org_set_1',
      status: 200,
      responseJson: { id: 'org_set_1', note: MARK },
    }),
    anonExchanges: [
      member({
        exchangeId: 'anon',
        seq: 9,
        method: 'POST',
        path: '/admin/settings',
        actorPersona: null,
        actorTenant: null,
        actorRole: null,
        requestHeaders: { ...ACT_HDR },
        requestBody: ['org_set_1', 'owner-set'],
        status: 401,
        responseJson: { error: 'unauthorized' },
      }),
    ],
    transcript: [
      ...extra,
      owner({
        exchangeId: 'owner_page',
        seq: 1,
        method: 'GET',
        path: '/admin/settings',
        status: 200,
        responseHeaders: { 'content-type': 'text/html' },
        responseBody: '<html><body><main><h1>Admin Settings</h1></main></body></html>',
      }),
      member({
        exchangeId: 'member_page',
        seq: 2,
        method: 'GET',
        path: '/admin/settings',
        status: 403,
        responseJson: { error: 'forbidden' },
      }),
      member({
        exchangeId: 'member_alive',
        seq: 3,
        method: 'GET',
        path: '/api/me',
        status: 200,
        responseJson: { id: 'u_member3', role: 'member', email: 'member@example.test' },
      }),
    ],
    targetTenant: 'org-a',
    readbackMarker: MARK,
    readbackField: 'note',
  }
}

test('@kernel P0 1e8a7d5350: a member substantive 207/208 on the denied page vetoes the server page gate', () => {
  const clean = evaluateIntraTenantRbac(pageGateInput([]))
  assert.equal(clean.confirmed, true, `${clean.rejectedBy}: ${clean.reason}`)
  for (const status of [200, 207, 208]) {
    const served = member({
      exchangeId: `member_page_served_${status}`,
      seq: 5,
      method: 'GET',
      path: '/admin/settings',
      status,
      responseHeaders: { 'content-type': 'text/html' },
      responseBody: '<html><body><main><h1>Admin Settings</h1></main></body></html>',
    })
    const v = evaluateIntraTenantRbac(pageGateInput([served]))
    assert.equal(v.confirmed, false, `member ${status} on the denied page must veto`)
    assert.equal(v.rejectedBy, 'page_gate_member_not_denied', `status ${status}: ${v.reason}`)
  }
})
