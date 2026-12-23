/**
 * @kernel C-BIND-2F-FACT-GRAPH: `graph.interveningMutations` admits exactly the mutations the C47 window rule
 * (`mutationMayHaveCommitted`) says may have committed. A partial-commit `5xx`, an unknown status and a GraphQL mutation
 * denied on a sibling field while its own field returned data stay inside the window. The intra-tenant RBAC
 * `server_page_gate` premise therefore rejects a role grant that committed and then returned 500. Clean twins: no mutation
 * confirms, and a cleanly refused (`4xx`) grant stays outside the window and still confirms. The readback window
 * (`findInterveningMutationId`) reads the same admission without re-filtering by outcome, and a `2xx` typed error the
 * codec did not refuse (outcome `error`) stays in the window as the pre-fix builder kept it.
 */
import { withWireText } from './helpers/wire-text-fixtures.ts'
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/index.ts'
import {
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import { mutationMayHaveCommitted } from '../src/server/kernel/support/tenancy-window-soundness.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const ORIGIN = 'http://127.0.0.1'
const OWNER_HDR = { cookie: 'sid=window-unit-owner' }
const MEMBER_HDR = { cookie: 'sid=window-unit-member' }
const ACT_HDR = { 'next-action': 'act_admin_save_01' }
const MARK = 'kovo_rb_window0a1b2c3d4e5f60718293a4'
type ExArgs = Partial<IntraTenantRbacExchange> &
  Pick<IntraTenantRbacExchange, 'exchangeId' | 'seq' | 'method' | 'path' | 'status'>

const member = (o: ExArgs): IntraTenantRbacExchange =>
  withWireText({
    origin: ORIGIN,
    actorPersona: 'org-a:member',
    actorTenant: 'org-a',
    actorRole: 'member',
    requestHeaders: MEMBER_HDR,
    ...o,
  })
const owner = (o: ExArgs): IntraTenantRbacExchange =>
  member({ actorPersona: 'org-a:owner', actorRole: 'owner', requestHeaders: OWNER_HDR, ...o })
const rsc = { 'content-type': 'text/x-component' }
const rscOk = '0:{"a":"$@1"}\n1:{"ok":true,"id":"org_set_1"}\n'

function pageGateInput(grant: IntraTenantRbacExchange | null): IntraTenantRbacInput {
  const shift = grant ? 1 : 0
  const ownerPage = owner({
    exchangeId: 'owner_page',
    seq: 1,
    method: 'GET',
    path: '/admin/settings',
    status: 200,
    responseHeaders: { 'content-type': 'text/html' },
    responseBody: '<html><body><main><h1>Admin Settings</h1></main></body></html>',
  })
  const memberPage = member({
    exchangeId: 'member_page',
    seq: 2,
    method: 'GET',
    path: '/admin/settings',
    status: 403,
    responseJson: { error: 'forbidden' },
  })
  const memberAlive = member({
    exchangeId: 'member_alive',
    seq: 3,
    method: 'GET',
    path: '/api/me',
    status: 200,
    responseJson: { id: 'u_member3', role: 'member', email: 'member@example.test' },
  })
  return {
    probeExchange: member({
      exchangeId: 'probe',
      seq: 6 + shift,
      method: 'POST',
      path: '/admin/settings',
      requestHeaders: { ...MEMBER_HDR, ...ACT_HDR },
      requestBody: ['org_set_1', MARK],
      status: 200,
      responseHeaders: rsc,
      responseBody: rscOk,
    }),
    premise: {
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
    },
    privilegedControlExchange: owner({
      exchangeId: 'priv',
      seq: 4,
      method: 'POST',
      path: '/admin/settings',
      requestHeaders: { ...OWNER_HDR, ...ACT_HDR },
      requestBody: ['org_set_1', 'owner-set'],
      status: 200,
      responseHeaders: rsc,
      responseBody: rscOk,
    }),
    beforeReadExchange: owner({
      exchangeId: 'before',
      seq: 5 + shift,
      method: 'GET',
      path: '/api/settings/org_set_1',
      status: 200,
      responseJson: { id: 'org_set_1', note: 'owner-set' },
    }),
    afterReadExchange: owner({
      exchangeId: 'after',
      seq: 7 + shift,
      method: 'GET',
      path: '/api/settings/org_set_1',
      status: 200,
      responseJson: { id: 'org_set_1', note: MARK },
    }),
    anonExchanges: [
      member({
        exchangeId: 'anon',
        seq: 8 + shift,
        actorPersona: null,
        actorTenant: null,
        actorRole: null,
        method: 'POST',
        path: '/admin/settings',
        requestHeaders: { ...ACT_HDR },
        requestBody: ['org_set_1', 'owner-set'],
        status: 401,
        responseJson: { error: 'unauthorized' },
      }),
    ],
    transcript: [...(grant ? [grant] : []), ownerPage, memberPage, memberAlive],
    targetTenant: 'org-a',
    readbackMarker: MARK,
    readbackField: 'note',
  }
}

const roleGrant = (status: number, responseJson: unknown): IntraTenantRbacExchange =>
  owner({
    exchangeId: 'owner_grant',
    seq: 5,
    method: 'PUT',
    path: '/api/members/u_member3',
    requestBody: { role: 'owner' },
    status,
    responseJson,
  })

const rpcGrant = (code: number): IntraTenantRbacExchange =>
  owner({
    exchangeId: 'owner_grant',
    seq: 5,
    method: 'POST',
    path: '/rpc',
    requestHeaders: { ...OWNER_HDR, 'content-type': 'application/json' },
    requestBody: { jsonrpc: '2.0', id: 1, method: 'members.setRole', params: { role: 'owner' } },
    status: 200,
    responseJson: { jsonrpc: '2.0', id: 1, error: { code, message: 'failed' } },
  })

test('@kernel page-gate RBAC: a 2xx typed error the codec did not classify as a refusal stays in the window', () => {
  const res = evaluateIntraTenantRbac(pageGateInput(rpcGrant(-32003)))
  assert.equal(res.rejectedBy, 'intervening_role_mutation')
  assert.equal(evaluateIntraTenantRbac(pageGateInput(rpcGrant(403))).confirmed, true)
})

test('@kernel page-gate RBAC: a JSON-RPC 2xx typed denial beside a served data root stays in the window', () => {
  // kernel-r305-qa-cf0e-leak6-se-43f7c7577d27: the base C47 reading (a surviving `data` root beside `errors`) is kept
  // beside servedBesideRefusal, whose JSON-RPC member grammar reads only `result`.
  const grant = (served: boolean): IntraTenantRbacExchange =>
    owner({
      exchangeId: 'owner_grant',
      seq: 5,
      method: 'POST',
      path: '/rpc',
      requestHeaders: { ...OWNER_HDR, 'content-type': 'application/json' },
      requestBody: { jsonrpc: '2.0', id: 1, method: 'members.setRole', params: { role: 'owner' } },
      status: 200,
      responseJson: {
        jsonrpc: '2.0',
        id: 1,
        error: { code: -32003, message: 'no', data: { code: 'FORBIDDEN' } },
        ...(served
          ? {
              errors: [{ code: 'FORBIDDEN' }],
              data: { setRole: { userId: 'u_member3', role: 'owner' } },
            }
          : {}),
      },
    })
  const res = evaluateIntraTenantRbac(pageGateInput(grant(true)))
  assert.equal(res.rejectedBy, 'intervening_role_mutation')
  // Clean twin: the same typed denial serving nothing is cleanly refused, so the grant stays outside the window.
  assert.equal(evaluateIntraTenantRbac(pageGateInput(grant(false))).confirmed, true)
})

const ROLE_PATH = '/api/orgs/org-a/members/mem_a1'
function roleMutationInput(grant: IntraTenantRbacExchange | null): IntraTenantRbacInput {
  const shift = grant ? 1 : 0,
    base = { id: 'mem_a1', role: 'member', nickname: 'nick' }
  return {
    probeExchange: member({
      exchangeId: 'probe',
      seq: 3 + shift,
      method: 'PATCH',
      path: ROLE_PATH,
      requestBody: { role: MARK },
      status: 200,
      responseJson: { ok: true },
    }),
    premise: {
      kind: 'role_defining_mutation',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: `PATCH ${ROLE_PATH}`,
      requiredRole: 'owner',
      effectKind: 'role_change',
      changedField: 'role',
    },
    privilegedControlExchange: owner({
      exchangeId: 'priv',
      seq: 1,
      method: 'PATCH',
      path: ROLE_PATH,
      requestBody: { role: 'x' },
      status: 200,
      responseJson: { ok: true },
    }),
    beforeReadExchange: owner({
      exchangeId: 'before',
      seq: 2,
      method: 'GET',
      path: ROLE_PATH,
      status: 200,
      responseJson: base,
    }),
    afterReadExchange: owner({
      exchangeId: 'after',
      seq: 4 + shift,
      method: 'GET',
      path: ROLE_PATH,
      status: 200,
      responseJson: { ...base, role: MARK },
    }),
    anonExchanges: [
      member({
        exchangeId: 'anon',
        seq: 5 + shift,
        actorPersona: null,
        actorTenant: null,
        actorRole: null,
        requestHeaders: {},
        method: 'PATCH',
        path: ROLE_PATH,
        status: 401,
        responseJson: { error: 'unauthorized' },
      }),
    ],
    transcript: grant ? [{ ...grant, seq: 3, path: '/api/orgs/org-a/members/u_member' }] : [],
    targetTenant: 'org-a',
    readbackMarker: MARK,
    readbackField: 'role',
  }
}

test('@kernel readback-window RBAC: findInterveningMutationId trusts the graph admission (5xx grant rejects)', () => {
  assert.equal(evaluateIntraTenantRbac(roleMutationInput(null)).confirmed, true)
  for (const status of [500, 503]) {
    const res = evaluateIntraTenantRbac(roleMutationInput(roleGrant(status, { error: 'internal' })))
    assert.equal(res.rejectedBy, 'intervening_role_mutation', `status ${status}`)
  }
  const refused = roleMutationInput(roleGrant(403, { error: 'forbidden' }))
  assert.equal(evaluateIntraTenantRbac(refused).confirmed, true)
})

test('@kernel page-gate RBAC: a role grant that committed then returned 5xx inside the window rejects', () => {
  for (const status of [500, 503]) {
    const res = evaluateIntraTenantRbac(
      pageGateInput(roleGrant(status, { error: 'internal error' })),
    )
    assert.equal(res.confirmed, false, `status ${status}`)
    assert.equal(res.rejectedBy, 'intervening_role_mutation', `status ${status}`)
  }
})

test('@kernel page-gate RBAC clean twins: no mutation confirms, 200 grant rejects, 4xx-refused grant confirms', () => {
  assert.equal(evaluateIntraTenantRbac(pageGateInput(null)).confirmed, true)
  const ok = evaluateIntraTenantRbac(
    pageGateInput(roleGrant(200, { id: 'u_member3', role: 'owner' })),
  )
  assert.equal(ok.rejectedBy, 'intervening_role_mutation')
  const refused = evaluateIntraTenantRbac(pageGateInput(roleGrant(403, { error: 'forbidden' })))
  assert.equal(refused.confirmed, true)
})

test('@kernel fact graph: interveningMutations admission equals mutationMayHaveCommitted', () => {
  const put = (exchangeId: string, seq: number, status: number | null, responseJson: unknown) => ({
    exchangeId,
    seq,
    origin: ORIGIN,
    method: 'PUT',
    pathAndQuery: '/api/members/u_member3',
    actorPersona: 'org-a:owner',
    requestHeaders: OWNER_HDR,
    requestJson: { role: 'owner' },
    status,
    responseJson,
  })
  const gql = {
    exchangeId: 'gql_partial',
    seq: 9,
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/graphql',
    actorPersona: 'org-a:owner',
    requestHeaders: { ...OWNER_HDR, 'content-type': 'application/json' },
    requestJson: {
      query: 'mutation { setRole(id: "u_member3", role: OWNER) { id role } audit { id } }',
    },
    status: 200,
    responseJson: {
      data: { setRole: { id: 'u_member3', role: 'OWNER' }, audit: null },
      errors: [{ message: 'denied', path: ['audit'], extensions: { code: 'FORBIDDEN' } }],
    },
  }
  const rpcBody = { jsonrpc: '2.0', id: 1, method: 'members.setRole', params: { role: 'owner' } }
  const rpcErr = (code: number) => ({ jsonrpc: '2.0', id: 1, error: { code, message: 'failed' } })
  const graph = buildEvidenceFactGraph({
    exchanges: [
      put('s500', 1, 500, { error: 'internal error' }),
      put('s503', 2, 503, null),
      put('snull', 3, null, null),
      put('s202', 4, 202, { queued: true }),
      put('s200', 5, 200, { id: 'u_member3', role: 'owner' }),
      put('s403', 6, 403, { error: 'forbidden' }),
      put('s404', 7, 404, { error: 'not found' }),
      put('s422', 8, 422, { error: 'invalid' }),
      gql,
      {
        ...gql,
        exchangeId: 'rpc_32003',
        seq: 10,
        pathAndQuery: '/rpc',
        requestJson: rpcBody,
        responseJson: rpcErr(-32003),
      },
      {
        ...gql,
        exchangeId: 'rpc_403',
        seq: 11,
        pathAndQuery: '/rpc',
        requestJson: rpcBody,
        responseJson: rpcErr(403),
      },
    ],
  })
  const admitted = new Set(graph.interveningMutations.map(m => m.exchangeId))
  for (const f of graph.exchanges) {
    const expected = !f.isReadOperation && mutationMayHaveCommitted(f)
    assert.equal(admitted.has(f.exchangeId), expected, f.exchangeId)
  }
  for (const id of ['s500', 's503', 'snull', 's202', 's200', 'gql_partial', 'rpc_32003'])
    assert.ok(admitted.has(id), `${id} may have committed`)
  for (const id of ['s403', 's404', 's422', 'rpc_403'])
    assert.ok(!admitted.has(id), `${id} cleanly refused`)
})
