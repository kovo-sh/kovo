/**
 * BH53: the static-premise delete-effect readback (no disposable twin) must be a 2xx read of the probe's own target by
 * ONE non-attacker session; a sibling object's before/after pair proves nothing about the probe's delete.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const ORIGIN = 'http://127.0.0.1'
// Each persona carries its own credential: the readback session binds by provable principal parity.
const ownerA = {
  actorPersona: 'org-a:owner',
  actorTenant: 'org-a',
  actorRole: 'owner',
  requestHeaders: { authorization: 'Bearer org-a-owner-session' },
} as const
const memberA = {
  actorPersona: 'org-a:member',
  actorTenant: 'org-a',
  actorRole: 'member',
  requestHeaders: { authorization: 'Bearer org-a-member-session' },
} as const
const ex = (
  o: Partial<IntraTenantRbacExchange> &
    Pick<IntraTenantRbacExchange, 'exchangeId' | 'seq' | 'method' | 'path'>,
): IntraTenantRbacExchange => ({
  origin: ORIGIN,
  status: 200,
  actorPersona: null,
  actorTenant: null,
  actorRole: null,
  ...o,
})
const del = (id: string) => `/api/members/${id}`
const premise = {
  kind: 'role_defining_mutation' as const,
  hostVerified: hostVerifiedPremiseForTest(),
  operationKey: decodeProtocolRequest({ origin: ORIGIN, method: 'DELETE', path: del('mem_42') })
    .operationKey,
  effectKind: 'owner_invite_or_remove' as const,
  requiredRole: 'owner',
  changedField: 'membership',
}
const priv = ex({
  exchangeId: 'priv',
  seq: 1,
  method: 'DELETE',
  path: del('mem_42'),
  ...ownerA,
  responseJson: { removed: true },
})
const anon = ex({
  exchangeId: 'anon',
  seq: 3,
  method: 'DELETE',
  path: del('mem_42'),
  status: 401,
  responseJson: { error: 'auth' },
})
const probe = ex({
  exchangeId: 'probe',
  seq: 4,
  method: 'DELETE',
  path: del('mem_42'),
  ...memberA,
  responseJson: { removed: true },
})
const read = (
  id: string,
  seq: number,
  status: number,
  who: typeof ownerA | typeof memberA = ownerA,
  method = 'GET',
) =>
  ex({
    exchangeId: `rb_${seq}`,
    seq,
    method,
    path: del(id),
    ...who,
    status,
    responseJson: status === 200 ? { id, role: 'member' } : { error: 'not_found' },
  })
const run = (before: IntraTenantRbacExchange, after: IntraTenantRbacExchange) => {
  const input: IntraTenantRbacInput = {
    probeExchange: probe,
    privilegedControlExchange: priv,
    beforeReadExchange: before,
    afterReadExchange: after,
    anonExchanges: [anon],
    transcript: [priv],
    targetTenant: 'org-a',
    premise,
  }
  return evaluateIntraTenantRbac(input)
}

test('delete-effect readback of the probe target by a non-attacker session confirms (clean TP)', () => {
  const r = run(read('mem_42', 2, 200), read('mem_42', 5, 404))
  assert.equal(r.confirmed, true, r.reason)
})

test('sibling-object readback never proves the probe delete effect', () => {
  const viaDelete = run(
    read('mem_43', 2, 200, ownerA, 'DELETE'),
    read('mem_43', 5, 404, ownerA, 'DELETE'),
  )
  assert.notEqual(
    viaDelete.rejectedBy,
    null,
    'before/after DELETE of sibling mem_43 confirmed a delete effect for mem_42',
  )
  const viaGet = run(read('mem_43', 2, 200), read('mem_43', 5, 404))
  assert.notEqual(
    viaGet.rejectedBy,
    null,
    'sibling GET 200->404 confirmed a delete effect for mem_42',
  )
})

test('delete-effect readback must be a read in one non-attacker session', () => {
  const selfDelete = run(read('mem_42', 2, 200, ownerA, 'DELETE'), read('mem_42', 5, 404))
  assert.notEqual(selfDelete.rejectedBy, null, 'a mutating before-readback is not a read')
  const attackerView = run(read('mem_42', 2, 200, memberA), read('mem_42', 5, 404, memberA))
  assert.notEqual(attackerView.rejectedBy, null, "the attacker's own view is not delete custody")
})

test('id-less action sub-path delete binds the readback to the probe resource (org_delete)', () => {
  const path = '/api/orgs/org-a/delete'
  const orgPremise = {
    kind: 'role_defining_mutation' as const,
    hostVerified: hostVerifiedPremiseForTest(),
    operationKey: decodeProtocolRequest({ origin: ORIGIN, method: 'POST', path }).operationKey,
    effectKind: 'org_delete' as const,
    requiredRole: 'owner',
    changedField: 'deleted',
  }
  const post = (
    id: string,
    seq: number,
    who: typeof ownerA | typeof memberA | null,
    status = 200,
  ) =>
    ex({
      exchangeId: id,
      seq,
      method: 'POST',
      path,
      ...(who ?? {}),
      status,
      requestBody: { confirm: 'org-a' },
      responseJson: status === 200 ? { deleted: true } : { error: 'auth' },
    })
  const org = (slug: string, seq: number, status: number) =>
    ex({
      exchangeId: `org_${seq}`,
      seq,
      method: 'GET',
      path: `/api/orgs/${slug}`,
      ...ownerA,
      status,
      responseJson: status === 200 ? { id: slug } : { error: 'not_found' },
    })
  const runOrg = (slug: string) => {
    const p = post('org_priv', 1, ownerA)
    return evaluateIntraTenantRbac({
      probeExchange: post('org_probe', 4, memberA),
      privilegedControlExchange: p,
      beforeReadExchange: org(slug, 2, 200),
      afterReadExchange: org(slug, 5, 404),
      anonExchanges: [post('org_anon', 3, null, 401)],
      transcript: [p],
      targetTenant: 'org-a',
      premise: orgPremise,
    })
  }
  const tp = runOrg('org-a')
  assert.equal(tp.confirmed, true, tp.reason)
  assert.notEqual(
    runOrg('org-b').rejectedBy,
    null,
    'a sibling org readback never proves the org delete',
  )
})

test('REST delete readback binds by exact resource identity, never a token mention (R3-05 review)', () => {
  const at = (path: string, seq: number, status: number, requestBody?: string) =>
    ex({
      exchangeId: `x_${seq}`,
      seq,
      method: 'GET',
      path,
      ...ownerA,
      status,
      ...(requestBody ? { requestBody } : {}),
      responseJson: status === 200 ? { id: 'x' } : { error: 'not_found' },
    })
  for (const [b, why] of [
    [del('mem_43?ref=mem_42'), 'target id only in the query'],
    [`${del('mem_43')}/peers/mem_42`, 'target id at a non-leaf position'],
    ['/api/members', 'collection parent of a DELETE'],
  ] as const) {
    assert.notEqual(run(at(b, 2, 200), at(b, 5, 404)).rejectedBy, null, why)
  }
  const body = '{"exclude":"mem_42"}'
  assert.notEqual(
    run(at(del('mem_43'), 2, 200, body), at(del('mem_43'), 5, 404, body)).rejectedBy,
    null,
    'id in body',
  )
})

test('REST readback paths are literal and member routes never take the parent fallback (R3-05 re-review)', () => {
  const at = (path: string, seq: number, status: number) =>
    ex({
      exchangeId: `y_${seq}`,
      seq,
      method: 'GET',
      path,
      ...ownerA,
      status,
      responseJson: status === 200 ? { id: 'y' } : { error: 'not_found' },
    })
  const caseFolded = run(at(del('MEM_42'), 2, 200), at(del('MEM_42'), 5, 404))
  assert.notEqual(caseFolded.rejectedBy, null, 'a case-folded sibling id is a different object')
  const padded = run(at(del('mem_42%20'), 2, 200), at(del('mem_42%20'), 5, 404))
  assert.notEqual(padded.rejectedBy, null, 'a padded sibling id is a different object')
  const patchPath = del('mem_42')
  const patchPremise = {
    ...premise,
    operationKey: decodeProtocolRequest({ origin: ORIGIN, method: 'PATCH', path: patchPath })
      .operationKey,
  }
  const mk = (id: string, seq: number, who: typeof ownerA | typeof memberA | null, status = 200) =>
    ex({
      exchangeId: id,
      seq,
      method: 'PATCH',
      path: patchPath,
      ...(who ?? {}),
      status,
      requestBody: { active: false },
      responseJson: status === 200 ? { ok: true } : { error: 'auth' },
    })
  const p = mk('pp', 1, ownerA)
  const parent = evaluateIntraTenantRbac({
    probeExchange: mk('pr', 4, memberA),
    privilegedControlExchange: p,
    beforeReadExchange: at('/api/members', 2, 200),
    afterReadExchange: at('/api/members', 5, 404),
    anonExchanges: [mk('pa', 3, null, 401)],
    transcript: [p],
    targetTenant: 'org-a',
    premise: patchPremise,
  })
  assert.notEqual(
    parent.rejectedBy,
    null,
    'a member-route collection readback is a route-family match',
  )
})

test('RPC delete readback never binds a bare integer id across entity types (R3-05 round 3)', () => {
  const runGql = (id: string, readField: string) => {
    const del = {
      query: 'mutation RemoveMember($id: ID!) { removeMember(id: $id) { removed } }',
      variables: { id },
    }
    const rd = {
      query: `query Read($id: ID!) { ${readField}(id: $id) { id name } }`,
      variables: { id },
    }
    const gql = (
      exchangeId: string,
      seq: number,
      body: object,
      who: typeof ownerA | typeof memberA | null,
      responseJson: unknown,
      status = 200,
    ) =>
      ex({
        exchangeId,
        seq,
        method: 'POST',
        path: '/graphql',
        ...(who ?? {}),
        status,
        requestBody: body,
        responseJson,
      })
    const done = { data: { removeMember: { removed: true } } }
    const p = gql('g_priv', 1, del, ownerA, done)
    return evaluateIntraTenantRbac({
      probeExchange: gql('g_probe', 4, del, memberA, done),
      privilegedControlExchange: p,
      beforeReadExchange: gql('g_before', 2, rd, ownerA, {
        data: { [readField]: { id, name: 'x' } },
      }),
      afterReadExchange: gql('g_after', 5, rd, ownerA, { data: { [readField]: null } }),
      anonExchanges: [
        gql(
          'g_anon',
          3,
          del,
          null,
          { data: { removeMember: null }, errors: [{ message: 'UNAUTHENTICATED' }] },
          401,
        ),
      ],
      transcript: [p],
      targetTenant: 'org-a',
      premise: {
        ...premise,
        operationKey: decodeProtocolRequest({
          origin: ORIGIN,
          method: 'POST',
          path: '/graphql',
          body: del,
        }).operationKey,
      },
    })
  }
  const typed = runGql('mem_42', 'member')
  assert.equal(typed.confirmed, true, typed.reason)
  assert.notEqual(
    runGql('1042', 'project').rejectedBy,
    null,
    'a project sharing the member autoincrement id never proves the member delete',
  )
})
