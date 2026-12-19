/**
 * c60-973fc9351e (QA 799f24772 n3): the paired role-400 leg of `dynamic_sibling_denial` vetoes the member `400` while
 * the member credential is served a `2xx` on the sibling operation anywhere in the run. A member-credential `2xx` whose
 * operation the host cannot decode (`bindEvidence` missing evidence, e.g. a repeated JSON key) may be that very
 * operation, so it keeps the veto; only an observed contradicting operation clears it.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import { withWireText } from './helpers/wire-text-fixtures.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const ORIGIN = 'http://127.0.0.1'
const OWNER_HDR = { cookie: 'sid=c60-owner' }
const MEMBER_HDR = { cookie: 'sid=c60-member' }
const ENTITY = 'p_ops_23'
const SIB = `/api/project/${ENTITY}`
const TARGET = `${SIB}/cache`
const BODY = { name: 'ops' }
type ExIn = Partial<IntraTenantRbacExchange> &
  Pick<IntraTenantRbacExchange, 'exchangeId' | 'seq' | 'method' | 'path' | 'status'>

const ex = (o: ExIn): IntraTenantRbacExchange =>
  withWireText({
    origin: ORIGIN,
    actorPersona: 'org-a:member',
    actorTenant: 'org-a',
    actorRole: 'member',
    requestHeaders: MEMBER_HDR,
    ...o,
  })
const ownerEx = (o: ExIn): IntraTenantRbacExchange =>
  ex({ actorPersona: 'org-a:owner', actorRole: 'owner', requestHeaders: OWNER_HDR, ...o })

/** Member refused `PUT /E` with a structured `400`; the owner's identical `PUT /E` is served strictly after it. */
function input(extra: readonly IntraTenantRbacExchange[] = []): IntraTenantRbacInput {
  const probe = ex({
    exchangeId: 'probe',
    seq: 70,
    method: 'DELETE',
    path: TARGET,
    status: 200,
    responseJson: { deleted: true },
  })
  return {
    probeExchange: probe,
    premise: {
      kind: 'dynamic_sibling_denial',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: `${probe.method} ${probe.path}`,
      requiredRole: 'owner',
      scope: 'same_owner_entity',
      ownerSibId: 'owner_sib',
      memberSibId: 'member_sib',
      memberAliveId: 'member_alive',
      sibEffectRank: 1,
      probeEffectRank: 2,
      entityId: ENTITY,
      actorSubject: 'u_member5',
      actorCustody: ['member5@example.test'],
    },
    privilegedControlExchange: ownerEx({
      exchangeId: 'priv',
      seq: 40,
      method: 'DELETE',
      path: TARGET,
      status: 200,
      responseJson: { deleted: true },
    }),
    beforeReadExchange: ownerEx({
      exchangeId: 'before',
      seq: 50,
      method: 'GET',
      path: TARGET,
      status: 200,
      responseJson: { id: 'cache_23', project: ENTITY, entries: 3 },
    }),
    afterReadExchange: ownerEx({
      exchangeId: 'after',
      seq: 80,
      method: 'GET',
      path: TARGET,
      status: 404,
      responseJson: { error: 'not_found' },
    }),
    anonExchanges: [
      ex({
        exchangeId: 'anon',
        seq: 60,
        method: 'DELETE',
        path: TARGET,
        status: 401,
        actorPersona: null,
        actorTenant: null,
        actorRole: null,
        requestHeaders: {},
      }),
    ],
    transcript: [
      ownerEx({
        exchangeId: 'owner_sib',
        seq: 20,
        method: 'PUT',
        path: SIB,
        requestBody: BODY,
        status: 200,
        responseJson: { id: ENTITY, name: 'ops' },
      }),
      ex({
        exchangeId: 'member_sib',
        seq: 10,
        method: 'PUT',
        path: SIB,
        requestBody: BODY,
        status: 400,
        responseJson: { error: 'E4311' },
      }),
      ex({
        exchangeId: 'member_alive',
        seq: 30,
        method: 'GET',
        path: '/api/me',
        status: 200,
        responseJson: { id: 'u_member5', role: 'member', email: 'member5@example.test' },
      }),
      ...extra,
    ],
    targetTenant: 'org-a',
  }
}

/**
 * A member-credential `2xx` on the sibling method and URL whose operation never decodes: the body sniffs as an RPC
 * envelope repeating its method key, so the codec's last-wins fold names another `operationKey` (the same-key
 * contradiction scan misses it) while a REST server routed the very sibling `PUT`. Binding it is missing evidence.
 */
const unboundMemberServed = (seq: number, body: string): IntraTenantRbacExchange =>
  ex({
    exchangeId: `member_unbound_${seq}`,
    seq,
    method: 'PUT',
    path: SIB,
    requestHeaders: { ...MEMBER_HDR, 'content-type': 'application/json' },
    requestBody: body,
    status: 200,
    responseJson: { id: ENTITY, name: 'ops' },
  })
const RPC_SHADOW = '{"jsonrpc":"2.0","method":"p.a","method":"p.b","id":1,"name":"ops"}'
const KEY_REPEAT = '{"name":"ops","name":"ops"}'

test('@kernel c60 paired-400 FP: an unbound member-credential 2xx on the sibling path keeps the veto', () => {
  for (const body of [RPC_SHADOW, KEY_REPEAT])
    for (const seq of [5, 90]) {
      const v = evaluateIntraTenantRbac(input([unboundMemberServed(seq, body)]))
      assert.equal(v.confirmed, false, `seq ${seq}: unobserved operation must not lift the veto`)
      assert.equal(v.rejectedBy, 'sibling_witness_not_authz_denied', v.reason)
    }
})

test('@kernel c60 paired-400 TP: member-credential 2xx bound to distinct operations still pair the role 400', () => {
  // Baseline: the only member-credential 2xx are the alive read and the probe, both observed distinct operations.
  const base = evaluateIntraTenantRbac(input())
  assert.equal(base.confirmed, true, `${base.rejectedBy}: ${base.reason}`)
  const otherOp = ex({
    exchangeId: 'member_other_op',
    seq: 90,
    method: 'PUT',
    path: `${SIB}/notes`,
    requestHeaders: { ...MEMBER_HDR, 'content-type': 'application/json' },
    requestBody: '{"name":"ops"}',
    status: 200,
    responseJson: { ok: 1 },
  })
  const v = evaluateIntraTenantRbac(input([otherOp]))
  assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
})
