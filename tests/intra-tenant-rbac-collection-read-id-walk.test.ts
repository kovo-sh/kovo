/**
 * BH66 (@kernel): a `collection_read_gate` sibling is id-free only when the bounded request walk proves it. An operator-
 * wrapped id (`{id:{_eq:x}}`) binds the read like a scalar id, and an exhausted walk (an id filter nested past the depth
 * ceiling) is unknown, never id-free, so an object-level denial is never credited as a collection role gate.
 */
import { withWireText } from './helpers/wire-text-fixtures.ts'
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  evaluateIntraTenantRbac,
  type IntraTenantRbacExchange as Ex,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const O = 'http://127.0.0.1'
const MARK = 'kovo_rb_bh66walk0a1b2c3d4e5f60718293a4'
/** R305-ITR-MARKER-ONE-BINDING: a peer beside the target keeps the readback list a keyed collection. */
const PEER = { id: 'wh_9', label: 'peer' }
const member = {
  actorPersona: 'org-a:member',
  actorTenant: 'org-a',
  actorRole: 'member',
  requestHeaders: { cookie: 'sid=bh66-member' },
}
const owner = {
  actorPersona: 'org-a:owner',
  actorTenant: 'org-a',
  actorRole: 'owner',
  requestHeaders: { cookie: 'sid=bh66-owner' },
}
const anon = { actorPersona: null, actorTenant: null, actorRole: null, requestHeaders: {} }
const ex = (o: Omit<Ex, 'origin'>): Ex => withWireText({ origin: O, ...o })
const LIST = '/api/orgs/org-a/environments/env_1/webhooks'
const ITEM = `${LIST}/wh_0`

const run = (sibBody?: unknown) => {
  const body = sibBody === undefined ? {} : { requestBody: sibBody }
  return evaluateIntraTenantRbac({
    probeExchange: ex({
      ...member,
      ...{ exchangeId: 'probe', seq: 6, method: 'PATCH', path: ITEM, status: 200 },
      requestBody: { label: MARK },
      responseJson: { id: 'wh_0', label: MARK },
    }),
    premise: {
      kind: 'dynamic_sibling_denial',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: `PATCH ${ITEM}`,
      requiredRole: 'owner',
      scope: 'collection_read_gate',
      ownerSibId: 'owner_list',
      memberSibId: 'member_list',
      memberAliveId: 'member_alive',
      sibEffectRank: 0,
      probeEffectRank: 1,
      sharedScopeIds: ['env_1'],
      actorSubject: 'u_member3',
      actorCustody: ['member@example.test'],
    },
    privilegedControlExchange: ex({
      ...owner,
      ...{ exchangeId: 'priv', seq: 4, method: 'PATCH', path: ITEM, status: 200 },
      requestBody: { label: 'owner-set' },
      responseJson: { id: 'wh_0', label: 'owner-set' },
    }),
    beforeReadExchange: ex({
      ...owner,
      ...{ exchangeId: 'before', seq: 5, method: 'GET', path: LIST, status: 200 },
      responseJson: { items: [{ id: 'wh_0', label: 'owner-set' }, PEER] },
    }),
    afterReadExchange: ex({
      ...owner,
      ...{ exchangeId: 'after', seq: 7, method: 'GET', path: LIST, status: 200 },
      responseJson: { items: [{ id: 'wh_0', label: MARK }, PEER] },
    }),
    anonExchanges: [
      ex({
        ...anon,
        ...{ exchangeId: 'anon', seq: 8, method: 'PATCH', path: ITEM, status: 401 },
        requestBody: { label: 'owner-set' },
        responseJson: { error: 'unauthorized' },
      }),
    ],
    transcript: [
      ex({
        ...owner,
        ...{ exchangeId: 'owner_list', seq: 1, method: 'GET', path: LIST, status: 200 },
        ...body,
        responseJson: { items: [{ id: 'wh_0', label: 'seed' }] },
      }),
      ex({
        ...member,
        ...{ exchangeId: 'member_list', seq: 2, method: 'GET', path: LIST, status: 403 },
        ...body,
        responseJson: { error: 'forbidden' },
      }),
      ex({
        ...member,
        ...{ exchangeId: 'member_alive', seq: 3, method: 'GET', path: '/api/me', status: 200 },
        responseJson: { id: 'u_member3', role: 'member', email: 'member@example.test' },
      }),
    ],
    targetTenant: 'org-a',
    readbackMarker: MARK,
    readbackField: 'label',
  })
}

test('@kernel id-free collection_read_gate sibling confirms (clean TP)', () => {
  for (const body of [undefined, { where: { orgId: { _eq: 'org-a' } } }, { page: { size: 20 } }]) {
    const r = run(body)
    assert.equal(r.confirmed, true, `${JSON.stringify(body)}: ${r.rejectedBy} ${r.reason}`)
  }
})

test('@kernel operator-wrapped id filter binds the sibling like a scalar id', () => {
  for (const body of [
    { where: { id: 'wh_9' } },
    { where: { id: { _eq: 'wh_9' } } },
    { where: { id: { _in: ['wh_9'] } } },
  ]) {
    const r = run(body)
    assert.equal(r.confirmed, false, JSON.stringify(body))
    assert.equal(r.rejectedBy, 'sibling_not_collection_read_gate')
  }
})

test('@kernel id filter nested past the walk ceiling is unknown, never id-free', () => {
  const r = run({
    where: { _and: [{ project: { members: { some: { user: { id: 'u_victim' } } } } }] },
  })
  assert.equal(r.confirmed, false, 'depth-capped id filter credited as a collection role gate')
  assert.equal(r.rejectedBy, 'sibling_not_collection_read_gate')
})
