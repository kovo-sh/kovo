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
      ...{ exchangeId: 'probe', seq: 7, method: 'DELETE', path: ITEM, status: 204 },
      responseBody: '',
    }),
    premise: {
      kind: 'dynamic_sibling_denial',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: `DELETE ${ITEM}`,
      requiredRole: 'owner',
      scope: 'collection_read_gate',
      ownerSibId: 'owner_list',
      memberSibId: 'member_list',
      memberAliveId: 'member_alive',
      sibEffectRank: 0,
      probeEffectRank: 2,
      sharedScopeIds: ['env_1'],
      actorSubject: 'u_member3',
      actorCustody: ['member@example.test'],
    },
    privilegedControlExchange: ex({
      ...owner,
      ...{ exchangeId: 'priv', seq: 4, method: 'DELETE', path: ITEM, status: 204 },
      responseBody: '',
    }),
    beforeReadExchange: ex({
      ...owner,
      // Track D1: collection_read_gate licenses only a durable delete, read back on the item (200 -> 404).
      ...{ exchangeId: 'before', seq: 5, method: 'GET', path: ITEM, status: 200 },
      responseJson: { id: 'wh_0', label: 'owner-set' },
    }),
    afterReadExchange: ex({
      ...owner,
      ...{ exchangeId: 'after', seq: 8, method: 'GET', path: ITEM, status: 404 },
      responseJson: { error: 'not_found' },
    }),
    anonExchanges: [
      ex({
        ...anon,
        ...{ exchangeId: 'anon', seq: 6, method: 'DELETE', path: ITEM, status: 401 },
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
