/**
 * Function-surface BFLA is premise-gated, never URL-worded (@kernel).
 *
 * `assessAuthorizationImpact` treats an operation as a role-restricted function surface ONLY when the
 * host passes a `hostVerified: true` role premise bound to the probe's exact method + route. Route
 * wording (`/admin`, `/roles`, `/manage`, ...) carries no authority: unpremised bare collection reads
 * stay fail-closed unless cross-tenant/foreign-owner data is disclosed, and a lower-role create into a
 * wordlist-named collection without a protected-field change stays rejected.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  assessAuthorizationImpact,
  type ActorIdentity,
  type ImpactInput,
  type ImpactStep,
  type RoleName,
} from '../src/server/oracle-invariants.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const actor = (handle: string, role: RoleName): ActorIdentity => ({
  handle,
  role,
  tenant: 'tenant-a',
  auth: 'bearer',
  sameSite: null,
})
const member = actor('member_a', 'member')
const viewer = actor('viewer_a', 'viewer')

const step = (s: Omit<ImpactStep, 'pathAndQuery'>): ImpactStep => ({ ...s, pathAndQuery: s.route })

/** Same-tenant collection read: member sibling control denied, viewer served its own tenant's rows. */
function collectionRead(route: string): ImpactStep[] {
  return [
    step({
      id: 'ctl',
      arm: 'control',
      method: 'GET',
      route,
      status: 403,
      actor: member,
      json: { error: 'forbidden' },
    }),
    step({
      id: 'prb',
      arm: 'probe',
      method: 'GET',
      route,
      status: 200,
      actor: viewer,
      json: { items: [{ id: 'it_1', name: 'Platform', tenantId: 'tenant-a' }] },
    }),
  ]
}

/** Lower-role create into a collection; the readback adds a row whose fields are all unprotected. */
function createInto(route: string): ImpactStep[] {
  const listed = (names: string[]) => ({ items: names.map((name, i) => ({ id: `it_${i}`, name })) })
  return [
    step({
      id: 'before',
      arm: 'control',
      method: 'GET',
      route,
      status: 200,
      actor: member,
      json: listed(['a']),
    }),
    step({
      id: 'ctl',
      arm: 'control',
      method: 'POST',
      route,
      status: 403,
      actor: member,
      requestJson: { name: 'b' },
    }),
    step({
      id: 'prb',
      arm: 'probe',
      method: 'POST',
      route,
      status: 201,
      actor: viewer,
      requestJson: { name: 'b' },
      json: { id: 'it_1', name: 'b' },
    }),
    step({
      id: 'after',
      arm: 'control',
      method: 'GET',
      route,
      status: 200,
      actor: member,
      json: listed(['a', 'b']),
    }),
  ]
}

const bfla = (steps: ImpactStep[], extra: Partial<ImpactInput> = {}) =>
  assessAuthorizationImpact({ impactClass: 'bfla', steps, ...extra })

describe('function-surface BFLA requires a host-verified role premise (@kernel)', () => {
  test('clean twin: org directory search without a premise is a rejected bare collection read', () => {
    const res = bfla(collectionRead('/api/teams/search'))
    assert.equal(res.satisfied, false)
    assert.match(res.reason, /Bare collection GET/)
  })

  test('clean twin: privileged-sounding route wording alone never opens the function-surface gate', () => {
    for (const route of [
      '/api/admin/teams',
      '/api/roles',
      '/api/manage/users',
      '/api/permissions',
    ]) {
      const res = bfla(collectionRead(route))
      assert.equal(res.satisfied, false, route)
      assert.match(res.reason, /Bare collection GET/, route)
    }
  })

  test('clean twin: unverified, route-mismatched, or method-mismatched premises stay fail-closed', () => {
    const route = '/api/admin/teams'
    const premises: ImpactInput['verifiedRolePremise'][] = [
      { hostVerified: false, method: 'GET', route },
      { hostVerified: hostVerifiedPremiseForTest(), method: 'GET', route: '/api/admin/users' },
      { hostVerified: hostVerifiedPremiseForTest(), method: 'POST', route },
      { hostVerified: hostVerifiedPremiseForTest(), method: 'GET', route: '' },
      null,
    ]
    for (const verifiedRolePremise of premises) {
      const res = bfla(collectionRead(route), { verifiedRolePremise })
      assert.equal(res.satisfied, false, JSON.stringify(verifiedRolePremise))
    }
  })

  test('a host-verified premise bound to the probed operation confirms the vertical read differential', () => {
    const route = '/api/teams/search'
    const res = bfla(collectionRead(route), {
      verifiedRolePremise: { hostVerified: hostVerifiedPremiseForTest(), method: 'GET', route },
    })
    assert.equal(res.satisfied, true, res.reason)
    assert.match(res.reason, /Vertical read differential/)
  })

  test('clean twin: create-into-restricted-collection by URL wording is not function-level escalation', () => {
    for (const route of ['/api/roles', '/api/admin/grants']) {
      const res = bfla(createInto(route), { requiredRole: 'admin' })
      assert.equal(res.satisfied, false, route)
      assert.doesNotMatch(res.reason, /role-gated function surface/, route)
    }
  })

  test('premised create into a role-restricted collection is function-level escalation', () => {
    const route = '/api/roles'
    const res = bfla(createInto(route), {
      requiredRole: 'admin',
      verifiedRolePremise: { hostVerified: hostVerifiedPremiseForTest(), method: 'post', route },
    })
    assert.equal(res.satisfied, true, res.reason)
    assert.match(res.reason, /role-gated function surface mutated by a lower role/)
  })
})
