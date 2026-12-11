/**
 * Cross-tenant owner eligibility resolves persona tenant and owner standing only from typed identity
 * (`privilege` / `tenantRef`) and role-label memberships through the authoritative classifiers. Handle
 * spelling never names a tenant, untyped personas are never owners, and any typed authority other than a
 * tenant-scoped owner/admin role (global/platform/service) is never a single-tenant owner (fail closed).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { isRealTenant } from '../src/server/core/auth/unauthenticated-persona.ts'
import {
  buildCompositeVerifyOptionsFromGrant,
  isCrossTenantOwnerEligible,
  resolvePersonaCrossTenant,
  resolveSingleTenantOwner,
} from '../src/server/verify/replay/composite-grant-helpers.ts'

const BOLA = { vulnClass: 'bola', targetTenant: 'globex' } as const

describe('cross-tenant persona tenant resolution', () => {
  test('handle spelling never names a tenant', () => {
    assert.equal(resolvePersonaCrossTenant({ handle: 'org_acme_owner' }), null)
    assert.equal(resolvePersonaCrossTenant({ handle: 'admin_tenant_acme' }), null)
  })

  test('typed tenantRef and role-label memberships still resolve a single tenant', () => {
    assert.equal(resolvePersonaCrossTenant({ handle: 'org_acme_owner', tenantRef: 'acme' }), 'acme')
    assert.equal(resolvePersonaCrossTenant({ handle: 'p1', roleLabel: 'owner (acme)' }), 'acme')
    assert.equal(resolvePersonaCrossTenant({ handle: 'p1', tenants: ['acme', 'globex'] }), null)
  })
})

describe('single-tenant owner eligibility', () => {
  test('typed owner/admin with a typed tenant is eligible', () => {
    assert.deepEqual(
      resolveSingleTenantOwner({ handle: 'p1', privilege: 'owner', tenantRef: 'acme' }),
      {
        eligible: true,
        tenant: 'acme',
      },
    )
    assert.equal(
      resolveSingleTenantOwner({ handle: 'p1', privilege: 'admin', tenantRef: 'acme' }).eligible,
      true,
    )
  })

  test('untyped label or handle never confers owner standing', () => {
    for (const actor of [
      { handle: 'org_acme_owner' },
      { handle: 'p1', roleLabel: 'owner (acme)' },
      { handle: 'p1', role: 'admin', tenantRef: 'acme' },
    ]) {
      assert.deepEqual(
        resolveSingleTenantOwner(actor),
        { eligible: false, tenant: null },
        JSON.stringify(actor),
      )
    }
  })

  test('typed global/platform/service authority is never a single-tenant owner', () => {
    for (const privilege of [
      'superadmin',
      'super-admin',
      'platform_admin',
      'root',
      'service',
      'staff',
      'admin*',
    ]) {
      const owner = resolveSingleTenantOwner({ handle: 'p1', privilege, tenantRef: 'acme' })
      assert.deepEqual(owner, { eligible: false, tenant: null }, privilege)
    }
  })

  test('revoked annotations veto a typed admin; wildcard scope vetoes', () => {
    const revoked = [
      { handle: 'p1', privilege: 'admin', tenantRef: 'acme', roleLabel: 'admin (revoked)' },
      { handle: 'former_admin', privilege: 'admin', tenantRef: 'acme' },
      { handle: 'p1', privilege: 'admin', tenantRef: 'acme', authState: 'revoked' },
      { handle: 'p1', privilege: 'admin', tenantRef: '*' },
    ]
    for (const actor of revoked)
      assert.equal(resolveSingleTenantOwner(actor).eligible, false, JSON.stringify(actor))
  })

  test('isCrossTenantOwnerEligible requires typed owner and a different target tenant', () => {
    const actor = { handle: 'p1', privilege: 'owner', tenantRef: 'acme' }
    assert.equal(isCrossTenantOwnerEligible({ actor, ...BOLA }), true)
    assert.equal(
      isCrossTenantOwnerEligible({ actor, vulnClass: 'bola', targetTenant: 'acme' }),
      false,
    )
    assert.equal(
      isCrossTenantOwnerEligible({ actor: { handle: 'org_acme_owner' }, ...BOLA }),
      false,
    )
  })
})

describe('grant-derived composite verify options', () => {
  test('only a typed single-tenant owner is promoted to attacker under a cross-tenant context', () => {
    const personas = new Map([
      [
        'typed_owner',
        {
          id: 'p1',
          handle: 'typed_owner',
          roleLabel: 'owner',
          privilege: 'owner',
          tenantRef: 'acme',
        },
      ],
      ['org_acme_owner', { id: 'p2', handle: 'org_acme_owner', roleLabel: 'owner' }],
    ]) as never
    const opts = buildCompositeVerifyOptionsFromGrant({ personas }, BOLA)
    assert.deepEqual(opts?.attackerPersonas, ['typed_owner'])
    assert.deepEqual(opts?.forbiddenShortcutPersonas, ['org_acme_owner'])
  })
})

describe('no-tenant sentinels read the shared core table', () => {
  test('sentinel tenantRefs and claimed targets never resolve a tenant (shared isRealTenant)', () => {
    for (const sentinel of [
      '',
      ' ',
      'unresolved',
      'Unknown',
      'public',
      'none',
      'NULL',
      'undefined',
      'anon',
      'anonymous',
    ]) {
      assert.equal(isRealTenant(sentinel), false, sentinel)
      assert.equal(resolvePersonaCrossTenant({ handle: 'p1', tenantRef: sentinel }), null, sentinel)
      assert.equal(
        resolveSingleTenantOwner({ handle: 'p1', privilege: 'owner', tenantRef: sentinel })
          .eligible,
        false,
        sentinel,
      )
      const actor = { handle: 'p1', privilege: 'owner', tenantRef: 'acme' }
      if (sentinel.trim() !== '')
        assert.equal(
          isCrossTenantOwnerEligible({ actor, vulnClass: 'bola', targetTenant: sentinel }),
          false,
          sentinel,
        )
    }
    assert.equal(isRealTenant('acme'), true)
  })
  test('scope, self and route-segment tokens stay non-tenants for cross-tenant owner predicates', () => {
    const actor = { handle: 'p1', privilege: 'owner', tenantRef: 'acme' }
    for (const token of [
      'global',
      'All',
      'any',
      'system',
      'shared',
      'default',
      'me',
      'self',
      'current',
      'settings',
      'members',
    ]) {
      assert.equal(resolvePersonaCrossTenant({ handle: 'p1', tenantRef: token }), null, token)
      assert.equal(
        isCrossTenantOwnerEligible({ actor, vulnClass: 'bola', targetTenant: token }),
        false,
        token,
      )
    }
    assert.equal(
      isCrossTenantOwnerEligible({ actor, vulnClass: 'bola', targetTenant: 'globex' }),
      true,
    )
  })
})
