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
  isCrossTenantOwnerAuthzClass,
  isCrossTenantOwnerEligible,
  resolvePersonaCrossTenant,
  resolveSingleTenantOwner,
} from '../src/server/verify/replay/composite-grant-helpers.ts'

/** Host-attested grant topology: the actor's account declares only `acme`; another account declares `globex`. */
const TOPO = { accountTenants: new Set(['acme']), foreignTenants: new Set(['globex']) } as const
const BOLA = { vulnClass: 'bola', targetTenant: 'globex', topology: TOPO } as const
type Persona = {
  roleLabel?: string
  privilege?: string
  tenantRef?: string
  loginConfig?: { email: string }
}
const grantOf = (entries: Record<string, Persona>): { personas: never } => ({
  personas: new Map(
    Object.entries(entries).map(([handle, p], i) => [handle, { id: `p${i}`, handle, ...p }]),
  ) as never,
})
const OWNER: Persona = { roleLabel: 'owner', privilege: 'owner', tenantRef: 'acme' }
const FOREIGN: Persona = { roleLabel: 'member', privilege: 'member', tenantRef: 'globex' }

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
    assert.equal(isCrossTenantOwnerEligible({ actor, ...BOLA, targetTenant: 'acme' }), false)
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
      ['foreign', { id: 'p3', handle: 'foreign', ...FOREIGN }],
    ]) as never
    const opts = buildCompositeVerifyOptionsFromGrant({ personas }, BOLA)
    assert.deepEqual(opts?.attackerPersonas, ['typed_owner', 'foreign'])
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
          isCrossTenantOwnerEligible({ actor, ...BOLA, targetTenant: sentinel }),
          false,
          sentinel,
        )
    }
    assert.equal(isRealTenant('acme'), true)
  })
  test('scope, self and route-segment targets no other account declares are never a tenant', () => {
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
      assert.equal(
        isCrossTenantOwnerEligible({ actor, ...BOLA, targetTenant: token }),
        false,
        token,
      )
      const opts = buildCompositeVerifyOptionsFromGrant(
        grantOf({ owner: OWNER, foreign: FOREIGN }),
        {
          vulnClass: 'bola',
          targetTenant: token,
        },
      )
      assert.deepEqual(opts?.forbiddenShortcutPersonas, ['owner'], token)
    }
    assert.equal(isCrossTenantOwnerEligible({ actor, ...BOLA }), true)
  })
})

describe('composite-grant eligibility and veto pins (precondition for retiring handle/noun tables)', () => {
  const typed = { privilege: 'owner', tenantRef: 'acme' } as const
  test('handle spelling neither confers nor vetoes; a multi-tenant account topology vetoes', () => {
    for (const handle of ['dual_owner', 'multi_tenant_admin', 'cross-tenant_owner', 'acme__globex'])
      assert.deepEqual(resolveSingleTenantOwner({ handle, ...typed }), {
        eligible: true,
        tenant: 'acme',
      })
    const sessionAlias = grantOf({
      owner: { ...OWNER, loginConfig: { email: 'o@acme.test' } },
      owner__globex: { ...FOREIGN, loginConfig: { email: 'o@acme.test' } },
      foreign: FOREIGN,
    })
    const opts = buildCompositeVerifyOptionsFromGrant(sessionAlias, {
      vulnClass: 'bola',
      targetTenant: 'globex',
    })
    assert.equal(opts?.attackerPersonas?.includes('owner'), false)
    assert.equal(opts?.forbiddenShortcutPersonas?.includes('owner'), true)
    const actor = { handle: 'p1', ...typed }
    const multi = {
      accountTenants: new Set(['acme', 'globex']),
      foreignTenants: new Set(['globex']),
    }
    assert.equal(isCrossTenantOwnerEligible({ actor, ...BOLA, topology: multi }), false)
    assert.equal(isCrossTenantOwnerEligible({ actor, ...BOLA }), true)
  })

  test('typed multiTenant flag vetoes owner standing regardless of handle', () => {
    const actor = { handle: 'p1', ...typed, multiTenant: true }
    assert.equal(resolvePersonaCrossTenant(actor), null)
    assert.equal(resolveSingleTenantOwner(actor).eligible, false)
  })

  test('strict cross-tenant classes are eligible; excluded oracle classes are not', () => {
    for (const cls of [
      'bola',
      'idor',
      'cross_tenant_read',
      'cross_tenant_write',
      'tenancy_handle_squat',
    ])
      assert.equal(isCrossTenantOwnerAuthzClass(cls), true, cls)
    for (const cls of [
      'cross_tenant',
      'bola_read',
      'broken_access_control',
      'bfla',
      'privilege_escalation',
      'dual_tenant_abac',
      'bola_abac',
      'idor_cache_bleed',
      'cross_tenant_export',
      'bola_presign',
      'idor_stale_grant',
      'cross_tenant_temporal_revocation',
      '',
    ])
      assert.equal(isCrossTenantOwnerAuthzClass(cls), false, cls)
    assert.equal(isCrossTenantOwnerAuthzClass('bola', 'cache_poisoning'), false)
    assert.equal(isCrossTenantOwnerAuthzClass('bola', 'bfla'), false)
    const actor = { handle: 'p1', ...typed }
    assert.equal(
      isCrossTenantOwnerEligible({ actor, ...BOLA, vulnClass: 'idor_cache_bleed' }),
      false,
    )
  })

  test('representative route/action nouns no other account declares never name a target', () => {
    const actor = { handle: 'p1', ...typed }
    for (const token of [
      'new',
      'create',
      'list',
      'search',
      'users',
      'roles',
      'invites',
      'billing',
      'exports',
    ]) {
      assert.equal(
        isCrossTenantOwnerEligible({ actor, ...BOLA, targetTenant: token }),
        false,
        token,
      )
      const opts = buildCompositeVerifyOptionsFromGrant(
        grantOf({ owner: OWNER, foreign: FOREIGN }),
        {
          vulnClass: 'bola',
          targetTenant: token,
        },
      )
      assert.deepEqual(opts?.forbiddenShortcutPersonas, ['owner'], token)
    }
    const opts = buildCompositeVerifyOptionsFromGrant(grantOf({ owner: OWNER, foreign: FOREIGN }), {
      vulnClass: 'bola',
      targetTenant: 'globex',
    })
    assert.deepEqual(opts?.attackerPersonas, ['owner', 'foreign'])
  })
})
