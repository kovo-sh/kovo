/**
 * Rung-1 (<1s) pins for KOVO-NEXT-BL-ZERO-DEBT-NONKERNEL: non-kernel role-word regexes and resource-prefix vocabulary
 * replaced by structure.
 *   - persona privilege tiers come only from an exact declared `PersonaPrivilege` (no role-word regex): any other
 *     spelling stays untyped (fail closed, premise-ineligible), and label memberships only ever demote;
 *   - typed-prefix resource ids are recognized by shape (alpha prefix, `_`, digit-bearing body), not a prefix list.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { classifyPersonaMetadata } from '../src/server/persona-privilege.ts'
import { isOpaqueResourceId } from '../src/server/resource-harvest.ts'

describe('persona privilege: exact declared enum, no role-word regex', () => {
  it('declared privileges keep the viewer < member < editor < admin = owner ladder', () => {
    const rank = (privilege: string) =>
      classifyPersonaMetadata({ handle: 'p', privilege, tenantRef: 't1' })
    assert.deepEqual(
      ['viewer', 'member', 'editor', 'admin', 'owner', 'ADMIN'].map(p => [
        rank(p).rank,
        rank(p).elevated,
        rank(p).typed,
      ]),
      [
        [0, false, true],
        [1, false, true],
        [2, false, true],
        [5, true, true],
        [5, true, true],
        [5, true, true],
      ],
    )
  })

  it('undeclared privilege spellings never confer a tier: untyped and non-elevated', () => {
    for (const privilege of ['superuser', 'service', 'staff', 'root', 'guest', 'super-admin']) {
      const cls = classifyPersonaMetadata({ handle: 'p', privilege, tenantRef: 't1' })
      assert.equal(cls.typed, false, privilege)
      assert.equal(cls.elevated, false, privilege)
    }
  })

  it('label memberships only demote: an all-admin multi-membership label is multi_tenant, never elevated', () => {
    const cls = classifyPersonaMetadata({
      handle: 'p',
      roleLabel: 'memberships=admin:org_a,owner:org_b',
    })
    assert.equal(cls.tier, 'multi_tenant')
    assert.equal(cls.elevated, false)
    assert.deepEqual(cls.tenants.sort(), ['org_a', 'org_b'])
  })

  it('membership pairs orient by the declared privilege side, role-first otherwise', () => {
    const tenantsOf = (roleLabel: string) =>
      classifyPersonaMetadata({ handle: 'p', roleLabel }).tenants.sort()
    assert.deepEqual(tenantsOf('memberships=org_a:admin,org_b:viewer'), ['org_a', 'org_b'])
    assert.deepEqual(tenantsOf('memberships=admin:org_a,viewer:org_b'), ['org_a', 'org_b'])
    assert.deepEqual(tenantsOf('memberships=org_a:user,org_b:member'), ['org_a', 'org_b'])
  })

  it('a revoked label demotes every non-elevated or undeclared privilege, never a declared admin', () => {
    assert.equal(
      classifyPersonaMetadata({ handle: 'p', privilege: 'member', roleLabel: 'revoked' })
        .revokedStale,
      true,
    )
    assert.equal(
      classifyPersonaMetadata({ handle: 'p', privilege: 'superuser', roleLabel: 'revoked' })
        .revokedStale,
      true,
    )
    assert.equal(
      classifyPersonaMetadata({ handle: 'p', privilege: 'admin', roleLabel: 'revoked' })
        .revokedStale,
      false,
    )
  })
})

describe('resource harvest: typed-prefix ids by shape', () => {
  it('any alpha type prefix with a digit-bearing body is an opaque id', () => {
    for (const id of ['cus_9fQ2xk', 'invoice_42', 'seat_7Hk2', 'subscription_00a1', 'p_12']) {
      assert.equal(isOpaqueResourceId(id), true, id)
    }
  })

  it('short digit-free slugs are not typed-prefix ids', () => {
    for (const id of ['org_acme', 'tenant_x', 'team_alpha', 'usr_abcdef']) {
      assert.equal(isOpaqueResourceId(id), false, id)
    }
  })
})

describe('persona tenants: structural label shapes, no tenant wordlist', () => {
  const tenantsOf = (input: Parameters<typeof classifyPersonaMetadata>[0]) =>
    classifyPersonaMetadata(input).tenants.sort()

  it('one declared-privilege pair fixes the role column for the whole membership list', () => {
    assert.deepEqual(
      tenantsOf({ handle: 'p', roleLabel: 'memberships=org_a:guest,org_b:viewer' }),
      ['org_a', 'org_b'],
    )
    assert.deepEqual(
      tenantsOf({ handle: 'p', roleLabel: 'memberships=guest:org_a,viewer:org_b' }),
      ['org_a', 'org_b'],
    )
    assert.deepEqual(tenantsOf({ handle: 'p', memberships: ['org_a:guest', 'org_b:admin'] }), [
      'org_a',
      'org_b',
    ])
    // No declared side anywhere: role-first, the kernel membership grammar.
    assert.deepEqual(tenantsOf({ handle: 'p', roleLabel: 'memberships=guest:org_a,staff:org_b' }), [
      'org_a',
      'org_b',
    ])
  })

  it('a key=value annotation is metadata whatever the key; (tenant) / [tenant] shapes stay tenant facts', () => {
    assert.deepEqual(
      tenantsOf({ handle: 'p', roleLabel: 'member [slug=acme] id=7 email=a@b.example' }),
      [],
    )
    assert.deepEqual(tenantsOf({ handle: 'p', roleLabel: 'member (org-a) [org_c]' }), [
      'org_a',
      'org_c',
    ])
    const cls = classifyPersonaMetadata({ handle: 'p', roleLabel: 'email=a@b.example, id=x:y' })
    assert.equal(cls.multiTenant, false)
  })

  it('declared privilege names and "no tenant" sentinels are never tenants', () => {
    assert.deepEqual(
      tenantsOf({ handle: 'p', roleLabel: 'viewer (admin) [anon]', tenants: ['public', 'org_a'] }),
      ['org_a'],
    )
  })
})
