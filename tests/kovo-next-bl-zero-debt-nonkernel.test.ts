/**
 * Rung-1 (<1s) pins for KOVO-NEXT-BL-ZERO-DEBT-NONKERNEL: non-kernel role-word regexes and resource-prefix vocabulary
 * replaced by structure.
 *   - persona privilege tiers come only from an exact declared `PersonaPrivilege` (no role-word regex): any other
 *     spelling stays untyped (fail closed, premise-ineligible), and typed memberships only ever demote;
 *   - tenants and revocation come only from typed fields: a display label or handle is never parsed for either;
 *   - typed-prefix resource ids are recognized by shape (alpha prefix, `_`, digit-bearing body), not a prefix list.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  classifyPersonaMetadata,
  isDefaultLowPrivPersona,
  personaAccessMatrix,
} from '../src/server/persona-privilege.ts'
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

  it('typed memberships only demote: an all-admin multi-membership is multi_tenant, never elevated', () => {
    for (const memberships of [
      ['admin:org_a', 'owner:org_b'],
      { org_a: 'admin', org_b: 'owner' },
      [
        { tenant: 'org_a', role: 'admin' },
        { tenant: 'org_b', role: 'owner' },
      ],
    ]) {
      const cls = classifyPersonaMetadata({ handle: 'p', privilege: 'admin', memberships })
      assert.equal(cls.tier, 'multi_tenant')
      assert.equal(cls.elevated, false)
      assert.deepEqual(cls.tenants.sort(), ['org_a', 'org_b'])
    }
  })

  it('typed revocation demotes every privilege, a declared admin included', () => {
    for (const privilege of ['member', 'superuser', 'admin', null]) {
      const cls = classifyPersonaMetadata({ handle: 'p', privilege, authState: 'revoked' })
      assert.equal(cls.revokedStale, true, String(privilege))
      assert.equal(cls.elevated, false, String(privilege))
    }
    assert.equal(classifyPersonaMetadata({ handle: 'p', privilege: 'revoked' }).revokedStale, true)
    assert.equal(
      classifyPersonaMetadata({ handle: 'p', privilege: 'admin', authState: 'active' }).elevated,
      true,
    )
  })

  it('lifecycle words in a label or handle are display text: an untyped persona stays untyped', () => {
    const cls = classifyPersonaMetadata({
      handle: 'revoked-user',
      roleLabel: 'former admin (acme)',
    })
    assert.deepEqual(
      [cls.typed, cls.elevated, cls.revokedStale, cls.tenants],
      [false, false, false, []],
    )
    assert.equal(isDefaultLowPrivPersona(cls), false)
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

describe('persona tenants: typed fields only, never label text', () => {
  const tenantsOf = (input: Parameters<typeof classifyPersonaMetadata>[0]) =>
    classifyPersonaMetadata(input).tenants.sort()

  it('one declared-privilege pair fixes the role column for the whole typed membership list', () => {
    for (const memberships of [
      ['org_a:guest', 'org_b:admin'],
      ['guest:org_a', 'viewer:org_b'],
      // No declared side anywhere: role-first, the kernel membership grammar.
      ['guest:org_a', 'staff:org_b'],
    ])
      assert.deepEqual(tenantsOf({ handle: 'p', memberships }), ['org_a', 'org_b'])
  })

  it('no label shape names a tenant, a membership or a tier', () => {
    for (const roleLabel of [
      'member (org-a) [org_c]',
      'memberships=admin:org_a,owner:org_b',
      'admin@org_a, viewer@org_b',
      'member [slug=acme] id=7 email=a@b.example',
    ]) {
      const cls = classifyPersonaMetadata({ handle: 'p', roleLabel })
      assert.deepEqual(
        [cls.tenants, cls.multiTenant, cls.typed, cls.elevated],
        [[], false, false, false],
        roleLabel,
      )
      assert.deepEqual(tenantsOf({ handle: 'p', roleLabel, tenantRef: 'globex' }), ['globex'])
    }
  })

  it('personas whose tenants sit only in labels never make the access matrix cross-tenant ready', () => {
    const labelled = [
      { handle: 'a', privilege: 'member', roleLabel: 'member (org_a)' },
      { handle: 'b', privilege: 'member', roleLabel: 'member (org_b)' },
    ]
    const matrix = personaAccessMatrix(labelled)
    assert.equal(matrix.crossTenantReady, false)
    assert.deepEqual(
      matrix.personas.map(p => p.gap),
      ['tenant', 'tenant'],
    )
    const typed = labelled.map((p, i) => ({ ...p, tenantRef: `org_${i}` }))
    assert.equal(personaAccessMatrix(typed).crossTenantReady, true)
  })

  it('declared privilege names and "no tenant" sentinels are never tenants', () => {
    assert.deepEqual(tenantsOf({ handle: 'p', tenants: ['admin', 'anon', 'public', 'org_a'] }), [
      'org_a',
    ])
  })
})
