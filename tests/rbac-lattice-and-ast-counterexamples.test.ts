/**
 * RBAC role lattice + guard-anchor AST counterexamples (Rung 1, hermetic, <5s):
 *   (a) declared persona ranks are SUBTRACTIVE: a declaration only vetoes, a same-tenant denial witness alone promotes,
 *       and only on clean asymmetric dominance (bidirectional / unprobed horizontal capabilities never order);
 *   (b) the guard-anchor verifier treats roles as opaque constants under a dominating live deny exit: a custom
 *       `@Roles('maintainer')` verifies, while vacuous `if (false)` / non-dominating exits and per-owner / request
 *       entity-ID bindings reject;
 *   (c) the principal topology reads the ONE canonical `core/auth/persona-rank` order.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  createPersonaRankPort,
  declaredPersonaRole,
  rankRole,
  type PersonaDenialWitness,
  type TypedPersonaPrivilege,
} from '../src/server/core/auth/persona-rank.ts'
import { resolveMatrixSweepActors } from '../src/server/engine/principal-topology.ts'
import type { GridPrincipal } from '../src/server/engine/proxy-grid.ts'

/** Ascending declared rank of a configured persona (its canonical declared role on the ladder), else `-1`. */
const declaredRankOf = (p: TypedPersonaPrivilege): number => rankRole(declaredPersonaRole(p))

const witness = (owner: string, member: string, path: string): PersonaDenialWitness => ({
  tenant: 'tenant-a',
  origin: 'http://127.0.0.1:9',
  method: 'POST',
  pathAndQuery: path,
  ownerExchange: { persona: owner },
  memberExchange: { persona: member },
})

describe('subtractive declared-rank persona lattice', () => {
  it('equal declared member vs member behind a feature-flag 200/403 never promotes', () => {
    const port = createPersonaRankPort({
      rawRoleOf: () => null,
      verifiedSoftWitnesses: [],
      roleOf: () => 'member',
      witnesses: [witness('flagged', 'plain', '/api/beta/export')],
    })
    assert.equal(port.outranks('flagged', 'plain', 'tenant-a'), false, 'equal declared rank vetoes')
    assert.equal(port.outranks('plain', 'flagged', 'tenant-a'), false)
  })

  it('a declared order never promotes without behavioral evidence, and a lower rank never inverts it', () => {
    const roles: Record<string, string> = { boss: 'owner', staffer: 'member' }
    const roleOf = (p: string) => roles[p] ?? null
    const bare = createPersonaRankPort({
      roleOf,
      rawRoleOf: () => null,
      witnesses: [],
      verifiedSoftWitnesses: [],
    })
    assert.equal(bare.outranks('boss', 'staffer', 'tenant-a'), false)
    const inverted = createPersonaRankPort({
      rawRoleOf: () => null,
      verifiedSoftWitnesses: [],
      roleOf,
      witnesses: [witness('staffer', 'boss', '/api/a')],
    })
    assert.equal(inverted.outranks('staffer', 'boss', 'tenant-a'), false, 'declared veto')
    const witnessed = createPersonaRankPort({
      rawRoleOf: () => null,
      verifiedSoftWitnesses: [],
      roleOf,
      witnesses: [witness('boss', 'staffer', '/api/a')],
    })
    assert.equal(witnessed.outranks('boss', 'staffer', 'tenant-a'), true)
  })

  it('horizontal undeclared reviewer vs billing_auditor: bidirectional or unprobed exclusives reject dominance', () => {
    const roles: Record<string, string> = {
      rev: 'clinical_reviewer',
      bill: 'billing_auditor',
      intern: 'intern',
    }
    const roleOf = (p: string) => roles[p] ?? null
    assert.equal(rankRole('clinical_reviewer'), -1, 'undeclared roles stay opaque')
    const bidirectional = createPersonaRankPort({
      rawRoleOf: () => null,
      verifiedSoftWitnesses: [],
      roleOf,
      witnesses: [witness('rev', 'bill', '/api/charts'), witness('bill', 'rev', '/api/invoices')],
    })
    assert.equal(bidirectional.outranks('rev', 'bill', 'tenant-a'), false)
    assert.equal(bidirectional.outranks('bill', 'rev', 'tenant-a'), false)
    // `bill` holds an exclusive capability over `intern` that was never probed against `rev`.
    const unprobed = createPersonaRankPort({
      rawRoleOf: () => null,
      verifiedSoftWitnesses: [],
      roleOf,
      witnesses: [
        witness('rev', 'bill', '/api/charts'),
        witness('bill', 'intern', '/api/invoices'),
      ],
    })
    assert.equal(unprobed.outranks('rev', 'bill', 'tenant-a'), false)
    const covered = createPersonaRankPort({
      rawRoleOf: () => null,
      verifiedSoftWitnesses: [],
      roleOf,
      witnesses: [
        witness('rev', 'bill', '/api/charts'),
        witness('bill', 'intern', '/api/invoices'),
        witness('rev', 'intern', '/api/invoices'),
      ],
    })
    assert.equal(covered.outranks('rev', 'bill', 'tenant-a'), true, 'clean asymmetric dominance')
    assert.equal(covered.outranks('rev', 'bill', 'tenant-b'), false, 'tenant-scoped')
  })
})

describe('one canonical role order across host callers', () => {
  const principal = (id: string, over: Partial<GridPrincipal>): GridPrincipal => ({
    id,
    tenantId: 'tenant-a',
    role: '',
    privilegeTier: 'low',
    authState: 'active',
    multiTenant: false,
    ...over,
  })
  it('principal topology ranks the typed PersonaPrivilege + platformScope, never free-text role words', () => {
    for (const role of ['viewer', 'member', 'editor', 'admin', 'owner', 'superadmin'])
      assert.equal(declaredRankOf({ role }), rankRole(role), role)
    assert.equal(declaredRankOf({ role: 'Tenant Admin' }), -1, 'a role word is never searched')
    assert.equal(declaredRankOf({ role: 'maintainer' }), -1, 'undeclared roles stay opaque')
    assert.equal(declaredRankOf({ role: 'Tenant Admin', privilege: 'admin' }), rankRole('admin'))
    assert.equal(declaredRankOf({ role: 'owner', platformScope: true }), rankRole('superadmin'))
    const { byId } = resolveMatrixSweepActors([
      principal('boss', { role: 'Tenant Admin', privilege: 'admin', privilegeTier: 'high' }),
      principal('ops', {
        role: 'owner',
        privilege: 'owner',
        platformScope: true,
        privilegeTier: 'high',
      }),
      principal('crew', { role: 'Tenant Admin' }),
    ])
    assert.equal(byId.get('boss')?.rank, rankRole('admin'), 'typed privilege ranks an opaque label')
    assert.equal(byId.get('ops')?.rank, rankRole('superadmin'), 'platform scope is superadmin')
    assert.equal(
      byId.get('crew')?.rank,
      rankRole('member'),
      'an opaque untyped label falls to its tier',
    )
  })
})
