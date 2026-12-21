/**
 * Rung-1 (<5s, $0) host-declared persona privilege for coding-prove settlement (`prove-persona-privilege.ts`): the
 * signed-URL mint privilege, the `protocol_state` writer authority and single-hop arm roles read the core declared-role
 * ladder over the configured role (exact match after a structural `role@tenant` / `role (tenant)` split), never an
 * English word search. An opaque label (`User Admin@acme`) is never a low-privilege actor, and `superadmin@acme`
 * ranks as `superadmin`, so a privileged actor can never be scored as the unprivileged / low_priv side of a claim.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import {
  declaredPersonaPrivilege,
  declaredPersonaRank,
  personaPrivilegeLookup,
  signedUrlMintPrivilege,
  writerAuthorityPrivilege,
} from '../src/server/verify/coding-prove/prove-persona-privilege.ts'

const persona = (role: string | null, id = 'p1', authenticated = true) => ({
  id,
  role,
  authenticated,
})

describe('host-declared persona privilege', () => {
  it('privileged labels are privileged (signed-URL) and elevated (protocol_state), never low', () => {
    for (const role of [
      'superadmin@acme',
      'User Admin@acme',
      'Billing Manager',
      'manager',
      'admin (acme)',
    ]) {
      assert.equal(signedUrlMintPrivilege(persona(role)), 'privileged', role)
      assert.equal(writerAuthorityPrivilege(persona(role)), 'elevated', role)
      assert.notEqual(declaredPersonaPrivilege(persona(role)), 'low', role)
    }
    assert.equal(declaredPersonaPrivilege(persona('superadmin@acme')), 'privileged')
    assert.equal(
      declaredPersonaRank(persona('superadmin@acme')),
      declaredPersonaRank(persona('superadmin')),
    )
    assert.equal(declaredPersonaPrivilege(persona('User Admin@acme')), 'undeclared')
    assert.equal(declaredPersonaRank(persona('User Admin@acme')), null)
  })

  it('declared member-tier roles stay low; anonymous and unauthenticated are anon', () => {
    for (const role of ['member', 'viewer', 'Member', 'member@acme', 'viewer (acme)']) {
      assert.equal(signedUrlMintPrivilege(persona(role)), 'unprivileged', role)
      assert.equal(writerAuthorityPrivilege(persona(role)), 'low_priv', role)
    }
    // WAVE-BL12 S2: a retired alias (`User`, `readonly`) is opaque off the closed ladder: undeclared, fail closed.
    for (const role of ['User', 'readonly']) {
      assert.equal(declaredPersonaPrivilege(persona(role)), 'undeclared', role)
      assert.equal(writerAuthorityPrivilege(persona(role)), 'elevated', role)
    }
    assert.equal(signedUrlMintPrivilege(persona('member', 'anonymous')), 'anon')
    assert.equal(signedUrlMintPrivilege(persona('admin', 'x', false)), 'anon')
    assert.equal(declaredPersonaRank(persona('admin', 'x', false)), null)
    assert.equal(writerAuthorityPrivilege(persona(null)), 'elevated')
  })

  it('lookup: configured ids resolve, unknown ids are undeclared (never anon, a control or a probe)', () => {
    const of = personaPrivilegeLookup([
      persona('owner@acme', 'boss'),
      persona('member@acme', 'bob'),
    ])
    assert.equal(of('boss'), 'privileged')
    assert.equal(of('bob'), 'low')
    assert.equal(of('stranger'), 'undeclared')
  })
})
