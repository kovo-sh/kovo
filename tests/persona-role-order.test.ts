import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import type { IntraTenantRbacExchange } from '../src/server/kernel/index.ts'
import {
  createPersonaRoleOrder,
  resolveHostRole,
} from '../src/server/verify/inline/persona-role-order.ts'

const persona = (over: Partial<ResolvedPersona>): ResolvedPersona => ({
  id: 'p1',
  handle: 'p1',
  roleLabel: '',
  originAllowlist: [],
  authKind: 'bearer',
  headerName: null,
  secret: 's',
  canaryMarkers: [],
  ...over,
})

const ex = (
  id: string,
  seq: number,
  actor: string,
  role: string | null,
  status: number,
): IntraTenantRbacExchange => ({
  exchangeId: id,
  seq,
  origin: 'http://127.0.0.1:4010',
  method: 'GET',
  path: '/api/reports',
  requestHeaders: { authorization: `Bearer ${actor}` },
  status,
  ...(status === 200
    ? {
        responseJson: { items: [{ id: 'r-001', title: 'quarterly' }] },
        responseBody: '{"items":[{"id":"r-001","title":"quarterly"}]}',
      }
    : { responseBody: '' }),
  actorPersona: actor,
  actorTenant: 'acme',
  actorRole: role,
})

test('host role comes from the typed privilege or role-label membership, never from handle spelling', () => {
  assert.deepEqual(resolveHostRole(persona({ handle: 'x', privilege: 'owner' })), {
    role: 'owner',
    roleRank: 4,
  })
  assert.deepEqual(resolveHostRole(persona({ handle: 'x', roleLabel: 'admin@acme' })), {
    role: 'admin',
    roleRank: 3,
  })
  assert.deepEqual(resolveHostRole(persona({ handle: 'admin_acme' })), { role: null, roleRank: -1 })
})

test('declared kernel ranks order personas; a declared lower rank is never lifted by observation', () => {
  const witnesses = [
    { tenant: 'acme', ownerExchange: { persona: 'mia' }, memberExchange: { persona: 'oli' } },
  ]
  const outranks = createPersonaRoleOrder({
    exchanges: [],
    tenant: 'acme',
    beforeSeq: 10,
    witnesses,
  })
  assert.equal(
    outranks({ persona: 'oli', role: 'admin' }, { persona: 'mia', role: 'member' }),
    true,
  )
  assert.equal(
    outranks({ persona: 'mia', role: 'member' }, { persona: 'oli', role: 'admin' }),
    false,
  )
  assert.equal(
    outranks({ persona: 'mia', role: 'admin' }, { persona: 'mia', role: 'member' }),
    false,
    'same principal',
  )
  assert.equal(
    outranks({ persona: null, role: 'owner' }, { persona: 'mia', role: 'member' }),
    false,
    'anonymous',
  )
})

test('an unranked role orders only by a same-tenant denial witness or observed capability dominance', () => {
  const witnesses = [
    { tenant: 'acme', ownerExchange: { persona: 'kai' }, memberExchange: { persona: 'mia' } },
  ]
  const byWitness = createPersonaRoleOrder({
    exchanges: [],
    tenant: 'acme',
    beforeSeq: 10,
    witnesses,
  })
  assert.equal(
    byWitness({ persona: 'kai', role: 'auditor' }, { persona: 'mia', role: 'member' }),
    true,
  )
  assert.equal(
    byWitness({ persona: 'mia', role: 'member' }, { persona: 'kai', role: 'auditor' }),
    false,
  )
  const otherTenant = createPersonaRoleOrder({
    exchanges: [],
    tenant: 'globex',
    beforeSeq: 10,
    witnesses,
  })
  assert.equal(
    otherTenant({ persona: 'kai', role: 'auditor' }, { persona: 'mia', role: 'member' }),
    false,
  )

  const observed = [ex('e1', 1, 'mia', 'member', 403), ex('e2', 2, 'kai', 'auditor', 200)]
  const byLattice = createPersonaRoleOrder({
    exchanges: observed,
    tenant: 'acme',
    beforeSeq: 10,
    witnesses: [],
  })
  assert.equal(
    byLattice({ persona: 'kai', role: 'auditor' }, { persona: 'mia', role: 'member' }),
    true,
  )
  assert.equal(
    byLattice({ persona: 'mia', role: 'member' }, { persona: 'kai', role: 'auditor' }),
    false,
  )
  const prePrecedence = createPersonaRoleOrder({
    exchanges: observed,
    tenant: 'acme',
    beforeSeq: 2,
    witnesses: [],
  })
  assert.equal(
    prePrecedence({ persona: 'kai', role: 'auditor' }, { persona: 'mia', role: 'member' }),
    false,
    'evidence at or after the probe never orders principals',
  )
  const unobserved = createPersonaRoleOrder({
    exchanges: [],
    tenant: 'acme',
    beforeSeq: 10,
    witnesses: [],
  })
  assert.equal(
    unobserved({ persona: 'kai', role: 'auditor' }, { persona: 'mia', role: 'member' }),
    false,
    'fail closed',
  )
})
