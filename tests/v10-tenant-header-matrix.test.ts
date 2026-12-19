/**
 * V10 General Header-Carried Tenant Context (`x-team-id`, `x-org-id`, `x-workspace-id`, etc.).
 *
 * Covers `PersonaObjectLedger` tenant-context header allowlist recording, secret/auth rejection,
 * 32-entry cap per persona, and no entity-derived header guesses.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  MAX_TENANT_HEADERS_PER_PERSONA,
  PersonaObjectLedger,
} from '../src/server/engine/persona-object-ledger.ts'
import type { GridPrincipal } from '../src/server/engine/proxy-grid.ts'

const PRINCIPALS: readonly GridPrincipal[] = [
  {
    id: 'org_a_owner',
    tenantId: 'org-a',
    role: 'owner',
    privilegeTier: 'high',
    authState: 'active',
    multiTenant: true,
  },
  {
    id: 'org_b_owner',
    tenantId: 'org-b',
    role: 'owner',
    privilegeTier: 'high',
    authState: 'active',
    multiTenant: true,
  },
  {
    id: 'anon',
    tenantId: 'public',
    role: 'anon',
    privilegeTier: 'anon',
    authState: 'active',
    multiTenant: false,
  },
]
test('1: PersonaObjectLedger records only allowlisted non-secret tenant headers, caps at 32, and never derives from entities', () => {
  const ledger = new PersonaObjectLedger({ principals: PRINCIPALS })

  const added = ledger.recordObservedTenantHeaders('org_a_owner', {
    'X-Team-Id': 'team_org_a_01',
    'x-org-id': 'org_alpha_100',
    'x-workspace-id': 'ws_a_55',
    authorization: 'Bearer secret_jwt_token_value',
    cookie: 'session=secret_cookie_123',
    'x-api-key': 'sk_live_0000000000000000000000',
    'x-auth-token': 'tok_should_never_be_stored',
    'x-csrf-token': 'csrf_should_never_be_stored',
    'x-tenant-id': 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjMifQ.sig',
    'x-project-id': 'Bearer should_be_rejected',
    'x-account-id': 'default',
  })

  assert.equal(added, 3)
  const stored = ledger.listTenantHeaders('org_a_owner')
  assert.deepEqual(
    stored.map(h => [h.headerName, h.value, h.source]),
    [
      ['x-org-id', 'org_alpha_100', 'observed_header'],
      ['x-team-id', 'team_org_a_01', 'observed_header'],
      ['x-workspace-id', 'ws_a_55', 'observed_header'],
    ],
  )
  assert.ok(!stored.some(h => /authorization|cookie|api-key|auth-token|csrf/i.test(h.headerName)))

  // Anonymous persona is ignored.
  assert.equal(ledger.recordObservedTenantHeaders('anon', { 'x-team-id': 'team_anon_1' }), 0)
  assert.deepEqual(ledger.listTenantHeaders('anon'), [])

  // Ledger entities never project into tenant headers: only headers a persona actually sent are listed.
  ledger.record({
    resourceId: 'env_org_a_9001',
    entityKind: 'environment',
    ownerPersona: 'org_a_owner',
    tenant: 'org-a',
    role: 'owner',
    fieldName: 'environmentId',
    mintSource: 'resource_harvest',
  })
  assert.deepEqual(
    ledger.listTenantHeaders('org_a_owner').map(h => [h.headerName, h.value, h.source]),
    stored.map(h => [h.headerName, h.value, h.source]),
  )

  // Cap enforcement: at most 32 tenant-header entries per persona.
  const capLedger = new PersonaObjectLedger({ principals: PRINCIPALS })
  for (let i = 1; i <= 40; i += 1) {
    capLedger.recordObservedTenantHeaders('org_a_owner', { 'x-team-id': `team_cap_${i}` })
  }
  assert.equal(capLedger.listTenantHeaders('org_a_owner').length, MAX_TENANT_HEADERS_PER_PERSONA)
})
