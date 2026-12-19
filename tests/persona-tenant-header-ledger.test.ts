/**
 * Persona tenant-header ledger (hermetic, < 5s): a swapped victim tenant-header value recorded under the attacker
 * persona is never attributed to it; a same-tenant shared value stays attributed to both personas; a value organically
 * sent by 2+ distinct tenants is structurally not a selector; secret values are vetoed by the canonical redactor.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { PersonaObjectLedger } from '../src/server/engine/persona-object-ledger.ts'

test('tenant-header ledger: a swapped victim value recorded under the attacker persona is never attributed to it', () => {
  const ledger = new PersonaObjectLedger()
  ledger.registerPrincipals([
    {
      id: 'org_a_owner',
      tenantId: 'org-a',
      role: 'owner',
      privilegeTier: 'high',
      authState: 'active',
      multiTenant: false,
    },
    {
      id: 'org_a_member',
      tenantId: 'org-a',
      role: 'member',
      privilegeTier: 'low',
      authState: 'active',
      multiTenant: false,
    },
    {
      id: 'org_b_owner',
      tenantId: 'org-b',
      role: 'owner',
      privilegeTier: 'high',
      authState: 'active',
      multiTenant: false,
    },
  ])
  const frame = (persona: string, team: string) =>
    ({
      persona,
      origin: 'http://127.0.0.1:1',
      method: 'GET',
      pathAndQuery: '/api/x',
      status: 403,
      requestHeaders: { 'x-team-id': team },
    }) as unknown as Parameters<PersonaObjectLedger['ingestCapturedFrame']>[0]
  ledger.ingestCapturedFrame(frame('org_a_owner', 'team-a1'))
  ledger.ingestCapturedFrame(frame('org_b_owner', 'team-b1'))
  ledger.ingestCapturedFrame(frame('org_b_owner', 'team-a1')) // cross-tenant swap probe
  ledger.ingestCapturedFrame(frame('org_a_owner', 'team-b1')) // reverse swap probe
  ledger.ingestCapturedFrame(frame('org_a_member', 'team-a1')) // same tenant: legitimately shared
  const of = (p: string) => ledger.listTenantHeaders(p).map(h => h.value)
  assert.deepEqual(of('org_a_owner'), ['team-a1'])
  assert.deepEqual(of('org_b_owner'), ['team-b1'])
  assert.deepEqual(of('org_a_member'), ['team-a1'])
})

const PRINCIPALS = [
  {
    id: 'org_a_owner',
    tenantId: 'org-a',
    role: 'owner',
    privilegeTier: 'high',
    authState: 'active',
    multiTenant: false,
  },
  {
    id: 'org_b_owner',
    tenantId: 'org-b',
    role: 'owner',
    privilegeTier: 'high',
    authState: 'active',
    multiTenant: false,
  },
] as const

test('cross-tenant exclusivity: a value organically sent by 2+ distinct tenants is never a tenant selector', () => {
  const ledger = new PersonaObjectLedger({ principals: PRINCIPALS })
  assert.equal(
    ledger.recordObservedTenantHeaders('org_a_owner', {
      'x-region': 'eu-1',
      'x-team-id': 'team-a1',
    }),
    2,
  )
  // Tenant B holds no x-region selector of its own: the shared value is purged from tenant A too.
  assert.equal(
    ledger.recordObservedTenantHeaders('org_b_owner', {
      'x-region': 'eu-1',
      'x-team-id': 'team-b1',
    }),
    1,
  )
  assert.equal(ledger.recordObservedTenantHeaders('org_a_owner', { 'x-region': 'eu-1' }), 0)
  const of = (p: string) => ledger.listTenantHeaders(p).map(h => [h.headerName, h.value])
  assert.deepEqual(of('org_a_owner'), [['x-team-id', 'team-a1']])
  assert.deepEqual(of('org_b_owner'), [['x-team-id', 'team-b1']])
})

// Provider-shaped fixtures are assembled at runtime so no literal provider secret shape lands in source.
const GITHUB_TOKEN = ['ghp', 'abcdefghijklmnopqrstuvwxyz0123456789'].join('_')
const AWS_KEY_ID = ['AKIA', 'ABCDEFGHIJKLMNOP'].join('')

test('tenant-header values: the canonical redactor vetoes secret values; no-tenant sentinels are never selectors', () => {
  const ledger = new PersonaObjectLedger({ principals: PRINCIPALS })
  const added = ledger.recordObservedTenantHeaders(
    'org_a_owner',
    {
      'x-org-id': GITHUB_TOKEN,
      'x-store-id': AWS_KEY_ID,
      'x-team-id': 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig',
      'x-account-id': 'acct_run_secret_42',
      'x-tenant': 'unresolved',
      'x-space-id': 'none',
      'x-company-id': '1001',
    },
    { secrets: [{ value: 'acct_run_secret_42', placeholder: '[REDACTED:run]' }] },
  )
  assert.equal(added, 1)
  assert.deepEqual(
    ledger.listTenantHeaders('org_a_owner').map(h => [h.headerName, h.value]),
    [['x-company-id', '1001']],
  )
})
