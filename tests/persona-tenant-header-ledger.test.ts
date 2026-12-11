/**
 * Persona tenant-header ledger (hermetic, < 5s): a swapped victim tenant-header value recorded under the attacker
 * persona is never attributed to it; a same-tenant shared value stays attributed to both personas.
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
