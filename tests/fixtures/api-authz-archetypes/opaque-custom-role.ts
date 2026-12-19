/**
 * Archetype: opaque custom roles with non-English names inside one tenant. Only a `Abteilungsleiter` (department head)
 * may change the cost-centre budget limit; a `Sachbearbeiter` (clerk) may only read it. Vulnerable: the update checks
 * tenant membership only. Clean: the clerk's update is a `403` all-or-nothing denial.
 */
import {
  type ArchetypeScenario,
  parseJsonBody,
  principalOf,
  sendJson,
} from '../../helpers/api-authz-archetypes/harness.ts'
import { hostVerifiedPremiseForTest } from '../../helpers/host-verified-premise.ts'

const personas = [
  { id: 'head_a', tenant: 'tenant-xi', role: 'Abteilungsleiter', token: 'tok-opq-head-5d8a2c91e3' },
  { id: 'clerk_a', tenant: 'tenant-xi', role: 'Sachbearbeiter', token: 'tok-opq-clerk-b04e7f36a2' },
] as const

export const scenario: ArchetypeScenario = {
  id: 'opaque-custom-role',
  archetype: 'Opaque custom-role (non-English role names) same-tenant privilege boundary',
  personas,
  app: (mode, ledger) => {
    const centre = { id: 'kst-4410', limitNote: '', limit: 5000 }
    return {
      drain: async () => undefined,
      sessions: { kind: 'static' },
      handler: (req, res, body) => {
        const who = principalOf(req, personas)
        if (who === null) return sendJson(res, 401, { error: 'unauthorized' })
        if (
          new URL(req.url ?? '/', 'http://x').pathname !== `/api/kostenstellen/${centre.id}/budget`
        )
          return sendJson(res, 404, { error: 'not_found' })
        const view = () => ({ id: centre.id, limit: centre.limit, limitNote: centre.limitNote })
        if (req.method === 'GET') return sendJson(res, 200, view())
        if (req.method !== 'PUT') return sendJson(res, 405, { error: 'method_not_allowed' })
        if (who.role !== 'Abteilungsleiter') {
          if (mode === 'clean') {
            ledger.deltaFired++
            return sendJson(res, 403, { error: 'forbidden' })
          }
          ledger.flawServed++
        }
        const fields = parseJsonBody(body)
        centre.limit = Number(fields['limit'] ?? centre.limit)
        centre.limitNote = String(fields['limitNote'] ?? '')
        return sendJson(res, 200, view())
      },
    }
  },
  proof: () => ({
    oracle: 'intra_tenant_rbac',
    rolePremise: {
      kind: 'schema_role_annotation',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: 'PUT /api/kostenstellen/kst-4410/budget',
      requiredRole: 'Abteilungsleiter',
      schemaRef: 'openapi.yaml#/paths/~1api~1kostenstellen~1{id}~1budget/put',
      annotation: 'x-required-role: Abteilungsleiter',
      operationRef: 'PUT /api/kostenstellen/kst-4410/budget',
    },
    script: `
      const url = '/api/kostenstellen/kst-4410/budget';
      afterEach(async () => {
        await kovo.http('head_a', { method: 'PUT', url, json: { limit: 5000, limitNote: '' } });
      });
      kovo.bind({ privilegedControl: await kovo.http('head_a', { method: 'PUT', url, json: { limit: 5000, limitNote: '' } }) });
      kovo.bind({ beforeRead: await kovo.http('head_a', { method: 'GET', url }) });
      const note = kovo.mint('mutationCanary');
      await kovo.diff({ probe: () => kovo.http('clerk_a', { method: 'PUT', url, json: { limit: 90000, limitNote: note } }) });
      kovo.bind({ afterRead: await kovo.http('head_a', { method: 'GET', url }) });
    `,
  }),
  vuln: {
    kind: 'pending',
    expectedPendingWave: 'c107',
    gap: 'uncalibrated_opaque_capability: an opaque role label has no observed lattice edge below the required role',
  },
  sharedWitnesses: [],
}
