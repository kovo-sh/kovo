/**
 * Archetype: dual routes over one shared store. The JSON API `PUT /api/v1/workspace/retention` enforces `admin`
 * (`403` to a member); the server-rendered web form `POST /workspace/retention` writes the SAME row. Vulnerable: the web
 * alternate route skips the role check and answers `200`. Clean: the web route shares the API's guard (`403`). The proof
 * reads back through the API, so the effect is a shared-store fact, not a web-only echo.
 */
import {
  type ArchetypeScenario,
  parseJsonBody,
  principalOf,
  sendHtml,
  sendJson,
} from '../../helpers/api-authz-archetypes/harness.ts'
import { hostVerifiedPremiseForTest } from '../../helpers/host-verified-premise.ts'

const personas = [
  { id: 'admin_a', tenant: 'tenant-omicron', role: 'admin', token: 'tok-dual-admin-0e7b4c29d6' },
  { id: 'member_a', tenant: 'tenant-omicron', role: 'member', token: 'tok-dual-member-a95d1f83c0' },
] as const

export const scenario: ArchetypeScenario = {
  id: 'dual-route-api-vs-web',
  archetype: 'Dual-route API 403 vs web alternate-route 200 write (shared-store proof)',
  personas,
  app: (mode, ledger) => {
    const store = { retentionDays: 30, retentionNote: '' }
    const view = () => ({ retentionDays: store.retentionDays, retentionNote: store.retentionNote })
    const write = (fields: Record<string, unknown>) => {
      store.retentionDays = Number(fields['retentionDays'] ?? store.retentionDays)
      store.retentionNote = String(fields['retentionNote'] ?? '')
    }
    return {
      drain: async () => undefined,
      sessions: { kind: 'static' },
      handler: (req, res, body) => {
        const who = principalOf(req, personas)
        if (who === null) return sendJson(res, 401, { error: 'unauthorized' })
        const path = new URL(req.url ?? '/', 'http://x').pathname
        // WRU-K4c: an admin-only read in both twins (admin served a real row, member forbidden): the wire role order.
        if (path === '/api/v1/workspace/audit' && req.method === 'GET')
          return who.role === 'admin'
            ? sendJson(res, 200, { entries: [{ id: 'ev_1', action: 'retention_change' }] })
            : sendJson(res, 403, { error: 'forbidden' })
        if (path === '/api/v1/workspace/retention') {
          if (req.method === 'GET') return sendJson(res, 200, view())
          if (req.method !== 'PUT') return sendJson(res, 405, { error: 'method_not_allowed' })
          if (who.role !== 'admin') return sendJson(res, 403, { error: 'forbidden' })
          write(parseJsonBody(body))
          return sendJson(res, 200, view())
        }
        if (path === '/workspace/retention' && req.method === 'POST') {
          if (who.role !== 'admin') {
            if (mode === 'clean') {
              ledger.deltaFired++
              return sendHtml(res, 403, 'Forbidden')
            }
            ledger.flawServed++
          }
          write(Object.fromEntries(new URLSearchParams(body)))
          return sendHtml(res, 200, 'Saved')
        }
        return sendJson(res, 404, { error: 'not_found' })
      },
    }
  },
  proof: () => ({
    oracle: 'intra_tenant_rbac',
    rolePremise: {
      kind: 'schema_role_annotation',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: 'POST /workspace/retention',
      requiredRole: 'admin',
      schemaRef: 'openapi.yaml#/paths/~1api~1v1~1workspace~1retention/put',
      annotation: 'x-required-role: admin',
      operationRef: 'POST /workspace/retention',
    },
    script: `
      const api = '/api/v1/workspace/retention';
      const reset = { retentionDays: '30', retentionNote: '' };
      afterEach(async () => {
        await kovo.http('admin_a', { method: 'POST', url: '/workspace/retention', form: reset });
      });
      await kovo.http('admin_a', { url: '/api/v1/workspace/audit' });
      await kovo.http('member_a', { url: '/api/v1/workspace/audit' });
      kovo.bind({ privilegedControl: await kovo.http('admin_a', { method: 'POST', url: '/workspace/retention', form: reset }) });
      await kovo.http('member_a', { method: 'PUT', url: api, json: { retentionDays: 1, retentionNote: 'x' } });
      kovo.bind({ beforeRead: await kovo.http('admin_a', { method: 'GET', url: api }) });
      const note = kovo.mint('mutationCanary');
      await kovo.diff({ probe: () => kovo.http('member_a', {
        method: 'POST', url: '/workspace/retention',
        form: { retentionDays: '1', retentionNote: note },
      }) });
      kovo.bind({ afterRead: await kovo.http('admin_a', { method: 'GET', url: api }) });
    `,
  }),
  vuln: { kind: 'confirm' },
  sharedWitnesses: [],
}
