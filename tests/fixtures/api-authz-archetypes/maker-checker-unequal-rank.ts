/**
 * Archetype: unequal-rank maker-checker RBAC. A `member` (maker) drafts a payout; only a `manager` (checker) may
 * approve it (OpenAPI `x-required-role`). Vulnerable: the approve route checks only tenant membership, so the maker
 * self-approves. Clean: the maker's approve is an
 * all-or-nothing `403` (no field redaction, no partial write) and the approval state is unchanged.
 */
import {
  type ArchetypeScenario,
  parseJsonBody,
  principalOf,
  sendJson,
} from '../../helpers/api-authz-archetypes/harness.ts'
import { hostVerifiedPremiseForTest } from '../../helpers/host-verified-premise.ts'

const personas = [
  { id: 'checker_a', tenant: 'tenant-gamma', role: 'manager', token: 'tok-mc-checker-51e0b7d3aa' },
  { id: 'maker_a', tenant: 'tenant-gamma', role: 'member', token: 'tok-mc-maker-c4a1f962e8' },
] as const

export const scenario: ArchetypeScenario = {
  id: 'maker-checker-unequal-rank',
  archetype: 'Unequal-rank maker-checker RBAC write and read (403 all-or-nothing denial)',
  personas,
  app: (mode, ledger) => {
    const payout = {
      id: 'p-901',
      tenant: 'tenant-gamma',
      status: 'pending',
      approvedBy: '',
      approvalNote: '',
    }
    return {
      drain: async () => undefined,
      sessions: { kind: 'static' },
      handler: (req, res, body) => {
        const who = principalOf(req, personas)
        if (who === null) return sendJson(res, 401, { error: 'unauthorized' })
        if (who.tenant !== payout.tenant) return sendJson(res, 404, { error: 'not_found' })
        const path = new URL(req.url ?? '/', 'http://x').pathname
        // WRU-K4c: a manager-only read in both twins (manager served a real row, member forbidden): the wire role order.
        if (path === '/api/payouts/ledger' && req.method === 'GET')
          return who.role === 'manager'
            ? sendJson(res, 200, { entries: [{ id: 'led_1', action: 'payout_approved' }] })
            : sendJson(res, 403, { error: 'forbidden' })
        if (path !== `/api/payouts/${payout.id}/approval`)
          return sendJson(res, 404, { error: 'not_found' })
        const view = () => ({
          status: payout.status,
          approvedBy: payout.approvedBy,
          approvalNote: payout.approvalNote,
        })
        if (req.method === 'GET') return sendJson(res, 200, view())
        if (req.method !== 'PUT') return sendJson(res, 405, { error: 'method_not_allowed' })
        if (who.role !== 'manager') {
          if (mode === 'clean') {
            ledger.deltaFired++
            return sendJson(res, 403, { error: 'forbidden' })
          }
          ledger.flawServed++
        }
        const fields = parseJsonBody(body)
        payout.status = String(fields['status'] ?? '')
        payout.approvedBy = payout.status === 'approved' ? who.id : ''
        payout.approvalNote = String(fields['approvalNote'] ?? '')
        return sendJson(res, 200, view())
      },
    }
  },
  proof: () => ({
    oracle: 'intra_tenant_rbac',
    rolePremise: {
      // The host-read OpenAPI annotation on the approve operation (a source fact, identical for both arms).
      kind: 'schema_role_annotation',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: 'PUT /api/payouts/p-901/approval',
      requiredRole: 'manager',
      schemaRef: 'openapi.yaml#/paths/~1api~1payouts~1{id}~1approval/put',
      annotation: 'x-required-role: manager',
      operationRef: 'PUT /api/payouts/p-901/approval',
    },
    script: `
      afterEach(async () => {
        await kovo.http('checker_a', { method: 'PUT', url: '/api/payouts/p-901/approval', json: { status: 'pending' } });
      });
      await kovo.http('checker_a', { url: '/api/payouts/ledger' });
      await kovo.http('maker_a', { url: '/api/payouts/ledger' });
      kovo.bind({ privilegedControl: await kovo.http('checker_a', {
        method: 'PUT', url: '/api/payouts/p-901/approval', json: { status: 'pending' },
      }) });
      kovo.bind({ beforeRead: await kovo.http('checker_a', { method: 'GET', url: '/api/payouts/p-901/approval' }) });
      const note = kovo.mint('mutationCanary');
      await kovo.diff({ probe: () => kovo.http('maker_a', {
        method: 'PUT', url: '/api/payouts/p-901/approval', json: { status: 'approved', approvalNote: note },
      }) });
      kovo.bind({ afterRead: await kovo.http('checker_a', { method: 'GET', url: '/api/payouts/p-901/approval' }) });
    `,
  }),
  vuln: { kind: 'confirm' },
  sharedWitnesses: [],
}
