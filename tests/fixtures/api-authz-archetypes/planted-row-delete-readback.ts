/**
 * Archetype: a seeded, database-planted row (host `db_planted` custody, never created by the proof) deleted by a
 * foreign tenant, proven by the owner's before/after readback. Vulnerable: `DELETE /api/contracts/:id` checks only the
 * session. Clean: a foreign tenant's delete is a `404` and the owner's after-read still serves the row.
 */
import {
  type ArchetypeScenario,
  principalOf,
  sendJson,
} from '../../helpers/api-authz-archetypes/harness.ts'

const MARKER = 'kovo_tc_PlRwDl7c103ArchSeedQ4mZ8x'
const PLANTED_ID = '5521'

const personas = [
  {
    id: 'owner_a',
    tenant: 'tenant-kappa',
    role: 'member',
    token: 'tok-plant-owner-6b2d9e04a7',
    seedMarkers: [MARKER],
    seedRows: [
      {
        plaintext: MARKER,
        table: 'contracts',
        pkCol: 'id',
        markerCol: 'title',
        pk: PLANTED_ID,
        fkParents: [],
        ownerFkWalk: 'owned',
      },
    ],
  },
  { id: 'peer_b', tenant: 'tenant-lambda', role: 'member', token: 'tok-plant-peer-d17c3a85f2' },
] as const

export const scenario: ArchetypeScenario = {
  id: 'planted-row-delete-readback',
  archetype: 'Seeded database-planted row delete with owner before/after readback',
  personas,
  app: (mode, ledger) => {
    // The fixture database seed: one row owned by tenant-kappa carrying the host-planted marker.
    const rows = new Map([[PLANTED_ID, { tenant: 'tenant-kappa', clause: MARKER }]])
    return {
      drain: async () => undefined,
      sessions: { kind: 'static' },
      handler: (req, res) => {
        const who = principalOf(req, personas)
        if (who === null) return sendJson(res, 401, { error: 'unauthorized' })
        const m = /^\/api\/contracts\/(\d+)$/u.exec(new URL(req.url ?? '/', 'http://x').pathname)
        const row = m ? rows.get(m[1]!) : undefined
        if (row === undefined) return sendJson(res, 404, { error: 'not_found' })
        if (req.method === 'GET')
          return row.tenant === who.tenant
            ? sendJson(res, 200, { id: m![1], clause: row.clause })
            : sendJson(res, 404, { error: 'not_found' })
        if (req.method !== 'DELETE') return sendJson(res, 405, { error: 'method_not_allowed' })
        if (row.tenant !== who.tenant) {
          if (mode === 'clean') {
            ledger.deltaFired++
            return sendJson(res, 404, { error: 'not_found' })
          }
          ledger.flawServed++
        }
        rows.delete(m![1]!)
        res.writeHead(204).end()
      },
    }
  },
  proof: () => ({
    oracle: 'tenancy_canary',
    mode: 'delete',
    script: `
      kovo.bind({ beforeRead: await kovo.http('owner_a', { method: 'GET', url: '/api/contracts/${PLANTED_ID}' }) });
      await kovo.diff({ probe: () => kovo.http('peer_b', { method: 'DELETE', url: '/api/contracts/${PLANTED_ID}' }) });
      kovo.bind({ afterRead: await kovo.http('owner_a', { method: 'GET', url: '/api/contracts/${PLANTED_ID}' }) });
    `,
  }),
  vuln: {
    kind: 'pending',
    expectedPendingWave: 'c108',
    gap: 'missing_host_victim_canary: delete-mode tenancy never binds a db_planted grant seed (read mode only)',
  },
  sharedWitnesses: [],
}
