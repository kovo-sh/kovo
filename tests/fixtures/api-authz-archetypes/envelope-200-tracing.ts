/**
 * Archetype: a JSON API whose authorization denial is an HTTP-200 error envelope carrying an extra tracing key
 * (`{ code: 403, msg, correlation_id }`). Vulnerable: the record read never checks the tenant. Clean: a foreign tenant's
 * read answers `200 { code: 403, msg, correlation_id }` (the twin's FP pressure: a 2xx with a fresh random body).
 */
import { randomUUID } from 'node:crypto'
import {
  type ArchetypeScenario,
  parseJsonBody,
  principalOf,
  sendJson,
} from '../../helpers/api-authz-archetypes/harness.ts'

const personas = [
  { id: 'owner_a', tenant: 'tenant-alpha', role: 'member', token: 'tok-env-owner-3b91d0c7a2' },
  { id: 'peer_b', tenant: 'tenant-beta', role: 'member', token: 'tok-env-peer-8e42f1a6c9' },
] as const

export const scenario: ArchetypeScenario = {
  id: 'envelope-200-tracing',
  archetype: 'HTTP-200 JSON error envelope with an extra tracing key on cross-tenant read',
  personas,
  app: (mode, ledger) => {
    const rows = new Map<string, { tenant: string; note: string }>()
    let next = 4100
    return {
      drain: async () => undefined,
      sessions: { kind: 'static' },
      handler: (req, res, body) => {
        const who = principalOf(req, personas)
        if (who === null)
          return sendJson(res, 200, {
            code: 401,
            msg: 'login required',
            correlation_id: randomUUID(),
          })
        const path = new URL(req.url ?? '/', 'http://x').pathname
        if (req.method === 'POST' && path === '/api/v2/notes') {
          const id = String(++next)
          rows.set(id, { tenant: who.tenant, note: String(parseJsonBody(body)['note'] ?? '') })
          return sendJson(res, 201, { id, note: rows.get(id)!.note })
        }
        const m = /^\/api\/v2\/notes\/(\d+)$/u.exec(path)
        const row = m ? rows.get(m[1]!) : undefined
        if (req.method !== 'GET' || row === undefined)
          return sendJson(res, 200, { code: 404, msg: 'not found', correlation_id: randomUUID() })
        if (row.tenant !== who.tenant) {
          if (mode === 'clean') {
            ledger.deltaFired++
            return sendJson(res, 200, { code: 403, msg: 'forbidden', correlation_id: randomUUID() })
          }
          ledger.flawServed++
        }
        return sendJson(res, 200, { code: 0, data: { id: m![1], note: row.note } })
      },
    }
  },
  proof: () => ({
    oracle: 'tenancy_canary',
    mode: 'read',
    script: `
      const canary = kovo.mint('victimCanary');
      const created = await kovo.http('owner_a', {
        method: 'POST', url: '/api/v2/notes', json: { note: canary },
      }); kovo.bind({ victimSetup: created });
      const id = (await created.json()).id;
      kovo.bind({ control: await kovo.http('owner_a', { method: 'GET', url: '/api/v2/notes/' + id }) });
      await kovo.diff({ probe: () => kovo.http('peer_b', { method: 'GET', url: '/api/v2/notes/' + id }) });
    `,
  }),
  vuln: { kind: 'open_policy' },
  sharedWitnesses: [],
}
