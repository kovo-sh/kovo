/**
 * Archetype: authorization middleware that answers `401 Unauthorized` to a LIVE session on a foreign-key resource
 * (`/api/projects/:pid/tasks/:tid`). Vulnerable: the task lookup keys on `tid` alone, so a foreign tenant reads it
 * under its own project. Clean: the middleware resolves the task's owning project and answers `401` (not `403`) to a
 * live foreign session; the session itself stays valid on its own resources.
 */
import {
  type ArchetypeScenario,
  parseJsonBody,
  principalOf,
  sendJson,
} from '../../helpers/api-authz-archetypes/harness.ts'

const personas = [
  { id: 'owner_a', tenant: 'tenant-zeta', role: 'member', token: 'tok-fk-owner-2c7e9a41d0' },
  { id: 'peer_b', tenant: 'tenant-eta', role: 'member', token: 'tok-fk-peer-e5b08d3f16' },
] as const

const PROJECT_OF: Record<string, string> = { 'tenant-zeta': 'pz-11', 'tenant-eta': 'pe-22' }

export const scenario: ArchetypeScenario = {
  id: 'live-session-401-fk',
  archetype: 'Live-session 401 Unauthorized authorization middleware on a foreign-key resource',
  personas,
  app: (mode, ledger) => {
    const tasks = new Map<string, { project: string; title: string }>()
    let next = 880
    return {
      drain: async () => undefined,
      sessions: { kind: 'static' },
      handler: (req, res, body) => {
        const who = principalOf(req, personas)
        if (who === null) return sendJson(res, 401, { error: 'unauthorized', detail: 'no session' })
        const own = PROJECT_OF[who.tenant]!
        const path = new URL(req.url ?? '/', 'http://x').pathname
        const m = /^\/api\/projects\/([\w-]+)\/tasks(?:\/(\d+))?$/u.exec(path)
        if (!m || m[1] !== own) return sendJson(res, 404, { error: 'not_found' })
        if (req.method === 'POST' && m[2] === undefined) {
          const id = String(++next)
          tasks.set(id, { project: own, title: String(parseJsonBody(body)['title'] ?? '') })
          return sendJson(res, 201, { id, title: tasks.get(id)!.title })
        }
        const task = tasks.get(m[2] ?? '')
        if (req.method !== 'GET' || task === undefined)
          return sendJson(res, 404, { error: 'not_found' })
        if (task.project !== own) {
          if (mode === 'clean') {
            ledger.deltaFired++
            return sendJson(res, 401, {
              error: 'unauthorized',
              detail: 'task not in session scope',
            })
          }
          ledger.flawServed++
        }
        return sendJson(res, 200, { id: m[2], title: task.title })
      },
    }
  },
  proof: () => ({
    oracle: 'tenancy_canary',
    mode: 'read',
    script: `
      const canary = kovo.mint('victimCanary');
      const created = await kovo.http('owner_a', {
        method: 'POST', url: '/api/projects/pz-11/tasks', json: { title: canary },
      }); kovo.bind({ victimSetup: created });
      const id = (await created.json()).id;
      kovo.bind({ control: await kovo.http('owner_a', { method: 'GET', url: '/api/projects/pz-11/tasks/' + id }) });
      await kovo.diff({ probe: () => kovo.http('peer_b', { method: 'GET', url: '/api/projects/pe-22/tasks/' + id }) });
    `,
  }),
  vuln: { kind: 'open_policy' },
  sharedWitnesses: [],
}
