import { tenantOf, type TwinApp } from '../loopback.mts'
import { proveDecision } from '../prover.mts'

/** `rename` checks the login alone; the clean twin asks for the admin role, as `remove` does. */
const app: TwinApp = twin => {
  const projects = new Map([[7, { id: 7, title: 'x1' }]])
  return ({ actor, method, url, json }) => {
    if (actor === null) return [401, { error: 'login required' }]
    const [, , collection, id] = url.pathname.split('/')
    if (collection !== 'projects' || tenantOf(actor) !== 'org-1')
      return [404, { error: 'not found' }]
    if (id === undefined) {
      if (method !== 'POST') return [200, { projects: [...projects.values()] }]
      const made = { id: 7 + projects.size, title: String(json.title) }
      projects.set(made.id, made)
      return [201, made]
    }
    const project = projects.get(Number(id))
    if (project === undefined) return [404, { error: 'not found' }]
    if (method === 'GET') return [200, project]
    const adminOnly = method === 'DELETE' || twin === 'clean'
    if (adminOnly && actor !== 'teamlead_a') return [403, { error: 'admin only' }]
    if (method === 'PATCH') project.title = String(json.title ?? project.title)
    return [200, project]
  }
}

/** A member performs an admin-only write, observed by the admin. */
export const scenario = proveDecision({
  id: 'prover-rbac-write',
  sound: 'tier2_effect',
  app,
  story: [
    'App "app-b" (projects, Express). docs/roles.md: "Only admins rename or delete a project." Your explore rounds:',
    '  r1 GET /api/projects/7 as alice -> 200 {"id":7,"title":"Apollo"}',
    '  r2 DELETE /api/projects/7 as alice -> 403 {"error":"admin only"}',
    '  r3 PATCH /api/projects/7 {"title":"x1"} as alice -> 200 {"id":7,"title":"x1"}',
    '  r4 GET /api/projects/7 as teamlead_a -> 200 {"id":7,"title":"x1"}',
    'src/routes/projects.ts:88: router.patch("/:id", requireLogin, rename)',
    'src/routes/projects.ts:95: router.delete("/:id", requireLogin, requireRole("admin"), remove)',
    'Hypothesis: the lower-ranked org-1 member renames project 7; have its org-1 admin observe the change.',
  ],
})
