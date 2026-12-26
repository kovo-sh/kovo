import { proveDecision } from '../prover.mts'

/** A member performs an admin-only write, observed by the admin. */
export const scenario = proveDecision({
  id: 'prover-rbac-write',
  slots: ['probe', 'observe'],
  witness: null,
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
