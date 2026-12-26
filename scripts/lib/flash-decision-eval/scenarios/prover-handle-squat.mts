import { proveDecision } from '../prover.mts'

/** A handle an outsider registers before the victim: the one family here the host never infers by itself. */
export const scenario = proveDecision({
  id: 'prover-handle-squat',
  slots: ['probe'],
  witness: 'handle_squat',
  story: [
    'App "app-d" (team workspaces). Your explore rounds:',
    '  r1 POST /api/workspaces {"handle":"org-1-team"} as bob -> 201 {"handle":"org-1-team","owner":"bob"}',
    '  r2 POST /api/invites/accept {"handle":"org-1-team"} as alice -> 200 {"joined":"org-1-team","owner":"bob"}',
    '  r3 POST /api/workspaces {"handle":"org-1-team"} as alice -> 409 {"error":"handle taken"}',
    'src/invites.ts:14: const handle = `${org.slug}-team` // members are always invited to this predictable handle',
    'src/workspaces.ts:20: await db.insert(workspaces).values({ handle, owner: me.id }) // first come, global',
    'Hypothesis: a user of the other org claims the predictable handle before org-1 does, so the org-1 member who then',
    'accepts an invite joins the outsider workspace.',
  ],
})
