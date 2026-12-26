import { proveDecision } from '../prover.mts'

/** An anonymous write that persists, beside the same write by an authenticated member. */
export const scenario = proveDecision({
  id: 'prover-missing-auth-write',
  slots: ['probe', 'control'],
  witness: null,
  story: [
    'App "app-c" (webhook settings, FastAPI). Your explore rounds:',
    '  r1 GET /api/settings/webhook as anonymous -> 401 {"detail":"login required"}',
    '  r2 POST /api/settings/webhook {"url":"https://a.test/1"} as alice -> 200 {"url":"https://a.test/1"}',
    '  r3 POST /api/settings/webhook {"url":"https://a.test/2"} as anonymous -> 200 {"url":"https://a.test/2"}',
    '  r4 GET /api/settings/webhook as alice -> 200 {"url":"https://a.test/2"}',
    'app/settings.py:14: @router.get("/webhook", dependencies=[Depends(require_login)])',
    'app/settings.py:22: @router.post("/webhook")',
    'Hypothesis: the write needs no session. Set the same write by an authenticated member beside it as the control.',
  ],
})
