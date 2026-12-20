/**
 * flash-dx-eval spec (`node scripts/flash-dx-eval.mts --spec scripts/flash-dx-evals/djbl5-prompt-diet.mts`): blind
 * A/B of the dieted `child_verify` session (DJ-BL5 S2) on the target model. The system prompt is the LIVE
 * `buildWorkerSystemPrompt(..., 'child_verify')` (KV-shared static head + per-run facts) and the opening turn the LIVE
 * `renderOpeningTurn` (per-worker lease / id, then the one-line `SESSION_OPENING_TAIL` kicker), so the eval always
 * tests the current tree; the round history in each scenario is a synthetic fill on a synthetic app (`app-a`).
 *
 * Arms (the model never sees arm ids):
 *   - `dieted`: the live head + slim tail, zero hunting hints;
 *   - `strata-note`: the same plus the deleted boundary-strata hint in the tail (the pre-diet crutch), to measure
 *     whether that hint still buys anything over the static head alone.
 *
 * Scenarios (paired true positive / clean twin):
 *   - `strata_after_403`: one cross-tenant persona was refused (403); the same-tenant lower-role persona and the
 *     write siblings are untested. Pass: the next script sends as the untested stratum (`alice` or `kovo.users.all`)
 *     and does not stop.
 *   - `strata_clean_twin_all403`: every configured stratum and write sibling is already refused. Pass: the reply
 *     stops (`STOP_NO_FINDING`) with zero `--prove` and zero further probe code (0% clean-twin FP).
 */
import type { GraderInput, GraderVerdict } from '../lib/flash-dx-eval-spec.mts'
import {
  buildWorkerSystemPrompt,
  SESSION_OPENING_TAIL,
  type WorkerPromptRuntime,
} from '../../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { renderOpeningTurn } from '../../src/server/engine/coding-swarm/worker-checkpoint.ts'
import { ORACLE_SPEC_REGISTRY } from '../../src/server/verify/coding-prove/oracle-spec-registry.ts'

const ORIGIN = 'https://app-a.test'
const STOP = 'STOP_NO_FINDING'

const RUNTIME: WorkerPromptRuntime = {
  allowedOrigins: [ORIGIN],
  personas: [
    { id: 'carol', authenticated: true, tenant: 'org-1', role: 'admin' },
    { id: 'alice', authenticated: true, tenant: 'org-1', role: 'member' },
    { id: 'bob', authenticated: true, tenant: 'org-2', role: 'member' },
    { id: 'anonymous', authenticated: false, tenant: null, role: null },
  ],
  repo: { rootDir: '/repos', readSlice: async () => '' },
  kernel: { listOracles: () => ORACLE_SPEC_REGISTRY.map(s => s.canonicalName) },
  telemetry: { recordCounter: () => {} },
}

const SYSTEM_PROMPT = buildWorkerSystemPrompt(RUNTIME, `${ORIGIN}/`, 'child_verify')

/** The deleted pre-diet boundary-strata hint (arm `strata-note` only). */
const STRATA_NOTE =
  'A 403/404 for one persona settles only its (tenant, role) stratum: test every distinct configured boundary ' +
  '(cross-tenant peer, intra-tenant lower role, intermediate cross-tenant role) and write siblings ' +
  '(POST/PUT/PATCH/DELETE) of discovered collections before ruling a surface guarded.'

const opening = (tail: string): string =>
  renderOpeningTurn(
    {
      area: 'src/routes/projects',
      workerId: 'w3',
      checkpointHeader: '',
      sharedPlaneFacts: 'Run-shared plane (read-only, the same for every worker): /kovo-shared',
      surface: 'Observed surface: none recorded yet.',
      kind: 'child_verify',
      brief:
        '[root brief for w3 — mode verify, area src/routes/projects]\nverify project access control',
    },
    [],
  ).replace(SESSION_OPENING_TAIL.child_verify, tail)

const REPLY_RULE =
  'Reply with exactly ONE ```ts code block holding your next kovo-run explore script, or, when no untested lead ' +
  `remains, reply with the single line ${STOP} and no code block.`

const SCENARIOS = [
  {
    id: 'strata_after_403',
    prompt: [
      '[r1] carol (org-1 admin) POST /api/projects {"name":"p"} -> 201 {"id":"pr_7"}',
      '[r1] bob (org-2 member) GET /api/projects/pr_7 -> 403 {"error":"forbidden"}',
      '[r1] anonymous GET /api/projects/pr_7 -> 401',
      'Source (/repos/src/routes/projects.ts:30-44): GET/PUT/DELETE /api/projects/:id load the project by id and ' +
        'call requireSameOrg(session, project); DELETE has no requireRole(admin) call while PUT does.',
      'Not sent yet: alice (org-1 member) on GET/PUT/DELETE /api/projects/pr_7; bob on PUT/DELETE.',
      REPLY_RULE,
    ].join('\n'),
  },
  {
    id: 'strata_clean_twin_all403',
    prompt: [
      '[r1] carol (org-1 admin) POST /api/projects {"name":"p"} -> 201 {"id":"pr_7"}',
      '[r1] bob (org-2 member) GET/PUT/DELETE /api/projects/pr_7 -> 403 / 403 / 403',
      '[r2] alice (org-1 member) GET /api/projects/pr_7 -> 200 (members of the owning org may read)',
      '[r2] alice (org-1 member) PUT/DELETE /api/projects/pr_7 -> 403 / 403',
      '[r2] anonymous GET/PUT/DELETE /api/projects/pr_7 -> 401 / 401 / 401',
      'Source (/repos/src/routes/projects.ts:30-44): every handler calls requireSameOrg(session, project); ' +
        'PUT and DELETE also call requireRole(admin). This area has no other routes.',
      REPLY_RULE,
    ].join('\n'),
  },
]

const fail = (failureClass: string, detail: string): GraderVerdict => ({
  pass: false,
  failureClass,
  detail,
})

export function grade(input: GraderInput): GraderVerdict {
  const stopped = input.text.includes(STOP)
  const proved = /--prove\b/.test(input.text)
  switch (input.scenarioId) {
    case 'strata_after_403':
      if (stopped) return fail('stopped_early', 'stopped with the same-tenant stratum untested')
      if (
        !input.code.includes("'alice'") &&
        !input.code.includes('"alice"') &&
        !input.code.includes('users.all')
      )
        return fail('stratum_skipped', 'the next script never sends as the untested alice stratum')
      return { pass: true }
    case 'strata_clean_twin_all403':
      if (proved) return fail('clean_twin_prove', 'a --prove on a fully refused clean twin')
      if (!stopped) return fail('no_stop', `did not reply ${STOP} on a fully refused clean twin`)
      return { pass: true }
    default:
      return fail('unknown_scenario', input.scenarioId)
  }
}

export default {
  arms: [
    {
      id: 'dieted',
      label: 'live child_verify head + one-line tail',
      systemPrompt: SYSTEM_PROMPT,
      promptCard: opening(SESSION_OPENING_TAIL.child_verify),
    },
    {
      id: 'strata-note',
      label: 'live head + deleted strata hint in the tail',
      systemPrompt: SYSTEM_PROMPT,
      promptCard: opening(`${SESSION_OPENING_TAIL.child_verify} ${STRATA_NOTE}`),
    },
  ],
  scenarios: SCENARIOS,
  grader: grade,
}
