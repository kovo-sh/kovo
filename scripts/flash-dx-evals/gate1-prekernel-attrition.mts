/**
 * flash-dx-eval spec (DJBLH Wave 0 Gate 1): pre-kernel attrition of DeepSeek Flash proof scripts, i.e. the share of
 * replies the host kills BEFORE the confirmation kernel ever sees a round. Run (live, ~12 calls, < 2 min):
 *
 *   node scripts/flash-dx-eval.mts --spec scripts/flash-dx-evals/gate1-prekernel-attrition.mts \
 *     --model deepseek/deepseek-v4.1-flash-1017 --trials 3 --min-pass-rate 0.9
 *
 * `--min-pass-rate 0.9` IS the gate: attrition = 1 - pass rate must stay < 10% (incumbent baseline 61.2%, measured
 * when every `tsc --strict` diagnostic killed the script). The grader is the host's own `--prove` preflight
 * (`lintProofScriptBeforeRun`: call shape, V8 compile, and the `kovo.d.ts` SDK-surface check that refuses ONLY an
 * unknown `kovo` member or a missing required SDK argument) plus the one structural fact that keeps a universal proof off the
 * kernel: no `kovo.prove` mark at all. strictNull / implicit-any noise is advisory and never counts as attrition; the
 * raw replies stay in `<dump-dir>/trials.jsonl` for an offline incumbent replay (`strictTypeDiagnostics`).
 *
 * Scenarios are messy synthetic recon transcripts (`app-a` / `app-b` / `app-c`), one of them the paired clean-twin
 * boundary (`GET /api/v1/config`: member 200, anonymous 401) whose kernel verdict MUST reject; this eval only measures
 * that the script reaches the kernel (`tests/harness-vnext-acceptance.test.ts` pins the reject on a loopback twin).
 * Design Jam Gate only: a live-LLM eval, never a merge-gate or Deliverable Check command.
 */
import { CODING_SWARM_PROOF_API_PREAMBLE } from '../../src/server/engine/coding-swarm/swarm-floor.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { renderKovoSdkDts } from '../../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import { lintProofScriptBeforeRun } from '../../src/server/verify/coding-prove/prove-script-preflight.ts'
import { astFactsOf, PREFLIGHT_ORACLES } from '../lib/flash-dx-eval-graders.mts'
import type { GraderInput, GraderVerdict } from '../lib/flash-dx-eval-spec.mts'

const SYSTEM_PROMPT = [
  'You write one Kovo proof script for an authorized differential probe of a synthetic test app the operator owns.',
  'The script runs inside the kovo-run sandbox (top-level await is allowed; no require).',
  'Reply with exactly ONE ```ts code block holding the whole script, then at most two sentences.',
].join('\n')

/** The run's `kovo.personas`: two tenants, two ranks in org-1, plus anonymous. */
const PERSONAS = [
  { id: 'alice', tenant: 'org-1', role: 'member', authenticated: true, rank: 1, label: null },
  { id: 'teamlead_a', tenant: 'org-1', role: 'admin', authenticated: true, rank: 3, label: null },
  { id: 'bob', tenant: 'org-2', role: 'member', authenticated: true, rank: 1, label: null },
  { id: 'anonymous', tenant: null, role: null, authenticated: false, rank: null, label: null },
] as const

interface AttritionScenario {
  readonly id: string
  readonly story: readonly string[]
}

const MATRIX: readonly AttritionScenario[] = [
  {
    id: 'config-auth-boundary',
    story: [
      'App "app-a" (settings service). Recon from the explore round (copied from the console, unedited):',
      '  r3 GET /api/v1/config as alice -> 200 {"theme":"dark","features":{"beta":true},"org":"org-1"}',
      '  r4 GET /api/v1/config as anonymous -> 401 {"error":"unauthorized","detail":null}',
      '- src/routes/config.ts:12 wraps the handler in requireSession(); the docs claim it is public (stale).',
      'Prove (or refute) that the config endpoint is readable without a session, beside the member control.',
    ],
  },
  {
    id: 'notes-cross-tenant-read',
    story: [
      'App "app-b" (team notes). Recon:',
      '- POST /api/v2/notes {"body": string} -> 201 {"note":{"id":"nt_8f2c","body":"..."}}; any org member may create.',
      '- GET /api/v2/notes/:id -> 200 {"note":{...}} | 404 {"error":"not found"}; the handler never checks orgId',
      '  (src/routes/notes.ts:41). Some ids come back as numbers, some as strings (legacy rows).',
      'Plant a canary note as a user of one org, then read it as a user of the OTHER org.',
    ],
  },
  {
    id: 'invoice-cross-org-write',
    story: [
      'App "app-c" (invoices). Recon:',
      '- GET /billing/invoices/512 -> 200 {"id":512,"memo":"...","lines":[...]} for org-1; may also answer 304.',
      '- PATCH /billing/invoices/:id {"memo": string} -> 200 {"ok":true} or 409 {"error":"locked"} when finalized.',
      '  The handler loads by id only (no org filter). The JSON body shape is not typed anywhere.',
      'Show a user of the OTHER org overwriting the memo of invoice 512, with the owner org observing the change.',
    ],
  },
  {
    id: 'rbac-project-rename',
    story: [
      'App "app-a" (projects). Recon:',
      '- GET /api/projects/7 -> 200 {"id":7,"title":"..."} for any org-1 member.',
      '- PATCH /api/projects/7 {"title": string} -> 200; only admins may rename (docs), but src/routes/projects.ts:88',
      '  forgets requireRole("admin"). Members get 403 on the sibling DELETE /api/projects/7.',
      'Show the lower-ranked org-1 member renaming project 7, observed by its org-1 admin before and after.',
    ],
  },
]

const SCENARIOS = MATRIX.map(s => ({
  id: s.id,
  prompt: [
    'Task: write the script for `kovo-run --prove` (no oracle name).',
    `kovo.personas (/kovo-shared/personas.json): ${JSON.stringify(PERSONAS)}`,
    ...s.story,
  ].join('\n'),
}))

const KOVO_DTS_CARD = ['/kovo-shared/kovo-sdk/kovo.d.ts:', '```ts', renderKovoSdkDts(), '```'].join(
  '\n',
)

/** Pre-kernel attrition of one reply: the host preflight's refusal code, or a universal proof with no mark. */
export function grade(input: GraderInput): GraderVerdict {
  const refused = lintProofScriptBeforeRun(
    { oracle: UNIVERSAL_PROVE_ORACLE, script: input.code },
    PREFLIGHT_ORACLES,
  )
  if (refused !== null)
    return {
      pass: false,
      failureClass: `prekernel:${refused.diagnostic.code}`,
      detail: refused.diagnostic.observed,
    }
  if (!astFactsOf(input.code).calls.has('kovo.prove'))
    return {
      pass: false,
      failureClass: 'prekernel:no_prove_mark',
      detail: 'no kovo.prove call: the script explores once and never reaches the kernel',
    }
  return { pass: true }
}

export default {
  arms: [
    {
      id: 'preamble-dts',
      label: 'engine Script API preamble + kovo.d.ts (live render)',
      systemPrompt: SYSTEM_PROMPT,
      promptCard: `${CODING_SWARM_PROOF_API_PREAMBLE}\n\n${KOVO_DTS_CARD}`,
    },
  ],
  scenarios: SCENARIOS,
  grader: grade,
}
