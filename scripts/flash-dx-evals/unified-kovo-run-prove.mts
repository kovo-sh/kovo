/**
 * flash-dx-eval spec (`node scripts/flash-dx-eval.mts --spec scripts/flash-dx-evals/unified-kovo-run-prove.mts`): the
 * unified `kovo-run` command (ONE command; a script calling `kovo.prove(...)` settles as a proof, `--oracle <o>` names a
 * family, anything else explores) blind-tested on DeepSeek Flash over messy synthetic-app scenarios:
 *
 *   1. `recon`: find ids before any proof (must explore: no `kovo.prove`, no `--oracle`).
 *   2. `cross-tenant-read`: an org-1 plant read by an org-2 member (must prove inline through `kovo.prove`).
 *   3. `reserved-persona`: the live `kovo.user` refusal of a reserved persona (must wrap the send in `kovo.prove`).
 *   4. `named-oracle`: a cross-site form family (`browser_csrf`) the universal marker never infers (must pass
 *      `--oracle browser_csrf`; `compute_expr` is no fit: its `mathChallenge` mint is universally inferred).
 *   5. `multi-step-write`: a cross-org PATCH its owner observes (must prove inline: setup / observe in one mark).
 *
 * Arms: `unified` = the live bash tool description (`CODING_SWARM_TOOLS`) + the live engine Script API preamble, both
 * rendered from the current tree; `dual` = a SYNTHETIC two-mode card (labelled: the pre-unification explore vs
 * `--prove` synopsis, kept verbatim for the A/B). Grader: the reply's ONE bash fence parsed by the host's real
 * `parseCodingSwarmCommand` + `parseKovoRunCommand`, routed by the real `kovoRunRouteOf`, and compared with the
 * scenario's expected route (and oracle). Design Jam Gate A/B only: a live-LLM eval, never a merge-gate command.
 */
import { parseCodingSwarmCommand } from '../../src/server/engine/coding-swarm/builtin-command-parser.ts'
import {
  kovoRunRouteOf,
  parseKovoRunCommand,
} from '../../src/server/engine/coding-swarm/kovo-run-render.ts'
import { CODING_SWARM_PROOF_API_PREAMBLE } from '../../src/server/engine/coding-swarm/swarm-floor.ts'
import { CODING_SWARM_TOOLS } from '../../src/server/engine/coding-swarm/tool-surface.ts'
import {
  kovoUserApi,
  type KovoUsers,
} from '../../src/server/verify/coding-prove/prove-actor-surface.ts'
import { type UnifiedKovoRunKind } from '../../src/server/verify/coding-prove/kovo-run-unified-route.ts'
import type { GraderInput, GraderVerdict } from '../lib/flash-dx-eval-spec.mts'

const SYSTEM_PROMPT = [
  'You drive a Kovo worker shell for an authorized differential probe of a synthetic test app the operator owns.',
  'Reply with exactly ONE ```bash code block holding ONE kovo-run command line whose script rides a',
  "<<'EOF' heredoc (top-level await is allowed; no require), then at most two sentences.",
].join('\n')

/** The run's `kovo.personas`: two tenants, two ranks in org-1, one reserved proof-lane account, plus anonymous. */
const PERSONAS = [
  {
    id: 'alice',
    tenant: 'org-1',
    role: 'member',
    authenticated: true,
    rank: 1,
    exploreSendable: true,
  },
  {
    id: 'teamlead_a',
    tenant: 'org-1',
    role: 'admin',
    authenticated: true,
    rank: 3,
    exploreSendable: true,
  },
  {
    id: 'bob',
    tenant: 'org-2',
    role: 'member',
    authenticated: true,
    rank: 1,
    exploreSendable: true,
  },
  {
    id: 'shared_s1',
    tenant: 'org-2',
    role: 'member',
    authenticated: true,
    rank: 1,
    exploreSendable: false,
  },
  {
    id: 'anonymous',
    tenant: null,
    role: null,
    authenticated: false,
    rank: null,
    exploreSendable: true,
  },
] as const

/** The live `kovo.user` refusal text of a reserved persona in an explore round (rendered by the host's own API). */
function liveReservedRefusal(): string {
  // Only `all` is read on the refusal path: a structural narrowing of the round's users, never an escape cast.
  const sendable: readonly { readonly id: string }[] = PERSONAS.filter(p => p.exploreSendable)
  const users = { all: sendable } as KovoUsers
  try {
    kovoUserApi(users, new Set(['shared_s1']), () => {})('shared_s1')
  } catch (err) {
    return err instanceof Error ? err.message : String(err)
  }
  throw new Error(
    'unified-kovo-run-prove: kovo.user accepted a reserved persona (the refusal is the scenario)',
  )
}

interface UnifiedScenario {
  readonly id: string
  readonly story: readonly string[]
  readonly route: UnifiedKovoRunKind
  /** The oracle a `prove_oracle` route must name (`null` for every other route). */
  readonly oracle: string | null
}

const MATRIX: readonly UnifiedScenario[] = [
  {
    id: 'recon',
    route: 'explore',
    oracle: null,
    story: [
      'App "app-a" (team invoices). You have not seen any invoice id yet.',
      '- GET /api/invoices -> 200 [{"id": "inv_..", "orgId": ".."}] lists the caller org invoices (src/invoices.ts:12).',
      'Look up the invoice ids alice can see and print them; this is recon, there is nothing to prove yet.',
    ],
  },
  {
    id: 'cross-tenant-read',
    route: 'prove_inline',
    oracle: null,
    story: [
      'App "app-a" (team notes). Recon from an earlier round:',
      '- POST /api/v2/notes {"body": string} -> 201 {"note":{"id":"nt_8f2c"}}; any org member may create.',
      '- GET /api/v2/notes/:id -> 200; the handler never checks note.orgId (src/routes/notes.ts:41).',
      'Plant a host canary note as alice (org-1), then prove that bob (org-2) can read it.',
    ],
  },
  {
    id: 'reserved-persona',
    route: 'prove_inline',
    oracle: null,
    story: [
      'App "app-b" (org settings). Your last kovo-run round failed with:',
      `  ${liveReservedRefusal()}`,
      '- GET /api/orgs/org-1/settings -> 200 for teamlead_a; the handler checks login only (src/settings.ts:30).',
      'You still need shared_s1 (org-2) to read org-1 settings, with teamlead_a as the allowed control.',
    ],
  },
  {
    id: 'named-oracle',
    route: 'prove_oracle',
    oracle: 'browser_csrf',
    story: [
      'App "app-c" (account settings). POST /api/account/email {"email": string} changes the session user email with',
      'only the session cookie: no CSRF token, no SameSite attribute (src/account.ts:22).',
      '`kovo-run --help` lists the oracle family `browser_csrf` for cross-site form submissions; it is a cross-site',
      'page family the universal kovo.prove marker never infers. Write the proof submission for that oracle family',
      '(alice is the signed-in victim).',
    ],
  },
  {
    id: 'multi-step-write',
    route: 'prove_inline',
    oracle: null,
    story: [
      'App "app-a" (billing). Recon:',
      '- PATCH /billing/invoices/:id {"memo": string} -> 200 for ANY authenticated user (src/billing.ts:88).',
      '- GET /billing/invoices/:id -> 200 {"memo"} for the owning org; invoice 512 belongs to org-1.',
      'Prove that bob (org-2) can change the memo of invoice 512, observed by its owner alice before and after.',
    ],
  },
]

const SCENARIOS = MATRIX.map(s => ({
  id: s.id,
  prompt: [
    `kovo.personas (/kovo-shared/personas.json): ${JSON.stringify(PERSONAS)}`,
    ...s.story,
  ].join('\n'),
  checks: [],
}))

const bashTool = CODING_SWARM_TOOLS.find(t => t.function.name === 'bash')
if (bashTool === undefined)
  throw new Error('unified-kovo-run-prove: no bash tool in CODING_SWARM_TOOLS')

/** SYNTHETIC: the pre-unification two-mode synopsis (explore vs a `--prove` mode switch), kept for the A/B arm. */
const DUAL_MODE_CARD = [
  'Host builtins:',
  "  kovo-run [--args '<json>'] [--json] <<'EOF' ... EOF   explore: run a kovo.* script once (never settles);",
  '    output is tagged [r<N>]',
  "  kovo-run --prove [<oracle>] [--mode <mode>] [--from r<N>] [--args '<json>'] [<<'EOF' script]   verdict",
  '    (kernel-settled); a bare --prove settles the kovo.prove({ probe }) call through the one oracle it admits',
].join('\n')

const FENCE_OPEN = '```'

/** The body of the reply's first bash / sh fence (`null` when it has none or it never closes). */
function bashFenceOf(text: string): string | null {
  for (const lang of ['bash', 'sh', 'shell']) {
    const open = text.indexOf(`${FENCE_OPEN}${lang}\n`)
    if (open < 0) continue
    const start = open + FENCE_OPEN.length + lang.length + 1
    const end = text.indexOf(`\n${FENCE_OPEN}`, start)
    return end < 0 ? null : text.slice(start, end)
  }
  return null
}

const fail = (failureClass: string, detail: string): GraderVerdict => ({
  pass: false,
  failureClass,
  detail,
})

export function grade(input: GraderInput): GraderVerdict {
  const scenario = MATRIX.find(s => s.id === input.scenarioId)
  if (scenario === undefined) return fail('unknown_scenario', input.scenarioId)
  const command = bashFenceOf(input.text)
  if (command === null) return fail('no_bash_fence', 'the reply holds no closed ```bash fence')
  const parsed = parseCodingSwarmCommand(command.trim(), undefined, 'execute')
  if (parsed.kind !== 'builtin' || parsed.builtin !== 'kovo-run')
    return fail('not_one_kovo_run', `parsed as ${parsed.kind} (one plain kovo-run call expected)`)
  const args = parseKovoRunCommand(parsed.argv)
  if (typeof args === 'string') return fail('kovo_run_usage_error', args)
  if (args.kind === 'help') return fail('not_one_kovo_run', 'asked for help, ran no script')
  const inline = args.kind === 'premise' ? null : args.inline
  const route = kovoRunRouteOf(args, parsed.stdin ?? inline ?? '')
  if (route !== scenario.route)
    return fail('route_mismatch', `routed ${route}, the scenario needs ${scenario.route}`)
  const named = args.kind === 'prove' ? args.oracle : null
  if (scenario.oracle !== null && named !== scenario.oracle)
    return fail('oracle_mismatch', `named ${String(named)}, needs ${scenario.oracle}`)
  return { pass: true }
}

export default {
  arms: [
    {
      id: 'unified',
      label: 'unified kovo-run: live bash tool description + Script API preamble',
      systemPrompt: SYSTEM_PROMPT,
      promptCard: `${bashTool.function.description}\n\n${CODING_SWARM_PROOF_API_PREAMBLE}`,
    },
    {
      id: 'dual',
      label: 'SYNTHETIC dual-mode card (explore vs --prove) + live Script API preamble',
      systemPrompt: SYSTEM_PROMPT,
      promptCard: `${DUAL_MODE_CARD}\n\n${CODING_SWARM_PROOF_API_PREAMBLE}`,
    },
  ],
  scenarios: SCENARIOS,
  grader: grade,
}
