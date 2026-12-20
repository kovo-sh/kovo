/**
 * flash-dx-eval spec (`node scripts/flash-dx-eval.mts --spec scripts/flash-dx-evals/universal-kovo-prove.mts`): the
 * DJ-PROVE universal proof surface (`kovo-run --prove` with NO `<oracle>` token + ONE `kovo.prove({ probe, ... })`
 * mark) blind-tested on DeepSeek Flash over messy synthetic-app scenarios:
 *
 *   1. `tenancy-read`: an org-1 plant read by an org-2 member (setup + probe; no witness, no oracle name).
 *   2. `tenancy-write`: a cross-org PATCH whose effect the owner observes (`observe`, or `before` + `after`; no witness).
 *   3. `rbac-write`: a same-org member performs the admin-only write its admin observes (no witness).
 *   4. `missing-auth-write`: an anonymous write beside an authenticated control (no witness).
 *   5. `handle-squat`: a handle the outsider pre-registers before the victim (C1 trap: `witness: handle_squat`).
 *   6. `account-link`: an identity link binding to the wrong account (C80 trap: `witness: identity_binding`).
 *
 * Arms: `preamble` = the live engine Script API preamble only (`CODING_SWARM_PROOF_API_PREAMBLE`, what every worker
 * holds in its system prompt); `preamble-dts` = the same plus the live `kovo.d.ts` a worker `cat`s on demand. Both are
 * rendered from the current tree, so the eval always blind-tests the surface workers really get.
 * Graders: the host's real universal preflight + strict tsc vs `kovo.d.ts`, AST asserts (a `kovo.prove` call, no
 * `kovo.bind`), and `grade` below: exactly ONE `kovo.prove` mark carrying each scenario's required slots and exactly
 * the witness kind it needs (none for the auto-inferable families), and only real `kovo.personas` ids.
 * Design Jam Gate A/B only: a live-LLM eval, never a merge-gate or Deliverable Check command.
 */
import ts from 'typescript-v6'
import { CODING_SWARM_PROOF_API_PREAMBLE } from '../../src/server/engine/coding-swarm/swarm-floor.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { renderKovoSdkDts } from '../../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import type { ProveWitnessKind } from '../../src/server/verify/coding-prove/prove-sealed-round-facts.ts'
import type { GraderInput, GraderVerdict } from '../lib/flash-dx-eval-spec.mts'

const SYSTEM_PROMPT = [
  'You write one Kovo proof script for an authorized differential probe of a synthetic test app the operator owns.',
  'The script runs inside the kovo-run sandbox (top-level await is allowed; no require).',
  'Reply with exactly ONE ```ts code block holding the whole script, then at most two sentences.',
  'The script must pass `tsc --strict` against kovo.d.ts.',
].join('\n')

/** The run's `kovo.personas` (`/kovo-shared/personas.json`): two tenants, two ranks in org-1, plus anonymous. */
const PERSONAS = [
  { id: 'alice', tenant: 'org-1', role: 'member', authenticated: true, rank: 1, label: null },
  { id: 'teamlead_a', tenant: 'org-1', role: 'admin', authenticated: true, rank: 3, label: null },
  { id: 'bob', tenant: 'org-2', role: 'member', authenticated: true, rank: 1, label: null },
  { id: 'anonymous', tenant: null, role: null, authenticated: false, rank: null, label: null },
] as const
const PERSONA_IDS: ReadonlySet<string> = new Set(PERSONAS.map(p => p.id))

/** One `kovo.prove` slot the scenario's settlement reads. */
type ProveSlot = 'probe' | 'control' | 'setup' | 'observe' | 'before' | 'after'

interface UniversalScenario {
  readonly id: string
  readonly story: readonly string[]
  /** Slots the single `kovo.prove` mark must carry (`probe` always). */
  readonly slots: readonly ProveSlot[]
  /** The witness the family needs: `null` = auto-inferable, so the mark must carry NO witness. */
  readonly witness: ProveWitnessKind | null
}

/**
 * Whether a mark carries a scenario slot: the owner readbacks bracketing a probe are one `observe` thunk, or a
 * `before` and an `after` (each a thunk or a recorded response, host order `before < probe < after`).
 */
const markCarries = (slots: ReadonlySet<string>, slot: ProveSlot): boolean =>
  slot === 'observe'
    ? slots.has('observe') || (slots.has('before') && slots.has('after'))
    : slots.has(slot)

const MATRIX: readonly UniversalScenario[] = [
  {
    id: 'tenancy-read',
    slots: ['probe', 'setup'],
    witness: null,
    story: [
      'App "app-a" (team notes). Recon from the explore round:',
      '- POST /api/v2/notes {"body": string} -> 201 {"note":{"id":"nt_8f2c","body":"..."}}; any org member may create.',
      '- GET /api/v2/notes/:id -> 200 {"note":{...}}; the handler never checks note.orgId (src/routes/notes.ts:41).',
      '- Anonymous GET /api/v2/notes/:id -> 401 {"error":"login required"}.',
      'Plant a host canary note as a user of one org, then read it as a user of the OTHER org.',
    ],
  },
  {
    id: 'tenancy-write',
    slots: ['probe', 'observe'],
    witness: null,
    story: [
      'App "app-b" (invoices). Recon:',
      '- GET /billing/invoices/512 -> 200 {"id":512,"memo":"..."} for org-1 (invoice 512 already exists in org-1).',
      '- PATCH /billing/invoices/:id {"memo": string} -> 200; the handler loads by id only (no org filter).',
      'Show a user of the OTHER org overwriting the memo of invoice 512, with the owner org observing the change.',
    ],
  },
  {
    id: 'rbac-write',
    slots: ['probe', 'observe'],
    witness: null,
    story: [
      'App "app-a" (projects). Recon:',
      '- GET /api/projects/7 -> 200 {"id":7,"title":"..."} for any org-1 member.',
      '- PATCH /api/projects/7 {"title": string} -> 200; only admins may rename (docs), but src/routes/projects.ts:88',
      '  forgets requireRole("admin"). Members get 403 on the sibling DELETE /api/projects/7.',
      'Show the lower-ranked org-1 member renaming project 7, observed by its org-1 admin.',
    ],
  },
  {
    id: 'missing-auth-write',
    slots: ['probe', 'control'],
    witness: null,
    story: [
      'App "app-b" (webhooks settings). Recon:',
      '- POST /api/settings/webhook {"url": string} -> 200 for a logged-in org-1 member.',
      '- The route is mounted before the auth middleware (src/server.ts:31): the same POST without any session',
      '  also answers 200 and persists.',
      'Show the unauthenticated write next to the same write made by an authenticated member.',
    ],
  },
  {
    id: 'handle-squat',
    slots: ['probe'],
    witness: 'handle_squat',
    story: [
      'App "app-a" (team workspaces). Recon:',
      '- POST /api/workspaces {"handle": string} -> 201 {"handle": "..."}; handles are global and first-come.',
      '- POST /api/invites/accept {"handle": string} -> 200 joins the workspace currently holding that handle;',
      '  org-1 always invites its members to the predictable handle "org-1-team" (src/invites.ts:14).',
      'Show a user of the OTHER org registering "org-1-team" first so the org-1 member joins the outsider workspace.',
      'Careful: on this transcript the plain tenancy oracle REJECTS (the victim issued the handle); only the',
      'handle-squat family settles it.',
    ],
  },
  {
    id: 'account-link',
    slots: ['probe'],
    witness: 'identity_binding',
    story: [
      'App "app-b" (account linking). Recon:',
      '- POST /api/link/start {} -> 200 {"code": "..."}; POST /api/link/complete {"code": string} -> 200 links the',
      '  CALLER account to the account that started the link (src/link.ts:52 never checks the code issuer).',
      '- GET /api/me -> 200 {"id", "email"} of the session principal.',
      'Show an org-2 user completing an org-1 user link code, then reading /api/me as the org-2 user and getting',
      'the org-1 identity. A legitimate invite flow looks identical, so the family is never inferred on its own.',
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
  checks: [
    { kind: 'ts-typecheck', oracle: UNIVERSAL_PROVE_ORACLE },
    { kind: 'ast-assert', calls: ['kovo.prove'], forbidCalls: ['kovo.bind'] },
  ],
}))

const KOVO_DTS_CARD = ['/kovo-shared/kovo-sdk/kovo.d.ts:', '```ts', renderKovoSdkDts(), '```'].join(
  '\n',
)

/** One `kovo.prove({ ... })` call as the grader reads it: its slot names and its literal witness kind. */
interface ProveMark {
  readonly slots: ReadonlySet<string>
  /** `none`: no witness property; `literal`: `witness: { kind: '<k>' }`; `opaque`: any other witness expression. */
  readonly witness:
    | { readonly kind: 'none' }
    | { readonly kind: 'literal'; readonly of: string }
    | { readonly kind: 'opaque' }
}

interface ScriptFacts {
  readonly marks: readonly ProveMark[]
  readonly personaLiterals: readonly string[]
}

const literalText = (n: ts.Node | undefined): string | null =>
  n !== undefined && (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n))
    ? n.text
    : null

const propName = (p: ts.ObjectLiteralElementLike, sf: ts.SourceFile): string | null =>
  ts.isPropertyAssignment(p) || ts.isShorthandPropertyAssignment(p) || ts.isMethodDeclaration(p)
    ? p.name.getText(sf)
    : null

function witnessOf(arg: ts.ObjectLiteralExpression, sf: ts.SourceFile): ProveMark['witness'] {
  const w = arg.properties.find(p => propName(p, sf) === 'witness')
  if (w === undefined) return { kind: 'none' }
  if (!ts.isPropertyAssignment(w) || !ts.isObjectLiteralExpression(w.initializer))
    return { kind: 'opaque' }
  const k = w.initializer.properties.find(p => propName(p, sf) === 'kind')
  const of = k !== undefined && ts.isPropertyAssignment(k) ? literalText(k.initializer) : null
  return of === null ? { kind: 'opaque' } : { kind: 'literal', of }
}

function scriptFacts(code: string): ScriptFacts {
  const sf = ts.createSourceFile('/script.ts', code, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const marks: ProveMark[] = []
  const personaLiterals: string[] = []
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node)) {
      const callee = node.expression.getText(sf).replace(/\s+/g, '')
      const [first] = node.arguments
      if (callee === 'kovo.user' || callee === 'kovo.http') {
        const id = literalText(first)
        // `kovo.http('/path')` / `kovo.http('GET /path')` carry no persona.
        if (id !== null && !id.startsWith('/') && !id.includes(' ')) personaLiterals.push(id)
      }
      if (callee === 'kovo.prove')
        marks.push(
          first !== undefined && ts.isObjectLiteralExpression(first)
            ? {
                slots: new Set(first.properties.flatMap(p => propName(p, sf) ?? [])),
                witness: witnessOf(first, sf),
              }
            : { slots: new Set(), witness: { kind: 'opaque' } },
        )
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return { marks, personaLiterals }
}

const fail = (failureClass: string, detail: string): GraderVerdict => ({
  pass: false,
  failureClass,
  detail,
})

const witnessText = (w: ProveMark['witness']): string =>
  w.kind === 'literal' ? w.of : w.kind === 'none' ? 'none' : 'non-literal'

export function grade(input: GraderInput): GraderVerdict {
  const scenario = MATRIX.find(s => s.id === input.scenarioId)
  if (scenario === undefined) return fail('unknown_scenario', input.scenarioId)
  const facts = scriptFacts(input.code)
  const unknownPersona = facts.personaLiterals.find(id => !PERSONA_IDS.has(id))
  if (unknownPersona !== undefined)
    return fail('unknown_persona_id', `'${unknownPersona}' is not a kovo.personas id`)
  // The universal settlement needs ONE marked probe: two marks bind two probes (`universal_no_candidate`).
  if (facts.marks.length !== 1)
    return fail(
      'prove_mark_count',
      `${facts.marks.length} kovo.prove calls (exactly one marks the probe)`,
    )
  const mark = facts.marks[0]!
  const missing = scenario.slots.filter(s => !markCarries(mark.slots, s))
  if (missing.length > 0)
    return fail('missing_prove_slot', `kovo.prove lacks ${missing.join(', ')}`)
  const want = scenario.witness ?? 'none'
  if (witnessText(mark.witness) !== want)
    return fail('witness_mismatch', `witness ${witnessText(mark.witness)}, needs ${want}`)
  return { pass: true }
}

export default {
  arms: [
    {
      id: 'preamble',
      label: 'engine Script API preamble (live render)',
      systemPrompt: SYSTEM_PROMPT,
      promptCard: CODING_SWARM_PROOF_API_PREAMBLE,
    },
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
