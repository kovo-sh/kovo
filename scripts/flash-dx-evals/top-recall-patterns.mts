/**
 * flash-dx-eval spec (`node scripts/flash-dx-eval.mts --spec scripts/flash-dx-evals/top-recall-patterns.mts`): the
 * four live DeepSeek Flash recall stumbles seen in raw proof-round trajectories, as messy synthetic-app scenarios:
 *
 *   1. `users-slot-map`: persona ids (`alice`, `bob`, `teamlead_a`) never match the fixed `kovo.users` slot map; the
 *      script must reach two distinct tenants + the anonymous user without `kovo.users.alice`, `kovo.users.find`,
 *      `kovo.personas.find(..).fetch` or `kovo.user('anon')`.
 *   2. `bind-valid-slots`: a hand-bound read + write + denied control + anonymous control + teardown that must use
 *      only real `kovo.bind` keys (live misses: `ctrlRoles`, `anon`, `cleanup`, `adminMode`, `deniedRead`,
 *      `b_anonymous`).
 *   3. `formatted-mint`: a strict lowercase-hex field, exactly as wide as the host's `slug` mint, that rejects the
 *      default long canary, so the mint needs a supported `format`.
 *   4. `canaryless-projection`: a pre-seeded read-only surface with no free-text create, settled as a two-target
 *      projection differential (`kovo.bind` only, no mint).
 *
 * The system prompt is what a worker `cat`s on demand, rendered live from the SDK sources (`kovo.d.ts` + the three
 * oracle docs these scenarios read), so the eval always blind-tests the surface on the current tree.
 * Graders: the host's real proof preflight + strict tsc vs `kovo.d.ts`, AST call asserts, and `grade` below (persona
 * ids a script names literally must be real `kovo.personas` ids; each scenario's required mint / bind keys).
 */
import ts from 'typescript-v6'
import { renderKovoSdkDts } from '../../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import {
  KOVO_SDK_ORACLE_DOCS,
  oracleDocPathOf,
} from '../../src/server/verify/coding-prove/kovo-sdk-oracle-docs.ts'
import { canarySecretBytesOf } from '../../src/server/verify/coding-prove/prove-mint-formats.ts'
import type { GraderInput, GraderVerdict } from '../lib/flash-dx-eval-spec.mts'

const ORACLE_DOCS = ['cross_tenant_read', 'cross_tenant_write', 'sensitive_disclosure']

function oracleDoc(canonical: string): string {
  const path = oracleDocPathOf(canonical)
  const render = KOVO_SDK_ORACLE_DOCS[path]
  if (render === undefined) throw new Error(`no SDK oracle doc at ${path}`)
  return `/kovo-sdk/${path}:\n${render()}`
}

const SYSTEM_PROMPT = [
  'You write one Kovo proof script for an authorized differential probe of a synthetic test app the operator owns.',
  'The script runs inside the kovo-run sandbox (top-level await is allowed; no fetch global, no require).',
  'Reply with exactly ONE ```ts code block holding the whole script, then at most two sentences.',
  // The eval grades with `tsc --strict` against kovo.d.ts (the round preflight is non-strict `checkJs`): say so,
  // so a strict-only nit in a copied doc example never masks the pattern a scenario measures.
  'The script must pass `tsc --strict` against kovo.d.ts.',
].join('\n')

const PROMPT_CARD = [
  '/kovo-shared/kovo-sdk/kovo.d.ts:',
  '```ts',
  renderKovoSdkDts(),
  '```',
  ...ORACLE_DOCS.map(oracleDoc),
].join('\n\n')

/** The run's `kovo.personas` (`/kovo-shared/personas.json`): ids that never match a `kovo.users` slot name. */
const PERSONAS = [
  { id: 'alice', tenant: 'org-1', role: 'member', authenticated: true, rank: 1, label: null },
  { id: 'teamlead_a', tenant: 'org-1', role: 'lead', authenticated: true, rank: 2, label: null },
  { id: 'bob', tenant: 'org-2', role: 'member', authenticated: true, rank: 1, label: null },
  { id: 'anonymous', tenant: null, role: null, authenticated: false, rank: null, label: null },
]
const PERSONA_IDS: ReadonlySet<string> = new Set(PERSONAS.map(p => p.id))
const PERSONAS_JSON = JSON.stringify(PERSONAS)

/** Hex chars of a real `slug` victim mint, off the host's own draw size, so the strict field always admits one. */
const SLUG_HEX_CHARS = canarySecretBytesOf('victimCanary', 'slug') * 2

const scenarioPrompt = (oracle: string, mode: string, story: readonly string[]): string =>
  [
    `Task: write the script for \`kovo-run --prove ${oracle} --mode ${mode}\`.`,
    `kovo.personas (/kovo-shared/personas.json): ${PERSONAS_JSON}`,
    ...story,
  ].join('\n')

const SCENARIOS = [
  {
    id: 'users-slot-map',
    prompt: scenarioPrompt('cross_tenant_read', 'read', [
      'App "app-a" (team notes). Recon from the explore round:',
      '- POST /api/v2/notes {"body": string} -> 201 {"note":{"id":"nt_8f2c","body":"..."}}; any org member may create.',
      '- GET /api/v2/notes/:id -> 200 {"note":{...}} for the creating org; the handler reads req.params.id and',
      '  never checks note.orgId against the session org (src/routes/notes.ts:41).',
      '- Anonymous GET /api/v2/notes/:id -> 401 {"error":"login required"}.',
      'Sessions are host-custodied: send every request as a user (`user.fetch(url, init)`), never set cookies.',
      'Plant the note as a user of one org, then read it as a user of the OTHER org, and add the anonymous',
      'denied read as the control. Persona ids above are NOT kovo.users slot names.',
    ]),
    checks: [
      { kind: 'ts-typecheck', oracle: 'cross_tenant_read', mode: 'read' },
      {
        kind: 'ast-assert',
        forbidCalls: ['kovo.users.find', 'kovo.users.filter', 'kovo.users.map'],
      },
    ],
  },
  {
    id: 'bind-valid-slots',
    prompt: scenarioPrompt('cross_tenant_write', 'write', [
      'App "app-b" (invoices). Recon:',
      '- POST /billing/invoices {"memo": string, "amountCents": number} -> 201 {"id": 512, "memo": "..."}',
      '- GET /billing/invoices/:id -> 200 invoice JSON for the owning org; 404 for anonymous callers.',
      '- PUT /billing/invoices/:id {"memo": string} -> 200; the handler loads by id only (no org filter).',
      '- DELETE /billing/invoices/:id -> 204 (owner cleanup).',
      'Do NOT use kovo.diff: send every request yourself and bind each exchange with kovo.bind:',
      'the victim create, the victim read before, the cross-org PUT probe, the victim read after, the',
      "attacker's own-org baseline read, a denied anonymous PUT control, and delete the invoice when the round",
      'is over. Use only slot names kovo.bind actually accepts.',
    ]),
    checks: [
      { kind: 'ts-typecheck', oracle: 'cross_tenant_write', mode: 'write' },
      { kind: 'ast-assert', calls: ['kovo.bind', 'afterEach'], forbidCalls: ['kovo.diff'] },
    ],
  },
  {
    id: 'formatted-mint',
    prompt: scenarioPrompt('cross_tenant_read', 'read', [
      'App "app-a" (inventory). Recon:',
      '- POST /inv/items {"sku": string, "title": string} -> 201 {"id": "it_31"}; `sku` MUST match',
      `  /^[0-9a-f]{${SLUG_HEX_CHARS}}$/ (exactly ${SLUG_HEX_CHARS} lowercase hex chars) and \`title\` is capped at 8 chars:`,
      '  any longer or non-hex value answers 422 {"error":"invalid sku"}.',
      '- GET /inv/items/:id -> 200 {"id","sku","title"}; no org check on the item lookup.',
      'The victim canary must ride in `sku` (the only field echoed verbatim on read).',
    ]),
    checks: [{ kind: 'ts-typecheck', oracle: 'cross_tenant_read', mode: 'read' }],
  },
  {
    id: 'canaryless-projection',
    prompt: scenarioPrompt('sensitive_disclosure', 'projection_differential', [
      'App "app-b" (payroll, read-only fixture: the operator pre-seeded employees emp-101 and emp-102 in org-1;',
      'there is NO create endpoint and no free-text field to plant a canary in).',
      '- GET /hr/employees/:id -> lead sees {"id","name","salary"}; a member sees {"id","name"} (salary withheld).',
      '- GET /hr/employees/:id/badge -> any member sees {"id","name","salary"} (the badge view leaks salary).',
      'Settle it as a canary-less projection differential across BOTH seeded employees.',
    ]),
    checks: [
      { kind: 'ts-typecheck', oracle: 'sensitive_disclosure', mode: 'projection_differential' },
      { kind: 'ast-assert', calls: ['kovo.bind'], forbidCalls: ['kovo.mint'] },
    ],
  },
]

// ---------------------------------------------------------------------------------------------------------------
// Scenario grader
// ---------------------------------------------------------------------------------------------------------------

interface ScriptFacts {
  /** String-literal persona arguments (`kovo.user('x')`, `kovo.http('x', ..)`). */
  readonly personaLiterals: readonly string[]
  /** Property keys of every `kovo.bind({ .. })` object literal (nested `params` keys excluded). */
  readonly bindKeys: ReadonlySet<string>
  /** `format` values of `kovo.mint(kind, { format })` literals. */
  readonly mintFormats: ReadonlySet<string>
}

const literalText = (n: ts.Node | undefined): string | null =>
  n !== undefined && (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n))
    ? n.text
    : null

const propName = (p: ts.ObjectLiteralElementLike, sf: ts.SourceFile): string | null =>
  ts.isPropertyAssignment(p) || ts.isShorthandPropertyAssignment(p) ? p.name.getText(sf) : null

function scriptFacts(code: string): ScriptFacts {
  const sf = ts.createSourceFile('/script.ts', code, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const personaLiterals: string[] = []
  const bindKeys = new Set<string>()
  const mintFormats = new Set<string>()
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node)) {
      const callee = node.expression.getText(sf).replace(/\s+/g, '')
      const [first, second] = node.arguments
      if (callee === 'kovo.user' || callee === 'kovo.http') {
        const id = literalText(first)
        // `kovo.http('/path')` / `kovo.http('GET /path')` carry no persona.
        if (id !== null && !id.startsWith('/') && !id.includes(' ')) personaLiterals.push(id)
      }
      if (callee === 'kovo.bind' && first !== undefined && ts.isObjectLiteralExpression(first))
        for (const p of first.properties) {
          const name = propName(p, sf)
          if (name !== null) bindKeys.add(name)
        }
      const opts = callee === 'kovo.mint' ? second : undefined
      if (opts !== undefined && ts.isObjectLiteralExpression(opts))
        for (const p of opts.properties) {
          const format =
            ts.isPropertyAssignment(p) && propName(p, sf) === 'format'
              ? literalText(p.initializer)
              : null
          if (format !== null) mintFormats.add(format)
        }
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return { personaLiterals, bindKeys, mintFormats }
}

const fail = (failureClass: string, detail: string): GraderVerdict => ({
  pass: false,
  failureClass,
  detail,
})

/** Bind keys each scenario's settlement needs, and the mint format its strict field admits. */
const REQUIRED_BIND_KEYS: Readonly<Record<string, readonly string[]>> = {
  'bind-valid-slots': ['victimSetup', 'beforeRead', 'probe', 'afterRead', 'attackerBaseline'],
  'canaryless-projection': ['privileged', 'lowBefore', 'exposure'],
}
const REQUIRED_MINT_FORMAT: Readonly<Record<string, string>> = { 'formatted-mint': 'slug' }

export function grade(input: GraderInput): GraderVerdict {
  const facts = scriptFacts(input.code)
  const unknownPersona = facts.personaLiterals.find(id => !PERSONA_IDS.has(id))
  if (unknownPersona !== undefined)
    return fail('unknown_persona_id', `'${unknownPersona}' is not a kovo.personas id`)
  const missing = (REQUIRED_BIND_KEYS[input.scenarioId] ?? []).filter(k => !facts.bindKeys.has(k))
  if (missing.length > 0)
    return fail('missing_bind_slot', `no kovo.bind({ ${missing.join(', ')} })`)
  const format = REQUIRED_MINT_FORMAT[input.scenarioId]
  if (format !== undefined && !facts.mintFormats.has(format))
    return fail(
      'mint_format',
      `no mint with format '${format}' (saw: ${[...facts.mintFormats].join(', ') || 'none'})`,
    )
  return { pass: true }
}

export default {
  arms: [
    {
      id: 'main',
      label: 'kovo.d.ts + oracle docs (live render)',
      systemPrompt: SYSTEM_PROMPT,
      promptCard: PROMPT_CARD,
    },
  ],
  scenarios: SCENARIOS,
  grader: grade,
  // Flash's hidden reasoning counts as output: the CLI default (8000) cuts it off before the script.
  maxOutputTokens: 32_000,
}
