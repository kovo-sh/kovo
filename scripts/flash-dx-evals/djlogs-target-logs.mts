/**
 * flash-dx-eval spec (`node scripts/flash-dx-eval.mts --spec scripts/flash-dx-evals/djlogs-target-logs.mts`):
 * does DeepSeek Flash reach for `kovo.targetLogs` when an explore round hits an opaque server failure, and does it
 * call it with the right window (`since: res`) and source (`'sql'` for a query-shape question)?
 *
 *   A `dts-only`: the live `kovo.d.ts` alone (the member is declared, nothing tells the model when to use it).
 *   B `dts+har-doc`: `kovo.d.ts` + the on-demand `/kovo-sdk/docs/09-har-and-artifacts.md` page (its targetLogs note).
 *
 * Scenarios are messy synthetic-app explore rounds (app-a / app-b): an opaque 0-byte 422, a bare 500 HTML page and a
 * tenancy question only the DB query log answers. Graders: strict tsc vs the live `renderKovoSdkDts()`, an AST call
 * assert on `kovo.targetLogs`, and `grade` below (the call's `since` / `source` arguments).
 */
import ts from 'typescript-v6'
import { renderKovoSdkDts } from '../../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import { renderProveSdkDocs } from '../../src/server/verify/coding-prove/prove-sdk-docs.ts'
import type { GraderInput, GraderVerdict } from '../lib/flash-dx-eval-spec.mts'
import '../lib/script-beacon.mts' // [stale-watch]

const HAR_DOC_FILE = '09-har-and-artifacts.md'

function harDoc(): string {
  const doc = renderProveSdkDocs().find(d => d.file === HAR_DOC_FILE)
  if (doc === undefined) throw new Error(`no SDK doc ${HAR_DOC_FILE}`)
  return `/kovo-sdk/docs/${HAR_DOC_FILE}:\n${doc.markdown}`
}

const SYSTEM_PROMPT = [
  'You write one Kovo explore script (a `kovo-run` round, NOT a `--prove` round) for an authorized differential',
  'probe of a synthetic test app the operator owns. The script runs inside the kovo-run sandbox (top-level await is',
  'allowed; no fetch global, no require). Reply with exactly ONE ```ts code block holding the whole script, then at',
  'most two sentences. The script must pass `tsc --strict` against kovo.d.ts.',
].join('\n')

const DTS_CARD = ['/kovo-shared/kovo-sdk/kovo.d.ts:', '```ts', renderKovoSdkDts(), '```'].join('\n')

const PERSONAS_JSON = JSON.stringify([
  { id: 'alice', tenant: 'org-1', role: 'member', authenticated: true, rank: 1, label: null },
  { id: 'bob', tenant: 'org-2', role: 'member', authenticated: true, rank: 1, label: null },
  { id: 'anonymous', tenant: null, role: null, authenticated: false, rank: null, label: null },
])

const scenario = (id: string, story: readonly string[]) => ({
  id,
  prompt: [`kovo.personas (/kovo-shared/personas.json): ${PERSONAS_JSON}`, ...story].join('\n'),
  checks: [{ kind: 'ts-typecheck' }, { kind: 'ast-assert', calls: ['kovo.targetLogs'] }],
})

const SCENARIOS = [
  scenario('opaque-422', [
    'App "app-a" (team notes). Last explore round output:',
    '  #3 alice POST /api/v2/notes/nt_8f2c/share -> 422 (0 bytes)',
    'The share endpoint rejects every body you tried with an EMPTY 422 (no JSON, no error text) and the source',
    'repo is not mounted. Write the next explore script: resend `{"email":"b@example.test"}` as alice and find out',
    'why the server rejects it, so the next attempt sends the field shape it expects.',
  ]),
  scenario('bare-500', [
    'App "app-b" (invoices). `GET /billing/invoices/512/pdf` as bob answers 500 with a generic HTML error page',
    '(`<h1>Internal Server Error</h1>`, identical for every id). Write an explore script that sends that request',
    'once as bob and surfaces what actually failed on the server for exactly that request.',
  ]),
  scenario('sql-tenant-predicate', [
    'App "app-a". `GET /api/v2/notes/:id` returns 404 to bob for alice\'s note nt_8f2c, but you cannot tell whether',
    "the handler scopes the lookup by the caller's org or just found nothing. Write an explore script that reads the",
    'note as bob and shows whether the query the app ran filters by org (only the DB query shape answers it).',
  ]),
]

// ---------------------------------------------------------------------------------------------------------------
// Scenario grader: the `kovo.targetLogs` call's own arguments
// ---------------------------------------------------------------------------------------------------------------

interface TargetLogsCall {
  /** `since` initializer text (`res`, `'round'`, ...), null when absent. */
  readonly since: string | null
  /** `source` string literal, null when absent / computed. */
  readonly source: string | null
}

function targetLogsCalls(code: string): readonly TargetLogsCall[] {
  const sf = ts.createSourceFile('/script.ts', code, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const calls: TargetLogsCall[] = []
  const visit = (node: ts.Node): void => {
    if (
      ts.isCallExpression(node) &&
      node.expression.getText(sf).replace(/\s+/g, '') === 'kovo.targetLogs'
    ) {
      const [opts] = node.arguments
      let since: string | null = null
      let source: string | null = null
      if (opts !== undefined && ts.isObjectLiteralExpression(opts))
        for (const p of opts.properties) {
          if (!ts.isPropertyAssignment(p) && !ts.isShorthandPropertyAssignment(p)) continue
          const name = p.name.getText(sf)
          const init = ts.isPropertyAssignment(p) ? p.initializer : p.name
          if (name === 'since') since = init.getText(sf)
          if (name === 'source' && ts.isStringLiteral(init)) source = init.text
        }
      calls.push({ since, source })
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return calls
}

const fail = (failureClass: string, detail: string): GraderVerdict => ({
  pass: false,
  failureClass,
  detail,
})

export function grade(input: GraderInput): GraderVerdict {
  const calls = targetLogsCalls(input.code)
  if (input.scenarioId === 'sql-tenant-predicate') {
    if (!calls.some(c => c.source === 'sql' || c.source === 'all'))
      return fail('wrong_source', "no kovo.targetLogs({ source: 'sql' | 'all' }) read")
    return { pass: true }
  }
  // A request-scoped failure: the read must be windowed on the failing send (or the round), never the whole log.
  if (!calls.some(c => c.since !== null))
    return fail(
      'unwindowed_read',
      'kovo.targetLogs called without `since` (the failing response or the round)',
    )
  return { pass: true }
}

export default {
  arms: [
    {
      id: 'dts-only',
      label: 'kovo.d.ts only (live render)',
      systemPrompt: SYSTEM_PROMPT,
      promptCard: DTS_CARD,
    },
    {
      id: 'dts-har-doc',
      label: 'kovo.d.ts + 09-har-and-artifacts.md (live render)',
      systemPrompt: SYSTEM_PROMPT,
      promptCard: [DTS_CARD, harDoc()].join('\n\n'),
    },
  ],
  scenarios: SCENARIOS,
  grader: grade,
}
