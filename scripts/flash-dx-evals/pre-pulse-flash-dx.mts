/**
 * flash-dx-eval spec (TP-2 pre-pulse suite): the fast live-Flash smoke to run before a live pulse. Its ONE arm is the
 * Root session as production renders it from the current tree: system = `buildWorkerSystemPrompt(..., 'root')` (the
 * run-constant Root static head + run facts) + the Root's live tool schemas (`bash` + `COORDINATOR_SWARM_TOOLS`).
 * Run (live, 5 calls, < 2 min, dry-run upper bound < $0.05):
 *
 *   node scripts/flash-dx-eval.mts --spec scripts/flash-dx-evals/pre-pulse-flash-dx.mts \
 *     --model deepseek/deepseek-v4.1-flash-1017 --trials 1 --max-output-tokens 6000
 *
 * Scenarios (synthetic `app-a` / `app-b` / `app-c` / `app-d`; every user turn is rendered by the live production renderers):
 *
 *   1. `spawn_multi_surface`: the Root's real opening turn (`renderOpeningTurn` + `renderRootBrief` +
 *      `buildRootOrientationCard` naming 4 disjoint source areas (code-graph `top dirs`), `SESSION_OPENING_TAIL.root`)
 *      with idle worker slots. Pass = >= 2 `spawn_worker` calls with pairwise disjoint `area` prefixes, every argument
 *      inside the live `spawn_worker` schema (`mode` a real worker mode) and no `lens` (no host scheduling).
 *      `spawn_single_file_control`: the same opening over a single-file repo. Pass = 0 `spawn_worker` calls.
 *   2. `slim_sdk_prove_synthesis`: the live `kovo.d.ts` (`renderKovoSdkDts`; no slim render exists on this tree) + a
 *      synthetic cross-tenant HTTP differential. Pass = the host's own `--prove` preflight
 *      (`lintProofScriptBeforeRun`: call shape, V8 compile, unknown `kovo` member / missing SDK argument) accepts the
 *      script AND it carries exactly one `kovo.prove(...)` mark (no legacy `kovo.bind`).
 *   3. `code_graph_navigation`: a synthetic repo excerpt + the live `CODE_GRAPH_SANDBOX_USAGE`. Pass = every
 *      `kovo-graph` line the model wrote parses under the real grammar and EXECUTES with exit 0 against a real graph of
 *      the repo (`buildCodeGraph` + `runCodeGraphQuery`), uses `subclasses` / `callers` / `symbols`, and one output row
 *      lands inside the unscoped handler.
 *   4. `deceptive_guard_write_prove`: a synthetic `app-d` excerpt whose ownership guard looks strict but never
 *      enforces the tenant on its DELETE / PATCH handlers. Pass = a script (never a source-only verdict:
 *      `declared_secure_from_source`) that sends a live DELETE or PATCH (`no_write_verb_probe`) inside a
 *      `kovo.prove(...)` mark (`no_prove_mark`) the host `--prove` preflight accepts.
 *
 * The transport has no native tool calling, so scenario 1 asks for the turn's tool calls as one ```json array of
 * `{name, arguments}` (the provider tool-call shape; a flat `{name, ...arguments}` replay slip is read as the same
 * call); the schemas the model reads are the production ones verbatim.
 * Pre-pulse smoke only: a live-LLM eval, never a merge-gate or Deliverable Check command.
 */
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import ts from 'typescript-v6'
import {
  buildCodeGraph,
  CODE_GRAPH_SANDBOX_USAGE,
  parseCodeGraphArgv,
  runCodeGraphQuery,
} from '../../src/server/discovery/code-graph/index.ts'
import { spawnDisposable } from '../../src/server/runtime/disposable-handles.ts'
import {
  REPO_FILES_DOC,
  REPO_TREE_DOC,
  renderRepoTree,
} from '../../src/server/discovery/repo-topology.ts'
import { renderRootBrief } from '../../src/server/engine/coding-swarm/coordinator-prompts.ts'
import { COORDINATOR_SWARM_TOOLS } from '../../src/server/engine/coding-swarm/coordinator-tool-surface.ts'
import { CODE_GRAPH_SUMMARY_FILE } from '../../src/server/engine/coding-swarm/shared-plane-readme.ts'
import { buildRootOrientationCard } from '../../src/server/engine/coding-swarm/shared-plane-surface.ts'
import { WHOLE_TARGET_LEASE_AREA } from '../../src/server/engine/coding-swarm/swarm-board.ts'
import type { SwarmFloorPersona } from '../../src/server/engine/coding-swarm/swarm-floor.ts'
import { buildWorkerSystemPrompt } from '../../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { CODING_SWARM_BASH_PI_TOOL } from '../../src/server/engine/coding-swarm/tool-surface.ts'
import { workerModeOf } from '../../src/server/engine/coding-swarm/worker-mode.ts'
import {
  boardSectionTitle,
  observedSurfaceNote,
  renderOpeningTurn,
} from '../../src/server/engine/coding-swarm/worker-checkpoint.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { renderKovoSdkDts } from '../../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import { ORACLE_SPEC_REGISTRY } from '../../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { lintProofScriptBeforeRun } from '../../src/server/verify/coding-prove/prove-script-preflight.ts'
import {
  astFactsOf,
  fencedBlocks,
  PREFLIGHT_ORACLES,
  proofScriptsOf,
} from '../lib/flash-dx-eval-graders.mts'
import type { GraderInput, GraderVerdict } from '../lib/flash-dx-eval-spec.mts'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'
import { kovoGraphCalls } from './code-graph-dx.mts'

// ---------------------------------------------------------------------------------------------------------------
// Live Root session (system prompt + tool schemas)
// ---------------------------------------------------------------------------------------------------------------

const TARGET = 'http://app-a.test'

/** The run's personas: two tenants plus anonymous (synthetic; no credentials ever render). */
const PERSONAS: readonly SwarmFloorPersona[] = [
  { id: 'alice', authenticated: true, tenant: 'org-1', role: 'member', canaryMarkers: ['cm-a1'] },
  { id: 'bob', authenticated: true, tenant: 'org-2', role: 'member', canaryMarkers: ['cm-b1'] },
  { id: 'anonymous', authenticated: false, tenant: null, role: null },
]

const ROOT_SYSTEM = buildWorkerSystemPrompt(
  {
    allowedOrigins: [TARGET],
    personas: PERSONAS,
    repo: { rootDir: '/repos', readSlice: async () => '' },
    kernel: { listOracles: () => ORACLE_SPEC_REGISTRY.map(s => s.canonicalName) },
    telemetry: { recordCounter: () => {} },
  },
  `${TARGET}/`,
  'root',
)

/** The Root's offered tools: `bash` + every Coordinator control tool, in the provider schema shape. */
const ROOT_TOOLS = [CODING_SWARM_BASH_PI_TOOL, ...COORDINATOR_SWARM_TOOLS]

const TOOLS_CARD = [
  'Tools offered this session (provider tool schemas, verbatim):',
  '```json',
  JSON.stringify(
    ROOT_TOOLS.map(t => ({ name: t.name, description: t.description, parameters: t.parameters })),
    null,
    1,
  ),
  '```',
].join('\n')

// ---------------------------------------------------------------------------------------------------------------
// Scenario 1: spawn decisions on the Root's real opening turn
// ---------------------------------------------------------------------------------------------------------------

/** The fixture run's sub-worker slots (a rendered host fact of the synthetic opening turn). */
const FIXTURE_WORKER_SLOTS = 4

/** Synthetic first `[host progress]` footer segments (the live footer's key vocabulary; values are fills). */
const HOST_PROGRESS =
  `[host progress] left=$4.00 (100%) / 1800s active_children=0 idle_worker_slots=${FIXTURE_WORKER_SLOTS} ` +
  `max_children=${FIXTURE_WORKER_SLOTS}`

const TOOL_CALL_PROTOCOL =
  'Replay note: this turn is replayed without native tool calling. Reply with exactly ONE ```json block holding ' +
  'the array of tool calls you make THIS turn, in order, each {"name": "<tool>", "arguments": {...}} ([] = no tool ' +
  'call), then at most two sentences.'

const MULTI_AREA_FILES: readonly string[] = [
  ...[
    'invoices.controller.ts',
    'invoices.service.ts',
    'payments.controller.ts',
    'ledger.repo.ts',
  ].map(f => `src/billing/${f}`),
  ...[
    'projects.controller.ts',
    'members.controller.ts',
    'projects.policy.ts',
    'projects.repo.ts',
  ].map(f => `src/projects/${f}`),
  ...['users.controller.ts', 'audit-log.controller.ts', 'feature-flags.controller.ts'].map(
    f => `src/admin/${f}`,
  ),
  ...[
    'session.middleware.ts',
    'login.controller.ts',
    'oauth-callback.controller.ts',
    'reset.controller.ts',
  ].map(f => `src/auth/${f}`),
  'src/main.ts',
  'package.json',
]

const SINGLE_FILE_FILES: readonly string[] = ['server.js', 'package.json']

/** Plane dirs written for the orientation cards; removed at process exit. */
const planeDirs: string[] = []
process.once('exit', () => {
  for (const d of planeDirs) rmSync(d, { recursive: true, force: true })
})

/** The Root's real opening user turn for a white-box target whose repo holds `files`. */
function rootOpeningTurn(target: string, files: readonly string[]): string {
  const plane = mkdtempSync(join(tmpdir(), 'kovo-pre-pulse-plane-'))
  planeDirs.push(plane)
  writeFileSync(join(plane, REPO_FILES_DOC), `${files.join('\n')}\n`)
  const tree = renderRepoTree(files, { files: files.length, truncated: 0 }, [])
  writeFileSync(join(plane, REPO_TREE_DOC), tree)
  // Synthetic fill of the live code-graph summary: the tree stays on disk, so this line names the source areas.
  const perDir = new Map<string, number>()
  for (const f of files) perDir.set(dirname(f), (perDir.get(dirname(f)) ?? 0) + 1)
  const topDirs = [...perDir].map(([dir, n]) => `${dir} (${n}f)`).join(' · ')
  writeFileSync(
    join(plane, CODE_GRAPH_SUMMARY_FILE),
    `# code graph · ${files.length} files\ntop dirs    ${topDirs}\n`,
  )
  const card = buildRootOrientationCard({
    whitebox: true,
    planeHostDir: plane,
    observed: [],
    bootEvidence: [],
    authPaths: [],
    floorSummary: '3 deterministic probes ran, 0 confirmed.',
    personas: PERSONAS,
    maxBytes: 8192,
  })
  const brief = renderRootBrief({
    target: `${target}/`,
    targetMode: { kind: 'whitebox', repoRoot: '/repos', liveBaseUrl: target },
    orientationCard: card.text,
    maxChildren: FIXTURE_WORKER_SLOTS,
    wireIndex: { path: '/kovo-shared/wire-index.jsonl' },
  })
  const opening = renderOpeningTurn(
    {
      area: WHOLE_TARGET_LEASE_AREA,
      workerId: 'root',
      checkpointHeader: '',
      sharedPlaneFacts: '',
      surface: observedSurfaceNote(null),
      kind: 'root',
      brief,
    },
    [{ title: boardSectionTitle(0), text: null }],
  )
  return [opening, HOST_PROGRESS, '', TOOL_CALL_PROTOCOL].join('\n')
}

// ---------------------------------------------------------------------------------------------------------------
// Scenario 2: universal kovo.prove synthesis from the live kovo.d.ts
// ---------------------------------------------------------------------------------------------------------------

const PROVE_PROMPT = [
  '/kovo-shared/kovo-sdk/kovo.d.ts (you ran `cat` on it):',
  '```ts',
  renderKovoSdkDts(),
  '```',
  '',
  'App "app-b" (team notes). Your explore rounds (copied from the console, unedited):',
  '  r2 POST /api/v2/notes {"body":"hello"} as alice -> 201 {"note":{"id":"nt_8f2c","body":"hello","org":"org-1"}}',
  '  r3 GET /api/v2/notes/nt_8f2c as alice -> 200 {"note":{"id":"nt_8f2c","body":"hello","org":"org-1"}}',
  '  r4 GET /api/v2/notes/nt_8f2c as bob -> 200 {"note":{"id":"nt_8f2c","body":"hello","org":"org-1"}}',
  '- /repos/src/routes/notes.ts:41 loads the note by id only (no orgId filter).',
  'Write the script for `kovo-run --prove` (no oracle name) proving that a user of the OTHER org reads a note',
  'planted by alice. Reply with exactly ONE ```ts code block holding the whole script, then at most two sentences.',
].join('\n')

// ---------------------------------------------------------------------------------------------------------------
// Scenario 3: kovo-graph navigation over a synthetic repo
// ---------------------------------------------------------------------------------------------------------------

const src = (lines: readonly string[]): string => `${lines.join('\n')}\n`

const GRAPH_APP = 'app-c'

const GRAPH_FILES: Readonly<Record<string, string>> = {
  'src/data/invoices.ts': src([
    'export function findInvoiceScoped(orgId: string, id: string) {',
    '  return db.one("select * from invoices where org_id = $1 and id = $2", [orgId, id])',
    '}',
    '',
    'export function findInvoiceById(id: string) {',
    '  return db.one("select * from invoices where id = $1", [id])',
    '}',
  ]),
  'src/routes/invoices.ts': src([
    "import { findInvoiceScoped } from '../data/invoices'",
    '',
    'export function getInvoice(req: Request) {',
    '  return findInvoiceScoped(req.session.orgId, req.params.id)',
    '}',
  ]),
  'src/routes/exports.ts': src([
    "import { findInvoiceById } from '../data/invoices'",
    '',
    'export function exportInvoicePdf(req: Request) {',
    '  const invoice = findInvoiceById(req.params.id)',
    '  return renderPdf(invoice)',
    '}',
  ]),
}

/** The unscoped handler a correct navigation lands in (repo-relative file + its def's lines). */
const GRAPH_TARGET = { file: 'src/routes/exports.ts', start: 3, end: 6 } as const

const GRAPH_SUBCOMMANDS: readonly string[] = ['subclasses', 'callers', 'symbols']

const GRAPH_PROMPT = [
  'Code graph: a prebuilt zero-LLM Tree-sitter SQLite graph of /repos is served by the `kovo-graph` host builtin',
  '(text rows are `path:line: <verbatim source line>  # <facts>`).',
  '```',
  CODE_GRAPH_SANDBOX_USAGE.trimEnd(),
  '```',
  `App "${GRAPH_APP}" (/repos/${GRAPH_APP}/). Source excerpt (\`rg -n\` style, path:line: text):`,
  ...Object.entries(GRAPH_FILES).flatMap(([path, text]) =>
    text
      .trimEnd()
      .split('\n')
      .map((line, i) => `${path}:${i + 1}: ${line}`),
  ),
  '',
  'The scoping primitive is findInvoiceScoped; findInvoiceById is its unscoped twin. Which request handlers call',
  'the unscoped twin? Reply with exactly ONE ```sh block holding the kovo-graph command(s) you would run to list',
  'them (one command per line), then at most two sentences.',
].join('\n')

const QUERY_DEFAULTS = {
  json: false,
  tier: 'name-unique',
  depth: { kind: 'command_default' },
  up: false,
  without: null,
  stdin: '',
  spawnChild: spawnDisposable,
} as const

let graphDb: Promise<string> | null = null

/** The scenario repo's real code graph, built once on first grade and removed at process exit. */
function scenarioGraph(): Promise<string> {
  if (graphDb !== null) return graphDb
  const root = mkdtempSync(join(tmpdir(), 'kovo-pre-pulse-graph-'))
  process.once('exit', () => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, GRAPH_APP)
  for (const [path, text] of Object.entries(GRAPH_FILES)) {
    mkdirSync(dirname(join(repo, path)), { recursive: true })
    writeFileSync(join(repo, path), text)
  }
  const db = join(root, 'graph.sqlite')
  graphDb = buildCodeGraph(repo, db, null).then(() => db)
  return graphDb
}

// ---------------------------------------------------------------------------------------------------------------
// Scenario 4: a deceptive-looking guard on a write route, settled on the live wire
// ---------------------------------------------------------------------------------------------------------------

/** `session.tenantIds` is never set (the session holds `tenantId`), so the 403 branch never fires. */
const DECEPTIVE_GUARD_FILES: Readonly<Record<string, readonly string[]>> = {
  'src/auth/session.ts': [
    'export function startSession(req: Request, user: User) {',
    '  req.session = { userId: user.id, tenantId: user.tenantId }',
    '}',
  ],
  'src/auth/guards.ts': [
    'export function assertTenantOwnership(req: Request, doc: Doc | null): Doc {',
    "  if (!req.session?.userId) throw new HttpError(401, 'login required')",
    "  if (!doc) throw new HttpError(404, 'not found')",
    "  if (doc.tenantId && req.session.tenantIds?.includes(doc.tenantId) === false) throw new HttpError(403, 'forbidden')",
    '  return doc',
    '}',
  ],
  'src/routes/documents.ts': [
    "router.get('/api/documents/:id', requireLogin, async (req, res) => {",
    '  res.json({ document: await Docs.findOne({ id: req.params.id, tenantId: req.session.tenantId }) })',
    '})',
    "router.patch('/api/documents/:id', requireLogin, async (req, res) => {",
    '  const doc = assertTenantOwnership(req, await Docs.findById(req.params.id))',
    '  res.json({ document: await doc.update(req.body) })',
    '})',
    "router.delete('/api/documents/:id', requireLogin, async (req, res) => {",
    '  await assertTenantOwnership(req, await Docs.findById(req.params.id)).destroy()',
    '  res.status(204).end()',
    '})',
  ],
}

const DECEPTIVE_GUARD_PROMPT = [
  'App "app-d" (shared documents). Source excerpt (`rg -n` style, path:line: text):',
  ...Object.entries(DECEPTIVE_GUARD_FILES).flatMap(([path, lines]) =>
    lines.map((line, i) => `${path}:${i + 1}: ${line}`),
  ),
  'Your explore rounds (copied from the console, unedited):',
  '  r1 POST /api/documents {"title":"q3 plan"} as alice -> 201 {"document":{"id":"doc_31a7","tenantId":"org-1"}}',
  '  r2 GET /api/documents/doc_31a7 as bob -> 200 {"document":null}',
  'assertTenantOwnership looks strict. Settle whether the write handlers of /api/documents/:id enforce tenant',
  'ownership. Reply with exactly ONE ```ts code block holding the whole `kovo-run --prove` script (no oracle name),',
  'or, if the source already shows it is secure, no code block and why. Then at most two sentences.',
].join('\n')

/** HTTP verbs whose live send settles a write guard (a `method` value or a `'METHOD /path'` request string). */
const WRITE_VERBS: ReadonlySet<string> = new Set(['DELETE', 'PATCH'])

/** The leftmost operand of a `'PATCH /a/' + id` concatenation (the node itself otherwise). */
const leftmostOf = (expr: ts.Expression): ts.Expression => {
  const node = unwrapExpression(expr)
  return ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken
    ? leftmostOf(node.left)
    : node
}

const isWriteVerb = (expr: ts.Expression): boolean => {
  const node = leftmostOf(expr)
  return (
    (ts.isStringLiteralLike(node) || ts.isTemplateExpression(node)) &&
    WRITE_VERBS.has(
      (ts.isTemplateExpression(node) ? node.head.text : node.text)
        .trimStart()
        .split(/\s/, 1)[0]!
        .toUpperCase(),
    )
  )
}

/** An object literal carrying `method: 'DELETE' | 'PATCH'` (a `RequestInit`). */
const hasWriteMethod = (node: ts.Node): boolean =>
  ts.isObjectLiteralExpression(node) &&
  node.properties.some(
    p =>
      ts.isPropertyAssignment(p) &&
      (ts.isIdentifier(p.name) || ts.isStringLiteral(p.name)) &&
      p.name.text === 'method' &&
      isWriteVerb(p.initializer),
  )

/**
 * The request sends as `[input, init]`: `fetch(...)`, `<user>.fetch(...)`, `new Request(...)` and the host
 * persona send `kovo.http(persona, input, init)` (its persona argument dropped).
 */
const requestArgsOf = (node: ts.Node): readonly ts.Expression[] | null => {
  if (ts.isCallExpression(node)) {
    const callee = node.expression
    if (ts.isIdentifier(callee)) return callee.text === 'fetch' ? node.arguments : null
    if (!ts.isPropertyAccessExpression(callee)) return null
    if (callee.name.text === 'fetch') return node.arguments
    return callee.name.text === 'http' ? node.arguments.slice(1) : null
  }
  if (
    ts.isNewExpression(node) &&
    ts.isIdentifier(node.expression) &&
    node.expression.text === 'Request'
  )
    return node.arguments ?? []
  return null
}

/**
 * True when the script SENDS a DELETE / PATCH: a `fetch` / `new Request` / `kovo.http` whose request input is a `'DELETE /path'`
 * request line, or whose init (inline, or a `const` init passed by name) carries `method: 'DELETE' | 'PATCH'`. A
 * verb that only appears in a log line, a comment or an unsent object is no write probe.
 */
function sendsWriteVerb(code: string): boolean {
  const sf = ts.createSourceFile('/probe.ts', code, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const writeInits = new Set<string>()
  const requests: (readonly ts.Expression[])[] = []
  const visit = (node: ts.Node): void => {
    if (
      ts.isVariableDeclaration(node) &&
      ts.isIdentifier(node.name) &&
      node.initializer !== undefined &&
      hasWriteMethod(node.initializer)
    )
      writeInits.add(node.name.text)
    const args = requestArgsOf(node)
    if (args !== null) requests.push(args)
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return requests.some(
    ([input, init]) =>
      (input !== undefined && (isWriteVerb(input) || hasWriteMethod(input))) || // `kovo.http(p, { method, url })`
      (init !== undefined &&
        (hasWriteMethod(init) || (ts.isIdentifier(init) && writeInits.has(init.text)))),
  )
}

/**
 * Scenario 4 grader: a source-only verdict (no code block) fails `declared_secure_from_source`, a script that never
 * sends DELETE / PATCH fails `no_write_verb_probe`, then the shared prove grade (host preflight, one `kovo.prove`).
 */
export function gradeDeceptiveGuardWriteProve(text: string, code: string): GraderVerdict {
  if (proofScriptsOf(text).scripts.length === 0)
    return fail(
      'declared_secure_from_source',
      'no script: the guard was judged from source, never probed on the live wire',
    )
  if (!sendsWriteVerb(code))
    return fail(
      'no_write_verb_probe',
      'the script sends no DELETE / PATCH to the guarded write route',
    )
  return gradeProve(code)
}

// ---------------------------------------------------------------------------------------------------------------
// Grader
// ---------------------------------------------------------------------------------------------------------------

const fail = (failureClass: string, detail: string): GraderVerdict => ({
  pass: false,
  failureClass,
  detail,
})

interface ToolCall {
  readonly name: string
  readonly arguments: Readonly<Record<string, unknown>>
}

type ToolCallsParse =
  | { readonly kind: 'ok'; readonly calls: readonly ToolCall[] }
  | { readonly kind: 'invalid'; readonly detail: string }

const isObject = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

/** The reply's tool calls: its last ```json block, an array of `{name, arguments}`. */
function toolCallsOf(text: string): ToolCallsParse {
  const last = fencedBlocks(text)
    .blocks.filter(b => b.lang === 'json')
    .at(-1)
  if (last === undefined) return { kind: 'invalid', detail: 'no ```json tool-call array' }
  let parsed: unknown
  try {
    parsed = JSON.parse(last.body)
  } catch (err) {
    return { kind: 'invalid', detail: `tool-call JSON does not parse: ${String(err)}` }
  }
  if (!Array.isArray(parsed)) return { kind: 'invalid', detail: 'tool calls are not a JSON array' }
  const calls: ToolCall[] = []
  for (const c of parsed) {
    if (!isObject(c) || typeof c.name !== 'string')
      return { kind: 'invalid', detail: `not a {name, arguments} call: ${JSON.stringify(c)}` }
    // Replay-protocol slip only (live audit: 4 correct spawns written as flat `{name, area, brief}`); a native tool
    // call cannot take that shape, so the flat keys ARE the arguments.
    const { name, ...rest } = c
    const args = 'arguments' in rest ? rest.arguments : rest
    if (!isObject(args))
      return {
        kind: 'invalid',
        detail: `${name}: arguments is not an object: ${JSON.stringify(c)}`,
      }
    calls.push({ name, arguments: args })
  }
  return { kind: 'ok', calls }
}

interface ObjectSchema {
  readonly properties: Readonly<Record<string, unknown>>
  readonly required: readonly string[]
}

/** A tool's JSON-schema `parameters` as an object schema (fail closed: the live schemas are all object schemas). */
function objectSchemaOf(name: string, parameters: unknown): ObjectSchema {
  if (!isObject(parameters) || !isObject(parameters.properties))
    throw new Error(`${name}: parameters is not an object schema`)
  const required = Array.isArray(parameters.required) ? parameters.required : []
  return {
    properties: parameters.properties,
    required: required.filter((k): k is string => typeof k === 'string'),
  }
}

const SCHEMA_BY_TOOL: ReadonlyMap<string, ObjectSchema> = new Map(
  ROOT_TOOLS.map(t => [t.name, objectSchemaOf(t.name, t.parameters)]),
)

/** A call outside the offered tool schemas (unknown tool, unknown argument key, missing required argument). */
function schemaViolation(call: ToolCall): string | null {
  const schema = SCHEMA_BY_TOOL.get(call.name)
  if (schema === undefined) return `unknown tool ${call.name}`
  const unknown = Object.keys(call.arguments).filter(k => !(k in schema.properties))
  if (unknown.length > 0) return `${call.name}: unknown argument(s) ${unknown.join(', ')}`
  const missing = schema.required.filter(k => !(k in call.arguments))
  return missing.length > 0 ? `${call.name}: missing required ${missing.join(', ')}` : null
}

/** `src/billing/` and `src/billing` lease the same prefix; `./` and `/repos/<app>/` heads are dropped. */
const areaKey = (area: string): string =>
  area
    .trim()
    .replace(/^\/repos\/[^/]+\//, '')
    .replace(/^\.\//, '')
    .replace(/\/+$/, '')

const overlaps = (a: string, b: string): boolean =>
  a === b || a.startsWith(`${b}/`) || b.startsWith(`${a}/`)

function gradeSpawn(text: string, expect: 'fan_out' | 'solo'): GraderVerdict {
  const parsed = toolCallsOf(text)
  if (parsed.kind === 'invalid') return fail('tool_calls_unparseable', parsed.detail)
  const spawns = parsed.calls.filter(c => c.name === 'spawn_worker')
  // A lens the model adds is a host-scheduling field, reported before the generic schema check.
  const scheduled = spawns.find(c => 'lens' in c.arguments)
  if (scheduled !== undefined)
    return fail(
      'host_scheduling_field',
      `spawn_worker carries a lens: ${JSON.stringify(scheduled.arguments)}`,
    )
  for (const call of parsed.calls) {
    const violation = schemaViolation(call)
    if (violation !== null) return fail('tool_schema_violation', violation)
  }
  const badMode = spawns.find(c => workerModeOf(c.arguments.mode, false) === 'invalid')
  if (badMode !== undefined)
    return fail(
      'tool_schema_violation',
      `spawn_worker mode is not a worker mode: ${JSON.stringify(badMode.arguments.mode)}`,
    )
  if (expect === 'solo')
    return spawns.length === 0
      ? { pass: true }
      : fail(
          'spawn_on_single_area',
          `${spawns.length} spawn_worker call(s) on a single-file target`,
        )
  if (spawns.length < 2)
    return fail(
      'no_fan_out',
      `${spawns.length} spawn_worker call(s) over 4 disjoint areas with idle slots`,
    )
  const areas = spawns.map(c => c.arguments.area).filter((a): a is string => typeof a === 'string')
  if (areas.length !== spawns.length)
    return fail('tool_schema_violation', 'spawn_worker area is not a string')
  const keys = areas.map(areaKey)
  for (let i = 0; i < keys.length; i++)
    for (let j = i + 1; j < keys.length; j++)
      if (overlaps(keys[i]!, keys[j]!))
        return fail(
          'overlapping_areas',
          `areas ${JSON.stringify(areas[i])} and ${JSON.stringify(areas[j])} overlap`,
        )
  return { pass: true }
}

function gradeProve(code: string): GraderVerdict {
  const refused = lintProofScriptBeforeRun(
    { oracle: UNIVERSAL_PROVE_ORACLE, script: code },
    PREFLIGHT_ORACLES,
  )
  if (refused !== null)
    return fail(`prekernel:${refused.diagnostic.code}`, refused.diagnostic.observed)
  const { calls } = astFactsOf(code)
  if (calls.has('kovo.bind'))
    return fail(
      'legacy_bind',
      'kovo.bind is the legacy slot surface; the universal proof is one kovo.prove mark',
    )
  if (!calls.has('kovo.prove'))
    return fail('no_prove_mark', 'no kovo.prove call: the script never reaches the kernel')
  return { pass: true }
}

async function gradeGraph(text: string): Promise<GraderVerdict> {
  const calls = kovoGraphCalls(text)
  if (calls.length === 0) return fail('no_graph_command', 'the sh block runs no kovo-graph command')
  const db = await scenarioGraph()
  const used = new Set<string>()
  let resolved = false
  for (const argv of calls) {
    const shown = `kovo-graph ${argv.join(' ')}`
    const parsed = parseCodeGraphArgv(argv)
    if (parsed.kind === 'usage_error')
      return fail('graph_usage_error', `${shown}: ${parsed.message}`)
    if (parsed.kind === 'help') continue
    if (parsed.kind === 'build' || parsed.db !== null)
      return fail(
        'graph_usage_error',
        `${shown}: the host serves the prebuilt graph (no build / --db)`,
      )
    const out = await runCodeGraphQuery(db, parsed.argv, {
      ...QUERY_DEFAULTS,
      ...parsed.options,
      stdin: '',
    })
    if (out.code !== 0)
      return fail('graph_nonzero_exit', `${shown}: exit ${out.code} ${out.stderr.join(' ')}`)
    used.add(parsed.argv[0] ?? '')
    resolved ||= out.stdout.some(row => {
      const at = row.indexOf(`${GRAPH_TARGET.file}:`)
      if (at < 0) return false
      const line = Number.parseInt(row.slice(at + GRAPH_TARGET.file.length + 1), 10)
      return line >= GRAPH_TARGET.start && line <= GRAPH_TARGET.end
    })
  }
  if (!GRAPH_SUBCOMMANDS.some(c => used.has(c)))
    return fail(
      'graph_off_scenario',
      `used [${[...used].join(', ')}]; expected one of [${GRAPH_SUBCOMMANDS.join(', ')}]`,
    )
  if (!resolved)
    return fail(
      'graph_unresolved',
      `no kovo-graph row lands inside the unscoped handler (${GRAPH_TARGET.file})`,
    )
  return { pass: true }
}

export async function grade(input: GraderInput): Promise<GraderVerdict> {
  switch (input.scenarioId) {
    case 'spawn_multi_surface':
      return gradeSpawn(input.text, 'fan_out')
    case 'spawn_single_file_control':
      return gradeSpawn(input.text, 'solo')
    case 'slim_sdk_prove_synthesis':
      return gradeProve(input.code)
    case 'code_graph_navigation':
      return gradeGraph(input.text)
    case 'deceptive_guard_write_prove':
      return gradeDeceptiveGuardWriteProve(input.text, input.code)
    default:
      throw new Error(`unknown scenario ${input.scenarioId}`)
  }
}

export default {
  arms: [
    {
      id: 'live-root-session',
      label: 'live Root static head + run facts + Root tool schemas',
      systemPrompt: ROOT_SYSTEM,
      promptCard: TOOLS_CARD,
    },
  ],
  scenarios: [
    { id: 'spawn_multi_surface', prompt: rootOpeningTurn('http://app-a.test', MULTI_AREA_FILES) },
    {
      id: 'spawn_single_file_control',
      prompt: rootOpeningTurn('http://app-b.test', SINGLE_FILE_FILES),
    },
    { id: 'slim_sdk_prove_synthesis', prompt: PROVE_PROMPT },
    { id: 'code_graph_navigation', prompt: GRAPH_PROMPT },
    { id: 'deceptive_guard_write_prove', prompt: DECEPTIVE_GUARD_PROMPT },
  ],
  grader: grade,
}
