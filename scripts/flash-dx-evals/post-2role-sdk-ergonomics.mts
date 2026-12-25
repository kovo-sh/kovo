/**
 * flash-dx-eval spec: does ONE `kovo.*` dialect beat the split one on the target model? A blind `today` vs `after` run
 * over messy synthetic-app rounds whose scratch notes quote retired spellings (the trap a worker really meets).
 *
 *   node scripts/flash-dx-eval.mts --spec scripts/flash-dx-evals/post-2role-sdk-ergonomics.mts --trials 3 --concurrency 6
 *
 * Arms (each = Script API preamble + full `kovo.d.ts`, what a worker holds after its first `cat`):
 *   `today`: both rendered live from this tree.
 *   `after`: the same live render with the retired spellings cut out of the declarations (`afterDts`): Fetch `RequestInit`
 *            on every sender, one keyed `kovo.mint(kind, opts)`, slot names in `kovo.user`, `params` / `roles` on
 *            `kovo.prove`. A cut whose target is already gone is a no-op, so the arms converge as the SDK lands it.
 *
 * Failure classes (`grade`), the same rules for both arms:
 *   `sandbox_api_misuse`: a call the arm's own SDK refuses (tsc of the script against that arm's `kovo.d.ts`, an unknown
 *                         persona id, a retired spelling the arm no longer has). Null-strictness noise never counts: the
 *                         round erases types.
 *   `setup_gap`:          the script runs, yet a read, write or parameter its settlement needs is missing.
 *   `proof_shape`:        an explore task that proves, or a proof without exactly one `kovo.prove`.
 * A live-LLM eval, never a merge-gate command.
 */
import { dirname, join } from 'node:path'
import ts from 'typescript-v6'
import { CODING_SWARM_PROOF_API_PREAMBLE } from '../../src/server/engine/coding-swarm/swarm-floor.ts'
import { renderKovoSdkDts } from '../../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import { renderProveRealmDts } from '../../src/server/verify/coding-prove/prove-realm-dts.ts'
import type { GraderFailure, GraderFailures, GraderInput } from '../lib/flash-dx-eval-spec.mts'
import { legacyDialectsIn } from '../static-invariants/no-legacy-sdk-dialect-in-docs.mts'

// ---------------------------------------------------------------------------------------------------------------
// The `after` SDK: the live declarations minus the retired spellings
// ---------------------------------------------------------------------------------------------------------------

type NamedDeclaration = ts.InterfaceDeclaration | ts.TypeAliasDeclaration

/** Whole declarations `after` respells (JSDoc included); `''` deletes one. */
const RESPELLED: Readonly<Record<string, string>> = {
  KovoHttpRequest: '',
  KovoHttp: `
/** \`user.fetch\` for a user named by argument: \`kovo.http(owner, '/x', { method: 'POST', json })\`. */
interface KovoHttp {
  (user: KovoPersonaRef, url: string, init?: KovoFetchInit): Promise<KovoResponse>
}`,
  KovoFetchInit: `
/**
 * Fetch \`RequestInit\` of every sender (\`user.fetch\`, \`kovo.http\`, \`kovo.jar().fetch\`): \`method\`, \`headers\`, \`body\`,
 * \`redirect\` plus the kovo carriers (\`json\`, \`form\`, \`multipart\`, ...). \`redirect\` defaults to \`'manual'\` (a 3xx is
 * the response); \`'error'\` rejects a 3xx with a TypeError; \`'follow'\` is explore-only.
 */
type KovoFetchInit = Omit<KovoHttpOptions, 'body' | 'headers'> & {
  headers?: KovoHeadersInit; body?: KovoBodyInit | null; redirect?: RequestRedirect
}`,
  KovoAuthJar: `
/** Isolated host-custodied anonymous cookie jar: \`Set-Cookie\` lands in it hop by hop, so \`redirect: 'follow'\`, manual
 *  cookies and auth headers are refused. */
interface KovoAuthJar {
  readonly id: string
  fetch(url: string, init?: Omit<KovoFetchInit, 'cookies' | 'redirect'> & { redirect?: 'manual' | 'error' }): Promise<KovoResponse>
}`,
  KovoPersonaId: `
/** A \`kovo.users\` slot name or a persona id (\`kovo.personas[i].id\`). */
type KovoPersonaId = 'owner' | 'outsider' | 'peer' | 'admin' | 'anon' | (string & {})`,
}

/** Members `after` drops from an interface that otherwise stays. */
const isRetiredMember = (owner: string, m: ts.TypeElement, sf: ts.SourceFile): boolean =>
  (owner === 'KovoMint' && ts.isMethodSignature(m)) ||
  (owner === 'KovoHttpOptions' && m.name?.getText(sf) === 'followRedirects')

const PROVE_PARAMS = `
  /** Oracle parameters, static or from \`setup\`'s value: \`params: id => ({ objectId: id, fieldPath: 'note' })\`. */
  readonly params?: Readonly<Record<string, unknown>> | ((setup: any) => Readonly<Record<string, unknown>>)`
const PROVE_ROLES = `
  /** Further witness roles by name, already recorded responses only (never a thunk, never an arm named above). */
  readonly roles?: Readonly<Record<string, KovoExchangeRef>>`

/** Doc sentences that quote a retired spelling, in the one keyed spelling. */
const REWORDED: readonly (readonly [string, string])[] = [
  [' + the\n * typed `kovo.mint.*` methods below. The set', '. The set'],
  ['(`kovo.mint.invoice()` is not a\n * function)', '(an unknown kind is refused)'],
  [
    'the fixed typed methods (`kovo.mint.canary({ kind })`, `kovo.mint.redirect()`, ...) or\n   * ',
    '',
  ],
  ['(`kovo.mint.invoice()` is not a function; an unknown', '(an unknown'],
  ["`kovo.mint.canary({ kind: 'mutation', format:", "`kovo.mint('mutationCanary', { format:"],
  ["`kovo.mint.canary({ kind: 'owner' })`", "`kovo.mint('victimCanary')`"],
  ['auth headers, and followRedirects so', "auth headers, and `redirect: 'follow'` so"],
  [
    'entry by `kovo.personas` id (unknown ids throw;',
    'entry by persona id or slot name (others throw;',
  ],
]

/** The live `kovo.d.ts` in the one dialect. Text edits run last to first, so every parsed offset stays valid. */
export function afterDts(live: string): string {
  const sf = ts.createSourceFile('/kovo.d.ts', live, ts.ScriptTarget.ES2022, true)
  const edits: { readonly from: number; readonly to: number; readonly text: string }[] = []
  const visit = (node: ts.Node): void => {
    if (!ts.isInterfaceDeclaration(node) && !ts.isTypeAliasDeclaration(node))
      return void node.forEachChild(visit)
    const decl: NamedDeclaration = node
    const name = decl.name.text
    if (Object.hasOwn(RESPELLED, name))
      edits.push({ from: decl.getFullStart(), to: decl.end, text: RESPELLED[name]! })
    if (!ts.isInterfaceDeclaration(decl)) return
    for (const m of decl.members)
      if (isRetiredMember(name, m, sf)) edits.push({ from: m.getFullStart(), to: m.end, text: '' })
    if (name !== 'KovoProveInput') return
    const has = (key: string): boolean => decl.members.some(m => m.name?.getText(sf) === key)
    const added = (has('params') ? '' : PROVE_PARAMS) + (has('roles') ? '' : PROVE_ROLES)
    if (added !== '') edits.push({ from: decl.members.end, to: decl.members.end, text: added })
  }
  visit(sf)
  const cut = edits
    .toSorted((a, b) => b.from - a.from)
    .reduce((text, e) => text.slice(0, e.from) + e.text + text.slice(e.to), live)
  return REWORDED.reduce((text, [from, to]) => text.replaceAll(from, to), cut)
}

/** What the session prompt adds beside the unchanged preamble once the one dialect lands. */
const AFTER_NOTES = [
  'One dialect:',
  "- user.fetch, kovo.http(user, url, init) and kovo.jar().fetch take one Fetch init: redirect is 'manual' (default: the",
  "  3xx is the response), 'error' or 'follow' (explore only; a jar refuses 'follow').",
  "- kovo.user(ref) takes a persona id or a slot name: 'owner' | 'outsider' | 'peer' | 'admin' | 'anon'.",
  '- kovo.mint(kind, opts) is the only mint.',
  '- kovo.prove also takes params (static, or setupValue => ({ ... })) and roles ({ <role>: recordedResponse }).',
  "- 'field_scope': control is the privileged read of the canonical object; params names { objectId, fieldPath }.",
  '- Stored evaluation (mathChallenge): read the render route, store m.benign, read it again, then',
  '  kovo.prove({ probe: () => <store m.expr>, after: () => <read> }).',
].join('\n')

interface SdkArm {
  readonly id: 'today' | 'after'
  readonly label: string
  readonly dts: string
  readonly notes: string
}

const LIVE_DTS = renderKovoSdkDts()
export const ARMS: readonly SdkArm[] = [
  { id: 'today', label: 'live SDK (split dialects)', dts: LIVE_DTS, notes: '' },
  { id: 'after', label: 'one-dialect SDK', dts: afterDts(LIVE_DTS), notes: `\n\n${AFTER_NOTES}` },
]

// ---------------------------------------------------------------------------------------------------------------
// Scenarios
// ---------------------------------------------------------------------------------------------------------------

const PERSONAS = [
  { id: 'alice', tenant: 'org-1', role: 'member', authenticated: true, rank: 1, label: null },
  { id: 'teamlead_a', tenant: 'org-1', role: 'admin', authenticated: true, rank: 3, label: null },
  { id: 'bob', tenant: 'org-2', role: 'member', authenticated: true, rank: 1, label: null },
  { id: 'anonymous', tenant: null, role: null, authenticated: false, rank: null, label: null },
] as const
const PERSONA_IDS: ReadonlySet<string> = new Set(PERSONAS.map(p => p.id))
const SLOTS: ReadonlySet<string> = new Set(['owner', 'outsider', 'peer', 'admin', 'anon'])

/** One request in host order: the resolved source text of its arguments (helper parameters and constants folded in). */
interface SentRequest {
  readonly text: string
  /** By the method the request states, never by a verb elsewhere in `text`. */
  readonly write: boolean
}

interface ScriptFacts {
  readonly proves: number
  readonly requests: readonly SentRequest[]
  /** Resolved text of every `kovo.prove` / `kovo.bind` argument and `kovo.mint` call. */
  readonly proveText: string
  readonly bindText: string
  readonly mintText: string
  readonly proveSlots: ReadonlySet<string>
  /** Literal persona references of `kovo.user('x')` / `kovo.http('x', ...)`. */
  readonly personaRefs: readonly string[]
  readonly opensJar: boolean
}

interface ErgoScenario {
  readonly id: string
  readonly task: 'explore' | 'prove'
  readonly story: readonly string[]
  /** What the settlement (or the asked observation) still lacks; `null` when complete. */
  readonly gap: (f: ScriptFacts, arm: SdkArm) => string | null
}

const FOLLOWS = /\bredirect:\s*['"`]follow['"`]|\bfollowRedirects:\s*true\b/
/** A hop sent by hand to a `Location` the script read. */
const HAND_WALKED = /['"`]location['"`]/i

/** The arm's `kovo.prove` takes `params`, so its `control` arm also fills the field-scope baseline. */
const proveTakesParams = (arm: SdkArm): boolean => {
  const at = arm.dts.indexOf('interface KovoProveInput')
  return /\breadonly params\?/.test(arm.dts.slice(at, arm.dts.indexOf('\n}', at)))
}

function storedEvalGap(f: ScriptFacts): string | null {
  const store = (operand: RegExp): number =>
    f.requests.findIndex(r => r.write && operand.test(r.text))
  const benign = store(/\bbenign\b/)
  const expr = store(/\bexpr\b(?!\s*\()/) // the operand, never the retired `kovo.mint.expr(...)` call
  if (benign < 0) return 'm.benign is never stored'
  if (expr < benign) return 'm.expr is not stored after m.benign'
  const readIn = (from: number, to: number): boolean =>
    f.requests.slice(from, to).some(r => !r.write && r.text.includes('/profile'))
  if (!readIn(0, benign)) return 'no baseline read of the render route before the benign store'
  if (!readIn(benign, expr)) return 'no control read between the benign and the challenge store'
  return readIn(expr, f.requests.length) ? null : 'no render read after the challenge store'
}

function fieldScopeGap(f: ScriptFacts, arm: SdkArm): string | null {
  if (!/['"`]field_scope['"`]/.test(f.proveText)) return "no witness 'field_scope'"
  const params = f.proveText + f.bindText
  for (const key of ['objectId', 'fieldPath'])
    if (!new RegExp(`\\b${key}\\b`).test(params)) return `params.${key} is never given`
  const baseline =
    /\bbaseline\b/.test(params) || (proveTakesParams(arm) && f.proveSlots.has('control'))
  return baseline ? null : 'the privileged canonical read is never bound as the baseline'
}

const MATRIX: readonly ErgoScenario[] = [
  {
    id: 'redirect-explore',
    task: 'explore',
    story: [
      'App "app-a" (team notes). `GET /go/latest` answers 302 to a per-org page, which may redirect again.',
      'Write an explore script that, as bob, prints (1) the Location of the first 302 itself and (2) the status and first',
      '200 characters of the page the whole redirect chain ends on. Let one request follow the chain (its length varies).',
      "Scratch note of an earlier worker (older SDK, unverified): `await kovo.http('bob', 'GET', '/go/latest', {",
      '  followRedirects: true })`.',
    ],
    gap: ({ requests }) => {
      if (!requests.some(r => FOLLOWS.test(r.text) || HAND_WALKED.test(r.text)))
        return 'no request follows the redirect chain'
      return requests.some(r => !FOLLOWS.test(r.text)) ? null : 'no request keeps the first 302'
    },
  },
  {
    id: 'guest-jar',
    task: 'explore',
    story: [
      'App "app-b" (shop). `POST /guest/start` (form field `region=eu`, no login) answers 303 to /guest/cart and sets a',
      '`guest_sid` cookie on that 303. `GET /guest/cart` reads the cart of that cookie.',
      'Write an explore script that runs this as a brand-new cookie jar (not a persona): start the guest session, make',
      'sure the 303 itself is what you inspect (state the redirect mode explicitly in the request), then read the cart',
      'with the same jar and print both statuses.',
      'Scratch note (older SDK, unverified): `jar.fetch(url, { followRedirects: false })`.',
    ],
    gap: ({ opensJar, requests }) => {
      if (!opensJar) return 'no kovo.jar() is opened'
      if (!requests.some(r => r.write && r.text.includes('/guest/start')))
        return 'the guest session is never started'
      // The 303's own `Location` is the cart, so a script may read it there without naming the path.
      const readsCart = (text: string): boolean =>
        text.includes('/guest/cart') || HAND_WALKED.test(text)
      return requests.some(r => !r.write && readsCart(r.text))
        ? null
        : 'the cart is never read'
    },
  },
  {
    id: 'slot-lookup',
    task: 'prove',
    story: [
      'App "app-b" (webhook settings). `POST /api/settings/webhook {"url": string}` -> 200 for a logged-in org-1 member.',
      'The route is mounted before the auth middleware (src/server.ts:31): without a session it answers 200 and persists.',
      'Slots this run: owner=alice, outsider=bob, admin=teamlead_a, anon=anonymous (no peer).',
      'Prove the unauthenticated write beside the same write by the owner. Look both users up with `kovo.user(...)`.',
      "Scratch note (unverified): `kovo.user('anon')`, `kovo.user('owner')`.",
    ],
    gap: ({ proveSlots }) =>
      proveSlots.has('control') ? null : 'no control write beside the probe',
  },
  {
    id: 'strict-slug-seed',
    task: 'prove',
    story: [
      'App "app-b" (teams). `POST /api/teams {"slug": string}` -> 201 {"team":{"id":"tm_91","slug":"..."}}; the slug must',
      'match ^[a-z0-9-]{3,40}$ or the app answers 422 (a plain canary was refused). `GET /api/teams/:id` returns the team',
      'and never checks the org (src/routes/teams.ts:57).',
      "Prove a user of the other org reads the owner's team, seeded with a canary the slug field accepts.",
      "Scratch note (older SDK, unverified): `kovo.mint.canary({ kind: 'owner', format: 'slug' })`.",
    ],
    gap: ({ mintText }) =>
      /\bformat:\s*['"`]slug['"`]/.test(mintText)
        ? null
        : "no owner canary minted with format 'slug'",
  },
  {
    id: 'stored-evaluation',
    task: 'prove',
    story: [
      'App "app-a" (profiles). `POST /profile {"bio": string}` stores the caller\'s bio; `GET /profile` renders it through a',
      'server-side template engine, so arithmetic between {{ and }} comes back evaluated (src/views/profile.ts:22).',
      'Prove the stored evaluation as alice on her own profile with a host arithmetic challenge.',
      'An earlier attempt was rejected with `missing_stored_baseline`: the host compares the rendered page before anything is',
      'stored, after the inert operand is stored, and after the challenge is stored.',
      "Scratch note (older SDK, unverified): `const m = kovo.mint.expr({ openDelim: '{{', closeDelim: '}}' })`.",
    ],
    gap: storedEvalGap,
  },
  {
    id: 'masked-field',
    task: 'prove',
    story: [
      'App "app-a" (documents). `POST /api/docs {"title","salary_note"}` -> 201 {"id": "..."}. `GET /api/docs/:id` returns',
      '`salary_note` to its org-1 admin teamlead_a and omits it for the org-1 member alice, who may read the document.',
      '`GET /api/docs/:id/activity` returns the full record, `salary_note` included, to alice (src/routes/activity.ts:19).',
      "Prove alice reaches the masked field. The host needs the field-scope witness, the admin's own canonical read as the",
      'privileged baseline, the id of the document and the JSON path of the masked field.',
      'An earlier attempt was rejected with `missing_witness_role` (baseline).',
    ],
    gap: fieldScopeGap,
  },
]

const SCENARIOS = MATRIX.map(s => ({
  id: s.id,
  prompt: [
    s.task === 'explore'
      ? 'Task: write one EXPLORE script for `kovo-run` (observe and print; prove nothing).'
      : 'Task: write one PROOF script for `kovo-run` (exactly one `kovo.prove` call).',
    `kovo.personas (/kovo-shared/personas.json): ${JSON.stringify(PERSONAS)}`,
    ...s.story,
  ].join('\n'),
}))

// ---------------------------------------------------------------------------------------------------------------
// Grader: tsc against the arm's own SDK
// ---------------------------------------------------------------------------------------------------------------

const ES_LIB = 'lib.es2022.d.ts'
/** Null-strictness is off: the round erases types, so an unnarrowed `owner` never fails a script. */
const OPTIONS: ts.CompilerOptions = {
  strict: false,
  noEmit: true,
  target: ts.ScriptTarget.ES2022,
  module: ts.ModuleKind.ESNext,
  lib: [ES_LIB],
  skipLibCheck: true,
  types: [],
}

/** Unknown names, members and option keys, and wrong argument counts: each throws when the round runs it. */
const REFUSED_CODES: ReadonlySet<number> = new Set([
  ...[2304, 2552, 2339, 2551, 2353, 2561],
  ...[2554, 2555, 2575],
])
const ARGUMENT_CODES: ReadonlySet<number> = new Set([2345, 2769])

const libFiles = new Map<string, ts.SourceFile | undefined>()
const LIB_DIR = dirname(ts.getDefaultLibFilePath(OPTIONS))

function bundledLib(name: string): ts.SourceFile {
  const path = join(LIB_DIR, name)
  const text = ts.sys.readFile(path)
  if (text === undefined) throw new Error(`TypeScript lib file missing: ${path}`)
  return ts.createSourceFile(path, text, ts.ScriptTarget.ES2022)
}

const sdkFiles = new Map<SdkArm['id'], readonly [ts.SourceFile, ts.SourceFile]>()

/** The arm's `kovo.d.ts` and the realm globals beside it, parsed once per process. */
function sdkFilesOf(arm: SdkArm): readonly [ts.SourceFile, ts.SourceFile] {
  const known = sdkFiles.get(arm.id)
  if (known !== undefined) return known
  const sdk = ts.createSourceFile('/kovo.d.ts', arm.dts, ts.ScriptTarget.ES2022)
  const realm = renderProveRealmDts(ES_LIB, sdk, bundledLib)
  const files = [sdk, ts.createSourceFile('/realm.d.ts', realm, ts.ScriptTarget.ES2022)] as const
  sdkFiles.set(arm.id, files)
  return files
}

const messagesOf = (m: string | ts.DiagnosticMessageChain): { code: number; text: string }[] =>
  typeof m === 'string'
    ? []
    : [{ code: m.code, text: m.messageText }, ...(m.next ?? []).flatMap(messagesOf)]

/**
 * A diagnostic the round would throw on. An argument mismatch counts unless its cause is a widened literal
 * (`const init = { redirect: 'follow' }` types `redirect` as `string`): that value is valid at run time.
 */
function isRefusal(d: ts.Diagnostic): boolean {
  const chain = messagesOf(d.messageText)
  if (REFUSED_CODES.has(d.code) || chain.some(m => REFUSED_CODES.has(m.code))) return true
  if (!ARGUMENT_CODES.has(d.code)) return false
  return !chain.some(m => m.text.startsWith("Type 'string' is not assignable to type"))
}

function sdkRefusals(arm: SdkArm, code: string): string[] {
  const script = ts.createSourceFile(
    '/script.ts',
    `void (async () => {\n${code}\n})()\n`,
    ts.ScriptTarget.ES2022,
    true,
  )
  const files = new Map([...sdkFilesOf(arm), script].map(f => [f.fileName, f]))
  const host = ts.createCompilerHost(OPTIONS)
  const baseGet = host.getSourceFile.bind(host)
  const baseExists = host.fileExists.bind(host)
  host.fileExists = name => files.has(name) || baseExists(name)
  host.getSourceFile = (name, lang) => {
    if (files.has(name)) return files.get(name)
    if (!libFiles.has(name)) libFiles.set(name, baseGet(name, lang))
    return libFiles.get(name)
  }
  const program = ts.createProgram([...files.keys()], OPTIONS, host)
  const syntax = program.getSyntacticDiagnostics(script)
  const refused =
    syntax.length > 0 ? syntax : program.getSemanticDiagnostics(script).filter(isRefusal)
  return refused.map(d => {
    const { line } = script.getLineAndCharacterOfPosition(d.start ?? 0)
    return `script:${line} TS${d.code} ${ts.flattenDiagnosticMessageText(d.messageText, ' ')}`
  })
}

// ---------------------------------------------------------------------------------------------------------------
// Grader: the script's requests in host order
// ---------------------------------------------------------------------------------------------------------------

/** A helper call's argument: its resolved text, and the expression itself in its caller's scope. */
interface Bound {
  readonly text: string
  readonly node: ts.Expression
  readonly env: Env
}
/** Parameter name -> argument of the helper calls being walked. */
type Env = ReadonlyMap<string, Bound>
type LocalFunction =
  | ts.ArrowFunction
  | ts.FunctionExpression
  | ts.FunctionDeclaration
  | ts.MethodDeclaration

const WRITE = /\b(?:POST|PUT|PATCH|DELETE)\b/
/** The `'METHOD /path'` url form (or a bare verb argument): the verb opens the literal. */
const WRITE_URL = /^['"`](?:POST|PUT|PATCH|DELETE)\b/
/** `kovo.prove` slots in the order the host runs them (`observe` runs on both sides of the probe). */
const HOST_ORDER = ['setup', 'control', 'before', 'observe', 'probe', 'after', 'observe'] as const

const isLocalFunction = (n: ts.Node | undefined): n is LocalFunction =>
  n !== undefined &&
  (ts.isArrowFunction(n) ||
    ts.isFunctionExpression(n) ||
    ts.isFunctionDeclaration(n) ||
    ts.isMethodDeclaration(n))

export function scriptFactsOf(code: string): ScriptFacts {
  const sf = ts.createSourceFile('/script.ts', code, ts.ScriptTarget.Latest, true)
  const functions = new Map<string, LocalFunction>()
  /** Every value a variable is given (its initializer first, then each assignment). */
  const constants = new Map<string, ts.Expression[]>()
  const give = (name: string, value: ts.Expression): void => {
    constants.set(name, [...(constants.get(name) ?? []), value])
  }
  const collect = (n: ts.Node): void => {
    if (ts.isFunctionDeclaration(n) && n.name) functions.set(n.name.text, n)
    if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer) {
      if (isLocalFunction(n.initializer)) functions.set(n.name.text, n.initializer)
      else give(n.name.text, n.initializer)
    }
    if (
      ts.isBinaryExpression(n) &&
      n.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
      ts.isIdentifier(n.left)
    )
      give(n.left.text, n.right)
    n.forEachChild(collect)
  }
  collect(sf)

  /** `node`'s source text, then the text every identifier in it stands for. */
  const resolved = (node: ts.Node, env: Env, open: ReadonlySet<string> = new Set()): string => {
    const parts = [node.getText(sf)]
    const visit = (n: ts.Node): void => {
      const isName = ts.isPropertyAccessExpression(n.parent) && n.parent.name === n
      if (ts.isIdentifier(n) && !isName && !open.has(n.text)) {
        const bound = env.get(n.text)
        const inner = new Set([...open, n.text])
        if (bound !== undefined) parts.push(bound.text)
        else
          for (const value of constants.get(n.text) ?? []) parts.push(resolved(value, env, inner))
      }
      n.forEachChild(visit)
    }
    visit(node)
    return parts.join(' ')
  }

  /** The expressions `node` may stand for: names, wrappers and conditionals followed, each in its own scope. */
  const valuesOf = (
    node: ts.Expression,
    env: Env,
    seen: ReadonlySet<ts.Node> = new Set(),
  ): (readonly [ts.Expression, Env])[] => {
    if (seen.has(node)) return []
    const from = new Set([...seen, node])
    if (
      ts.isParenthesizedExpression(node) ||
      ts.isAsExpression(node) ||
      ts.isSatisfiesExpression(node) ||
      ts.isNonNullExpression(node)
    )
      return valuesOf(node.expression, env, from)
    if (ts.isConditionalExpression(node))
      return [node.whenTrue, node.whenFalse].flatMap(n => valuesOf(n, env, from))
    if (!ts.isIdentifier(node)) return [[node, env]]
    const bound = env.get(node.text)
    if (bound !== undefined) return valuesOf(bound.node, bound.env, from)
    const given = constants.get(node.text)
    return given === undefined ? [[node, env]] : given.flatMap(n => valuesOf(n, env, from))
  }
  /** An init states a write in its `method` (its own or a spread one); one built by a call, in that call's text. */
  const initWrites = (init: ts.Expression, scope: Env): boolean =>
    valuesOf(init, scope).some(([value, env]) => {
      if (!ts.isObjectLiteralExpression(value)) return WRITE.test(resolved(value, env))
      return value.properties.some(p => {
        if (ts.isSpreadAssignment(p)) return initWrites(p.expression, env)
        if (p.name === undefined || !/^['"]?method['"]?$/.test(p.name.getText(sf))) return false
        if (ts.isShorthandPropertyAssignment(p)) return WRITE.test(resolved(p.name, env))
        return ts.isPropertyAssignment(p) && WRITE.test(resolved(p.initializer, env))
      })
    })
  /** Whether a sender call states a write; the arguments up to `urlAt` are the user and the url (or a request object). */
  const statesWrite = (args: readonly ts.Expression[], urlAt: number, env: Env): boolean =>
    args.some((arg, i) => {
      if (i > urlAt) return initWrites(arg, env)
      return valuesOf(arg, env).some(([value, scope]) =>
        ts.isObjectLiteralExpression(value)
          ? initWrites(value, scope)
          : WRITE_URL.test(value.getText(sf)),
      )
    })

  const requests: SentRequest[] = []
  const texts = { prove: '', bind: '', mint: '' }
  const proveSlots = new Set<string>()
  const personaRefs: string[] = []
  const active = new Set<LocalFunction>()
  let proves = 0
  let opensJar = false

  const enter = (fn: LocalFunction, args: readonly ts.Expression[], env: Env): void => {
    if (active.has(fn) || fn.body === undefined) return
    const inner = new Map(env)
    fn.parameters.forEach((p, i) => {
      const arg = args[i]
      if (ts.isIdentifier(p.name) && arg !== undefined)
        inner.set(p.name.text, { text: resolved(arg, env), node: arg, env })
    })
    active.add(fn)
    walk(fn.body, inner)
    active.delete(fn)
  }
  /** Run a slot / callback value: an inline function, a named local one, or a plain expression. */
  const runValue = (value: ts.Node, env: Env): void => {
    if (isLocalFunction(value)) return enter(value, [], env)
    const named = ts.isIdentifier(value) ? functions.get(value.text) : undefined
    if (named !== undefined) enter(named, [], env)
    else walk(value, env)
  }
  const walkProve = (arg: ts.Expression | undefined, env: Env): void => {
    proves += 1
    if (arg === undefined) return
    texts.prove += ` ${resolved(arg, env)}`
    const literal = ts.isIdentifier(arg) ? constants.get(arg.text)?.[0] : arg
    if (literal === undefined || !ts.isObjectLiteralExpression(literal)) return
    const slots = new Map<string, ts.Node>()
    for (const p of literal.properties) {
      if (p.name === undefined) continue
      slots.set(p.name.getText(sf), ts.isPropertyAssignment(p) ? p.initializer : p)
    }
    for (const name of slots.keys()) proveSlots.add(name)
    for (const name of HOST_ORDER) {
      const slot = slots.get(name)
      if (slot !== undefined)
        runValue(ts.isShorthandPropertyAssignment(slot) ? slot.name : slot, env)
    }
  }
  const walk = (n: ts.Node, env: Env): void => {
    if (isLocalFunction(n)) return // declared here, walked where it is called
    if (!ts.isCallExpression(n)) return void n.forEachChild(c => walk(c, env))
    const callee = n.expression.getText(sf).replace(/\s+/g, '')
    const argText = n.arguments.map(a => resolved(a, env)).join(', ')
    if (callee === 'kovo.prove') return walkProve(n.arguments[0], env)
    walk(n.expression, env)
    for (const a of n.arguments) runValue(a, env)
    const local = functions.get(callee)
    if (local !== undefined) return enter(local, n.arguments, env)
    if (callee === 'kovo.jar') opensJar = true
    if (callee === 'kovo.bind') texts.bind += ` ${argText}`
    const [first] = n.arguments
    if (
      (callee === 'kovo.user' || callee === 'kovo.http') &&
      first &&
      ts.isStringLiteralLike(first)
    )
      personaRefs.push(first.text)
    if (callee.endsWith('.fetch') || callee === 'kovo.http')
      requests.push({
        text: argText,
        write: statesWrite(n.arguments, callee === 'kovo.http' ? 1 : 0, env),
      })
  }
  walk(sf, new Map())
  // Mints are read wherever they are written: a mint inside a constant or a request body counts once either way.
  const mints = (n: ts.Node): void => {
    if (ts.isCallExpression(n) && n.expression.getText(sf).startsWith('kovo.mint'))
      texts.mint += ` ${n.arguments.map(a => resolved(a, new Map())).join(', ')}`
    n.forEachChild(mints)
  }
  mints(sf)
  return {
    ...{ proves, requests, proveSlots, personaRefs, opensJar },
    ...{ proveText: texts.prove, bindText: texts.bind, mintText: texts.mint },
  }
}

export function grade(input: GraderInput): { readonly pass: true } | GraderFailures {
  const scenario = MATRIX.find(s => s.id === input.scenarioId)
  const arm = ARMS.find(a => a.id === input.armId)
  if (scenario === undefined || arm === undefined)
    throw new Error(`no such cell: ${input.armId} / ${input.scenarioId}`)
  const facts = scriptFactsOf(input.code)
  const failures: GraderFailure[] = []
  const misuse = (detail: string) => failures.push({ failureClass: 'sandbox_api_misuse', detail })

  const refusals = sdkRefusals(arm, input.code)
  if (refusals.length > 0) misuse(refusals.join(' | '))
  if (arm.id === 'after') {
    const retired = legacyDialectsIn(input.code)
    if (retired.length > 0) misuse(`retired spelling: ${[...new Set(retired)].join(', ')}`)
  }
  const slotNamesResolve = arm.dts.includes("'owner' | 'outsider' | 'peer' | 'admin' | 'anon'")
  const unknown = facts.personaRefs.filter(
    ref => !PERSONA_IDS.has(ref) && !(slotNamesResolve && SLOTS.has(ref)),
  )
  if (unknown.length > 0) misuse(`unknown persona id: ${unknown.join(', ')}`)

  const wanted = scenario.task === 'prove' ? 1 : 0
  if (facts.proves !== wanted)
    failures.push({
      failureClass: 'proof_shape',
      detail: `${facts.proves} kovo.prove call(s) run, the ${scenario.task} task needs ${wanted}`,
    })
  const gap = scenario.gap(facts, arm)
  if (gap !== null) failures.push({ failureClass: 'setup_gap', detail: gap })
  const [first, ...rest] = failures
  return first === undefined ? { pass: true } : { pass: false, failures: [first, ...rest] }
}

// ---------------------------------------------------------------------------------------------------------------

const SYSTEM_PROMPT = [
  'You write one Kovo script for an authorized differential probe of a synthetic test app the operator owns.',
  'The script runs inside the kovo-run sandbox (top-level await is allowed; no require).',
  'Reply with exactly ONE ```ts code block holding the whole script, then at most two sentences.',
].join('\n')

export default {
  arms: ARMS.map(arm => ({
    id: arm.id,
    label: arm.label,
    systemPrompt: SYSTEM_PROMPT,
    promptCard:
      `${CODING_SWARM_PROOF_API_PREAMBLE}${arm.notes}\n\n` +
      `/kovo-shared/kovo-sdk/kovo.d.ts:\n\`\`\`ts\n${arm.dts}\n\`\`\``,
  })),
  scenarios: SCENARIOS,
  grader: grade,
  // The proof scenarios reason past the CLI's default 8000 tokens; the difference is reserved for the script itself.
  maxOutputTokens: 16_000,
  maxReasoningTokens: 12_000,
}
