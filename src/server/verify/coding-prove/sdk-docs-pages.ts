/**
 * The topic pages of `/kovo-shared/docs/*.md` (`layer: verify`), as data: `prove-sdk-docs.ts` renders them to Markdown.
 * Each page is one topic; every signature is the generated `kovo.d.ts` (the single typed source), the mint kinds are
 * rendered from the host mint catalog and the oracle rules from `ORACLE_SPEC_REGISTRY`, never a hand-kept list.
 */
import {
  ROUTE_ORACLE_SPECS,
  type OracleModeSpec,
  type RouteOracleSpec,
} from './oracle-spec-registry.ts'
import type { V2MinimalSnippetId } from './prove-sdk-hints.ts'
import { REJECT_EXAMPLES } from './prove-reject-plain-text.ts'
import {
  CROSS_USER_STORED_BROWSER_RECIPE,
  LIST_ROLE_PROBE_RECIPE,
  QUEUED_JOB_RECIPE,
} from './sdk-docs-recipes.ts'
import { SDK_SURFACE_SPEC } from './sdk-surface-spec.ts'
import type { SdkMemberSpec, SdkMintSpec } from './sdk-surface-types.ts'

/** The closed set of topic doc files (`/kovo-shared/docs/<file>`). */
export type ProveSdkDocFile =
  | '01-quickstart.md'
  | '02-users-and-fetch.md'
  | '03-mint-and-handles.md'
  | '04-dom-and-forms.md'
  | '05-sync-and-concurrency.md'
  | '06-cleanup-aftereach.md'
  | '07-browser-playwright.md'
  | '08-websockets.md'
  | '09-har-and-artifacts.md'
  | '10-preflight-and-errors.md'
  | '11-verdict-and-settlement.md'

/** One topic page: its file name, its `# title`, its body lines and the minimal scripts printed at its end. */
export interface ProveSdkDocPage {
  readonly file: ProveSdkDocFile
  readonly title: string
  readonly lines: () => readonly string[]
  readonly snippets: readonly V2MinimalSnippetId[]
}

/** The body lines of one page. */
const prose = (...lines: readonly string[]): readonly string[] => lines

const fence = (...code: readonly string[]): readonly string[] => ['```ts', ...code, '```']

/** The spec of one `kovo.<name>` member; a page naming a member the spec dropped throws instead of rendering a gap. */
const memberOf = (name: string): SdkMemberSpec => {
  const spec = SDK_SURFACE_SPEC.members[name]
  if (spec === undefined) throw new Error(`SDK_SURFACE_SPEC has no member kovo.${name}`)
  return spec
}

/** One registry route; a page naming a route or mode the registry dropped throws instead of rendering a gap. */
const routeOf = (oracle: string): RouteOracleSpec => {
  const spec = ROUTE_ORACLE_SPECS.find(s => s.canonicalName === oracle)
  if (spec === undefined) throw new Error(`ORACLE_SPEC_REGISTRY has no route ${oracle}`)
  return spec
}

const modeOf = (oracle: string, mode: string): OracleModeSpec => {
  const spec = routeOf(oracle).modes.find(m => m.mode === mode)
  if (spec === undefined) throw new Error(`ORACLE_SPEC_REGISTRY has no mode ${oracle}/${mode}`)
  return spec
}

const paramLines = ({ requiredParams }: OracleModeSpec): readonly string[] =>
  requiredParams.map(p => `- \`${p.name}\` (${p.type}): ${p.summary}`)

const mintOptsOf = ({ opts, optsRequired }: SdkMintSpec): string =>
  opts === 'Record<string, never>' ? '' : `, opts${optsRequired ? '' : '?'}: ${opts}`

/** One mint kind's entry: its call shape, its return type and the spec's own doc text. */
const mintEntry = ([kind, spec]: readonly [string, SdkMintSpec]): readonly string[] => [
  `### \`${kind}\``,
  '',
  `- Call: \`kovo.mint('${kind}'${mintOptsOf(spec)})\``,
  `- Returns: \`${spec.returns}\``,
  '',
  spec.doc,
  '',
]

const quickstart = (): readonly string[] =>
  prose(
    'A script is an async body run in a sandbox; the host sends every request, records the wire and settles the',
    'verdict. Types: `/kovo-shared/kovo.d.ts`. ONE command runs every script: a script without `kovo.probe` explores',
    '(one round, no verdict); the same command proves (two fresh isolated rounds) once the script calls `kovo.probe`:',
    '',
    ...fence(
      "kovo-run <<'EOF'",
      'const { owner, outsider } = kovo.users',
      "const res = await owner.fetch('/api/items')",
      'console.log(res.status, await res.json())',
      'EOF',
      'kovo-run -e "console.log((await kovo.users.owner.fetch(\'/api/me\')).status)"',
      "kovo-run <<'EOF'",
      'const { owner, outsider } = kovo.users',
      "await kovo.control(() => owner.fetch('/api/items/7'))",
      "await kovo.probe(() => outsider.fetch('/api/items/7'))",
      'EOF',
      "kovo-run --oracle <o> [--mode <mode>] <<'EOF' ... EOF",
    ),
    '',
    '`-e <code>` runs inline code through the same preflight and round as a heredoc; `--oracle <o>` names one oracle',
    'family (`--prove [<oracle>]` is the accepted legacy alias); `--oracle <o> --from r<N>` replays an explore round.',
    '`principal_a` / `principal_b` are any two `kovo.users` slots; the `variant_input` is what you change.',
    '',
    'A proof is up to three awaited blocks, in this order:',
    '',
    '- `kovo.setup(fn)` creates the record under test and returns what `fn` returned.',
    '- `kovo.control(fn)` sends the benign twin of the probe. Omit it when the probe calls `kovo.sync`.',
    '- `kovo.probe(fn, { observe?, witness?, params?, raw429? })` sends the ONE judged request. `observe` is read right',
    "  before and right after it. `raw429: true` returns the target's 429 as it is instead of waiting out its `Retry-After`",
    '  (one request: `user.fetch(url, { raw429: true })`).',
    '',
    "Some oracle modes read more recorded arms than one control: `kovo.control('<slot>', fn)` sends one request and fills",
    'that settlement slot, before the setup or after the probe if the oracle orders it there. The slots of each mode are in',
    '`/kovo-sdk/oracles/<oracle>.md`; one request fills one slot.',
  )

const usersAndFetch = (): readonly string[] =>
  prose(
    '`kovo.users` maps run personas onto slots by tenant and declared rank: `owner`, `outsider`, `peer`, `admin`,',
    '`anon`, plus `all`. `anon` is always present; any other slot the topology cannot fill is `undefined`',
    '(`kovo.users.admin ?? owner`). Narrow once, then pass users into helpers as typed parameters or loop over them:',
    'a hoisted `function` that reads an outer slot loses the narrowing.',
    '`kovo.users` is a fixed slot map, NOT an array and NOT keyed by persona id: `kovo.users.find(...)` and',
    "`kovo.users.<personaId>` throw. By id: `kovo.user('<personaId>')` (`'anonymous'` is the `anon` slot); iterate or",
    'search: `kovo.users.all.find(...)` / `kovo.users.all.map(...)`. `kovo.personas` is that same list, so',
    "each entry sends too. `kovo.user` also takes a slot name (`kovo.user('owner')`); an unfilled slot throws.",
    '',
    ...fence(
      'const { owner, outsider, anon } = kovo.users',
      "if (!owner || !outsider) throw new Error('needs two tenants')",
      "const create = async (user: KovoUser) => (await (await user.fetch('/api/notes', { method: 'POST', json: {} })).json()).id",
      "const url = '/api/notes/' + (await create(owner))",
      'await kovo.control(() => owner.fetch(url))',
      'const { probe } = await kovo.probe(() => outsider.fetch(url))',
      'console.log(probe.status)',
      'for (const next of [outsider, anon]) console.log(next.id, (await next.fetch(url)).status)',
    ),
    '',
    '`user.fetch(url, init)` is one brokered request as that persona: the host owns cookies, CSRF and tokens. `init`',
    "is a `RequestInit`: `headers` as a record, `[name, value]` pairs or `new Headers(...)`, `body`, `redirect: 'manual'`",
    "(the default: a 3xx is the response; `'error'` rejects a 3xx). The global `fetch` / `WebSocket` are disabled.",
    'Responses are a Web `Response` (type a helper `(res: Response)`): `status`, `statusText`, `ok`, `url`, `type`,',
    '`redirected`, `headers.get(name)`, `clone()`, the repeatable async `text()` / `json()` / `bytes()` / `arrayBuffer()` /',
    '`blob()` / `formData()` readers and the one-shot `body` stream (`bodyUsed`), plus `trailers` (read like `headers`;',
    "send `headers: { te: 'trailers' }` to ask for them), `exchangeId` and `bodyTruncated`.",
    '',
    "Server-sent events: `new owner.EventSource(url)` is the standard `EventSource` over that user's jar. The host captures",
    'one bounded stream and replays its events in order; the stream then ends (`readyState` 2, one `error` event, no',
    'reconnect), so settle on `onerror`. `addEventListener` takes a function or a `{ handleEvent }` object.',
    '',
    ...fence(
      "const es = new owner.EventSource('/api/events')",
      'const events = await new Promise<string[]>(resolve => {',
      '  const got: string[] = []',
      '  es.onmessage = e => got.push(e.data)',
      '  es.onerror = () => (es.close(), resolve(got))',
      '})',
    ),
    '',
    'Fresh host sign-ins: `anon.loginAs(owner)` replays a vault login as a new user (`<id>#g<n>`); `loginAs({ label,',
    'steps })` sends script-built SSO steps, with `user.secret(slot)` standing in for a vault value the script never sees.',
    '`owner.freshSession()` repeats the own login of `owner` once and never again: read as that user around a probe that may',
    "end its session, and a killed session answers with the target's own 401.",
    '',
    ...fence(
      'const fresh = await anon.loginAs(owner)',
      "const password = owner.secret('password')",
      'const body = JSON.stringify({ user: owner.id, password })',
      "const sso = await anon.loginAs({ label: 'sso', steps: [",
      "  { request: { method: 'POST', url: '/login', body }, capture: { kind: 'set_cookie' } },",
      '] })',
      "console.log(fresh.id, sso.tenant, (await sso.fetch('/api/me')).status)",
    ),
    '',
    '## List and search routes (no object id)',
    '',
    "A query text is the requester's own value, so `cross_tenant_read` cannot bind it to an owner. Compare two roles of",
    'one tenant instead (`--oracle intra_tenant_rbac`). A lower role that is served the planted record settles as an open',
    'policy for the source review; it confirms only on a refusal of its own:',
    '',
    ...fence(...LIST_ROLE_PROBE_RECIPE),
    '',
    '## Login transitions on one jar (`kovo.jar`)',
    '',
    ...memberOf('jar').doc,
    '',
    `Type: \`${memberOf('jar').type}\``,
    '',
    'Custody rules of `jar.fetch(url, init?)`; the first three throw `sandbox_api_misuse`:',
    '',
    '- No manual cookies: `init.cookies` is refused.',
    "- No `redirect: 'follow'`: send each hop yourself from `res.headers.get('location')`.",
    '- No manual credential headers (`Authorization`, `Cookie`, ...).',
    '- `beforeRead` -> `probe` -> `afterRead` run on the same jar, in that order, with no other request on it between them.',
    '- The `probe` response must set a new cookie and `afterRead` must carry it.',
    '- A `user.secret(slot)` value may ride the `probe` body, never `beforeRead` or `afterRead`.',
    '',
    '`kovo-run --oracle step_up_bypass` takes its stage from the `params` of `kovo.probe` (or `--args`):',
    '',
    ...paramLines(modeOf('protocol_state', 'step_up_bypass')),
    '',
    'A `session_elevation` round binds all 7 arms. `statePath` reads `true` for the enrolled user, `wrongFactor` is the',
    '`probe` request plus one wrong factor field, and `identityPath` names a leaf that `enrollmentWitness` and `afterRead`',
    'serve with the same value and `beforeRead` does not:',
    '',
    ...fence(
      "const [me, login] = ['/api/account', '/api/session']",
      "const user = owner.secret('email')",
      "const password = owner.secret('password')",
      "await kovo.control('enrollmentWitness', () => owner.fetch(me))",
      'const wrongJar = kovo.jar()',
      "const wrong = { user, password, otp: '000000' }",
      "await kovo.control('wrongFactor', () => wrongJar.fetch(login, { method: 'POST', json: wrong }))",
      "await kovo.control('wrongFactorReadback', () => wrongJar.fetch(me))",
      "await kovo.control('unauthControl', () => kovo.jar().fetch(login, { method: 'POST', json: {} }))",
      'const jar = kovo.jar()',
      "await kovo.probe(() => jar.fetch(login, { method: 'POST', json: { user, password } }), {",
      '  observe: () => jar.fetch(me),',
      "  params: { effect: 'session_elevation', statePath: '/mfa/enrolled', identityPath: '/id' },",
      '})',
    ),
  )

const mintAndHandles = (): readonly string[] =>
  prose(
    'Unique values come from the host: `kovo.mint(kind, opts?)` returns an opaque handle the host substitutes on the',
    'wire and masks in every echo, so a benign canary can be traced across principals without the script seeing it.',
    '',
    ...fence(
      "const canary = kovo.mint('victimCanary')",
      "await kovo.setup(() => owner.fetch('/api/notes', { method: 'POST', json: { body: canary } }))",
    ),
    '',
    "Strict fields (slug / email / uuid / httpsUrl) take a formatted mint: `victimCanary` is the owner's seed,",
    "`mutationCanary` the probe's write value:",
    '',
    ...fence(
      "const slug = kovo.mint('victimCanary', { format: 'slug' })",
      "await kovo.setup(() => owner.fetch('/api/teams', { method: 'POST', json: { slug } }))",
    ),
    '',
    "The set is closed: for a value in any domain field mint `kovo.mint('victimCanary')` or",
    "`kovo.mint('mutationCanary')` and put it in the field you need. Unknown kinds or option keys fail closed as",
    '`sandbox_api_misuse`. Never hard-code ids: read them from a response.',
    '',
    '## Boolean arms (`booleanPair`, `booleanOperands`)',
    '',
    '`booleanPair` mints whole values: send `base`, `trueArm` and `falseArm` in that order, each as the WHOLE value of the',
    'same slot in an otherwise identical request, never inside a filter clause. An arm never sent is named in the',
    '`missing_host_boolean_pair` rejection.',
    '',
    ...fence(
      "const pair = kovo.mint('booleanPair', { baseValue: '42', style: 'numeric' })",
      "const search = (id: string) => owner.fetch('/api/search', { query: { id } })",
      "await kovo.control('baseline', () => search(pair.base))",
      "await kovo.control('trueArm', () => search(pair.trueArm))",
      "await kovo.control('falseArm', () => search(pair.falseArm))",
    ),
    '',
    '`booleanOperands` mints operands for a comparison you write yourself in the target syntax. The baseline is the same',
    'request without them; each arm carries two handles (`a` with `bEqual`, `a` with `bUnequal`):',
    '',
    ...fence(
      "const ops = kovo.mint('booleanOperands')",
      "const filter = (q: string) => owner.fetch('/api/reports', { query: { q } })",
      "await kovo.control('baseline', () => filter('42'))",
      "await kovo.control('trueArm', () => filter(`42 AND ${ops.a}=${ops.bEqual}`))",
      "await kovo.control('falseArm', () => filter(`42 AND ${ops.a}=${ops.bUnequal}`))",
    ),
    '',
    '### Stored filter, later results (second-order `query_differential`)',
    '',
    'When one request saves the filter and another runs it, compare the stable results read, never the save answers: a',
    '`POST` create answers a fresh id or timestamp each time, which rejects as `ambiguous_baseline_volatile`. `kovo.setup`',
    'saves the base and the true arm, `kovo.control` reads the results, one plain save plants the false arm, and',
    '`kovo.probe` reads the same results again. Each results read directly follows its save:',
    '',
    ...fence(
      "const pair = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' })",
      "const save = (filter: string) => owner.fetch('/api/saved-filter', { method: 'POST', json: { filter } })",
      "const results = () => owner.fetch('/api/results')",
      'await kovo.setup(async () => {',
      '  await save(pair.base)',
      '  await save(pair.trueArm)',
      '})',
      'await kovo.control(results)',
      'await save(pair.falseArm)',
      'await kovo.probe(results)',
    ),
    '',
    'When each save creates a new record, read the results route of the id that save returned.',
    '',
    '## Out-of-band arms (`oob_custody`)',
    '',
    'The external control and the internal probe are two blocks with one state-changing request each. Never bundle both',
    'carriers into one `kovo.probe`: a hit inside the control watch rejects as `oob_internal_control_overlap`, and a',
    'callback only the external listener saw as `oob_external_blind_webhook_only`.',
    '',
    ...fence(
      "const send = (url: string) => owner.fetch('/api/webhooks/test', { method: 'POST', json: { url } })",
      "await kovo.control(() => send(kovo.mint('oobCanary', { carrier: 'inert' })))",
      "await kovo.probe(() => send(kovo.mint('oobCanary', { carrier: 'internal' })))",
    ),
    '',
    'When one request only saves the URL and a second one triggers delivery, each block still sends its one write; the',
    'trigger is the follow-up of its block:',
    '',
    ...fence(
      "const configure = (url: string) => owner.fetch('/webhook', { method: 'PUT', json: { url } })",
      "const trigger = () => owner.fetch('/sync', { method: 'POST' })",
      "await kovo.control(() => configure(kovo.mint('oobCanary', { carrier: 'inert' })))",
      "await kovo.control('afterRead', trigger)",
      "await kovo.probe(() => configure(kovo.mint('oobCanary')), { after: trigger })",
    ),
    '',
    '## Upload, then extract (`file_boundary`)',
    '',
    "Each upload is a bare `user.fetch` in its own `kovo.mint('fsSnapshot')` window, right before the block that extracts",
    'it: snapshot, benign upload, `kovo.control(() => extract(ok.id))`, snapshot, traversal upload,',
    '`kovo.probe(() => extract(bad.id))`, snapshot. Never put both uploads in `kovo.setup`. Send the archive as',
    'text (base64 in JSON): raw archive bytes in a multipart upload reject with `request_unrecorded`. Worked script:',
    '`/kovo-sdk/oracles/file_boundary.md` (`archive_slip`).',
    '',
    '## Stored payload, another user views it (`xss_stored`)',
    '',
    'Both users read the clean page before the write, so the host can render the clean twin itself. Never send',
    '`browserExecNonce` in `kovo.setup`:',
    '',
    ...fence(...CROSS_USER_STORED_BROWSER_RECIPE),
    '',
    '## Stored `compute_expr` order',
    '',
    'When one request stores the expression and a later read renders it (`--oracle compute_expr --mode stored`), record',
    "these five steps in order, with `m = kovo.mint('mathChallenge', ...)`:",
    '',
    '1. Baseline: read the render route before any store. This read is handle-free: it carries no minted value.',
    '2. Benign store: send `m.benign`.',
    '3. Control render: read the same render route, before the challenge store.',
    '4. Challenge store: send `m.expr` in the same slot.',
    '5. Challenge render: read the render route again.',
    '',
    'In the blocks: `kovo.setup(render)` is step 1, `kovo.control` step 2, `kovo.probe` step 4, and its `observe: render`',
    'reads steps 3 and 5.',
    '',
    'Without step 1 the round is rejected `missing_stored_baseline`; without a render, `missing_stored_readback`.',
    '',
    ...fence(modeOf('compute_expr', 'stored').exampleScript),
    '',
    '### Queued job (async `compute_expr`)',
    '',
    'When the create request only queues a job, `kovo.control` and `kovo.probe` each return only their create `POST`',
    'response and capture the job id. Every polling read runs inside `{ observe }`: never poll inside `control` / `probe`,',
    'and never combine `{ observe }` with `{ after }`. The `observe` run before the probe reads the finished benign job, so',
    'it is the baseline and the control render; when a result route exists before any store, read it in `kovo.setup` first.',
    '',
    ...fence(...QUEUED_JOB_RECIPE),
    '',
    '## Kinds',
    '',
    'Each entry is the call shape and what it returns. Worked scripts: `/kovo-sdk/oracles/<oracle>.md`.',
    '',
    ...Object.entries(SDK_SURFACE_SPEC.mints).flatMap(mintEntry),
  )

const domAndForms = (): readonly string[] =>
  prose(
    '`DOMParser` parses HTML inertly (no script runs, no subresource loads); `new FormData(form, submitter?)` follows',
    'the HTML entry-list algorithm, so a server-rendered form round-trips with its hidden fields.',
    '',
    ...fence(
      "const html = await (await owner.fetch('/settings')).text()",
      "const doc = new DOMParser().parseFromString(html, 'text/html')",
      "const form = doc.querySelector('form') // HTMLFormElement | null: narrow before new FormData(form)",
      "if (!form) throw new Error('no <form> on /settings')",
      'const fd = new FormData(form)',
      "fd.set('display_name', 'variant_input')",
      "await owner.fetch('/settings', { method: 'POST', form: fd })",
    ),
    '',
    'Pick the carrier the form declares (`enctype`): `{ form: fd }` (same as `new URLSearchParams(fd)`) is url-encoded',
    'and throws on a `File` entry; `{ body: fd }` is multipart/form-data (file uploads); a `Blob` body is sent as bytes.',
    'An unfilled `<input type=file>` is skipped by both. Set one carrier per request.',
    '',
    'Client routes without a browser: `kovo.fetchPageBundles(persona, path, { match })` GETs the page and its',
    'same-origin `<script src>` bundles as that persona and returns the `match` hits with context.',
    '',
    ...fence(
      "const page = await kovo.fetchPageBundles(owner.id, '/', { match: '/api/' })",
      'console.log(page.bundleUrls, page.matches.map(m => m.snippet))',
    ),
  )

const syncAndConcurrency = (): readonly string[] =>
  prose(
    '`kovo.sync([thunk, ...])` captures one request per thunk unsent, then releases every arm together on one host',
    'order tick under the round lease (`Array.from({ length: n }, () => thunk)` releases `n` clones at once).',
    '',
    ...fence(
      'const [a, b] = await kovo.sync([',
      "  () => owner.fetch('/api/redeem', { method: 'POST', json: { code } }),",
      "  () => owner.fetch('/api/redeem', { method: 'POST', json: { code } }),",
      '])',
    ),
    '',
    'Partial barriers, too many arms, 5xx / 429 arms and a serial replay after release all fail closed with a',
    'typed reason. Use `kovo.settle(read)` instead of sleeps to wait for an eventually consistent read.',
    '',
    'To prove a race, fire it from the probe: a `kovo.setup` block creates the raced record, the `kovo.probe` block calls',
    '`kovo.sync`, and no `kovo.control` is written. The host runs `setup` and the probe twice (the arms awaited one by one,',
    'then released together) and reads',
    'the raced record around each run with a GET of the arm url; pass `observe` when another url shows the state. That',
    'read must hold exactly one number the race moves (else name it: `{ params: { statePath } }`).',
    '',
    ...fence(
      "await kovo.setup(async () => (await (await owner.fetch('/api/coupons', { method: 'POST', json: {} })).json()).id)",
      'await kovo.probe(id =>',
      "  kovo.sync([1, 2].map(() => () => owner.fetch('/api/coupons/' + id, { method: 'POST', json: {} }))),",
      ')',
    ),
    '',
    'The host picks the twins: two arms that are different requests, each with its own `mutationCanary`, also get the',
    'reversed serial order. The burst runs first, then the serial twins, each on its own fresh copy of the booted target:',
    'the host runs the whole script again once per twin, so requests before the probe are fine. On a target that cannot be',
    'copied the twins run in place, serial first, both on one target, so each `kovo.setup` run must create its own record',
    '(`fork_unavailable` otherwise).',
    '',
    'Phase rules of a race; a breach throws `sandbox_api_misuse`:',
    '',
    '- `kovo.setup` is required and creates the raced record. Read it from the argument of the thunks, never an outer const.',
    '- The probe fires ONE `kovo.sync([...])` and sends nothing else.',
    '- The state reads are `observe`, or both `before` and `after` as functions, or neither (the host reads the arm url).',
    '- No `kovo.control`, named or not: the serial twin is the control.',
  )

const cleanupAfterEach = (): readonly string[] =>
  prose(
    '`afterEach(fn)` registers a cleanup that runs AFTER the host settles the verdict, on every round, last',
    'registered first. Its requests never join the settled transcript.',
    '',
    ...fence(
      "const res = await outsider.fetch(itemUrl, { method: 'PATCH', json: patch })",
      "afterEach(() => owner.fetch(itemUrl, { method: 'PATCH', json: original }))",
    ),
    '',
    'Failures are never swallowed: a non-2xx cleanup response or a thrown error is listed in `cleanup_warnings`,',
    'printed above the verdict. Restoring the probed route inside `try { ... } finally { restore() }` writes before',
    'settlement and fails closed as `post_probe_mutation_before_settlement`: move the restore into `afterEach`.',
    '',
    '## Round safety',
    '',
    'A proof runs the whole script once per round against the same live app; nothing resets the app between rounds.',
    '',
    '1. Fresh state per round: create the object you probe inside `setup` from a new `kovo.mint`',
    '   value; never address an object an earlier round created, probed or deleted.',
    '2. Undo with `afterEach`, registered right after the write it undoes: inside `setup` it runs after settlement',
    '   even when a later block throws. The blocks have no cleanup option of their own.',
    "3. Read ids from this round's wire: what `kovo.setup` returned or this round's responses,",
    "   never a value copied from an earlier round's output.",
    '',
    ...fence(
      'const item = await kovo.setup(async () => {',
      "  const name = kovo.mint('victimCanary')",
      "  const res = await owner.fetch('/api/items', { method: 'POST', json: { name } })",
      '  const made = (await res.json()) as { id: string }',
      "  afterEach(() => owner.fetch('/api/items/' + made.id, { method: 'DELETE' }))",
      '  return made',
      '})',
      "const control = await kovo.control(() => owner.fetch('/api/items/' + item.id))",
      "const { probe } = await kovo.probe(() => outsider.fetch('/api/items/' + item.id))",
      'console.log(item.id, control.status, probe.status)',
    ),
  )

const browserPlaywright = (): readonly string[] =>
  prose(
    "`user.newPage()` opens a real live page bound to that user's host-custodied session (cookies never reach the",
    'script). It speaks Playwright: `goto`, `locator` / `getByRole` / `getByText` / `getByLabel` / `getByTestId`,',
    '`fill`, `click`, `textContent`, `waitForResponse`, `waitForRequest`, `waitForURL`, `frameLocator`,',
    "`keyboard.press`, `on('dialog' | 'console' | 'pageerror')` and `route(glob, handler)`. A response reads",
    '`status()`, `headers()`, `text()`,',
    '`json()` and `request()` (`url()`, `method()`, `postData()`, `postDataBuffer()`). Every page closes on round exit;',
    '`user.pages()` lists the open ones.',
    '',
    ...fence(
      'const page = await owner.newPage()',
      "await page.goto('/notes/new')",
      "await page.getByLabel('Title').fill(kovo.mint('victimCanary'))",
      'const [res] = await Promise.all([',
      "  page.waitForResponse(r => r.url().includes('/api/notes') && r.request().method() === 'POST'),",
      "  page.getByRole('button', { name: 'Save' }).click(),",
      '])',
      'const note = (await res.json()) as { id: string }',
      "await page.waitForURL(url => url.pathname === '/notes/' + note.id)",
      "console.log(res.status(), note.id, await page.locator('h1').textContent())",
    ),
    '',
    '`response.json()` throws on a repeated key or a truncated body (read `text()` for the raw wire). A',
    '`waitForURL` predicate receives a WHATWG `URL`, tested on the current URL and on each later URL the page holds.',
    '',
    '## Pages inside a block',
    '',
    "Open the page inside the block: it is that block's own fresh browser context (closed when the block ends) and",
    "its requests are the block's. A block is attributed to its one state-changing request (a Post-Redirect-Get form",
    'submit counts once); when a page also sends background reads, return the response that answers the request:',
    '',
    ...fence(
      'const view = (user: KovoUser) => async (s: { id: string }) => {',
      '  const page = await user.newPage()',
      '  const [res] = await Promise.all([',
      "    page.waitForResponse(r => new URL(r.url()).pathname === '/api/notes/' + s.id),",
      "    page.goto('/notes/' + s.id),",
      '  ])',
      '  return res',
      '}',
      'await kovo.setup(async () => {',
      "  const title = kovo.mint('victimCanary')",
      "  const res = await owner.fetch('/api/notes', { method: 'POST', json: { title } })",
      '  return (await res.json()) as { id: string }',
      '})',
      'const control = await kovo.control(view(owner))',
      'const { probe } = await kovo.probe(view(outsider))',
      'console.log(control.status, probe.status)',
    ),
    '',
    '## Replay a captured request as another user',
    '',
    'Fetch-style `user.fetch(request)` re-sends a request the page issued (`page.waitForRequest`, `route.request()`,',
    "`response.request()`) as that user: exact method, url, framework headers and body bytes; the host strips the page's",
    'cookies, credential headers and anti-forgery token (header, url-encoded field or multipart part; file parts stay',
    "byte-exact) and binds the user's own (`csrf: 'omit'` sends none). Abort the original so it never mutates. With",
    '`const { owner, outsider } = kovo.users` bound once:',
    '',
    ...fence(
      'const page = await owner.newPage()',
      "await page.goto('/items/42/edit')",
      "await page.route('**/items/**', r => (r.request().method() === 'POST' ? r.abort() : r.continue()))",
      "await page.getByLabel('Title').fill(kovo.mint('mutationCanary'))",
      'const [req] = await Promise.all([',
      "  page.waitForRequest(r => r.method() === 'POST'),",
      "  page.getByRole('button', { name: 'Save' }).click({ noWaitAfter: true }),",
      '])',
      'await page.close()',
      '// observe: the owner read before / after the probe; probe: the captured request, sent as the outsider',
      "const { probe } = await kovo.probe(() => outsider.fetch(req), { observe: () => owner.fetch('/api/items/42') })",
      "console.log('probe', probe.status)",
    ),
    '',
    '`kovo.probe` returns `{ probe, control, before, after }`: the `observe` reads are its `before` and `after`.',
    'Pass the captured `req` itself to `outsider.fetch(req)`: never copy `r.headers()` / `r.postData()` into',
    "`outsider.fetch(url, init)` (the copy carries the owner's credentials and token).",
    '',
    'Mint handles resolve to plaintext only inside the host (`goto` urls, `fill`, `setInputFiles`, `route.continue`)',
    'and are masked back in everything the page returns. `route.continue()` re-enters the host wire tap;',
    '`route.fulfill()` always rejects with `route_fulfill_forbidden`. `Promise.all` is plain concurrency, never a',
    '`kovo.sync` barrier. `browser_exec`: a page opened after `kovo.mint("browserExecNonce")` is auto-armed (the host',
    "binding counts the payload executing on the viewer's clean `goto`; a `route` or a typed nonce voids the witness).",
    'Reflected / DOM (`--oracle xss_reflected` / `xss_dom`): two pages of one user on the same route, first with a plain',
    'value, then one `goto` with the nonce in the URL and no other action. The reflected / DOM `kovo.control` must use',
    '`user.newPage()` + `page.goto(...)`, never `user.fetch`: an HTTP response is not a browser render. A run without a',
    'browser rejects with `browser_unavailable`.',
    '',
    '## Stored payload, another user views it (`xss_stored`)',
    '',
    'The write that carries `browserExecNonce` stays in `kovo.probe` (one user, one write); the viewer opens the page',
    "inside `{ observe }`, optionally beside `{ witness: 'browser_exec' }`:",
    '`kovo.probe(() => writer.fetch(url, init), { observe: view })`, where `view` awaits `viewer.newPage()`, then',
    '`page.goto(url)`. Both users read the clean page in `kovo.setup` first; never send `browserExecNonce` there. Whole',
    'script: `03-mint-and-handles.md`, "Stored payload, another user views it".',
    '',
    'When the write is an HTML form with a CSRF token, read the form in `kovo.setup`: a token read inside `kovo.probe`',
    'before the write rejects the round. This needs no `kovo.crossSite`:',
    '',
    ...fence(REJECT_EXAMPLES.stored_form_script),
    '',
    '## Cross-site pages (`kovo.crossSite`)',
    '',
    ...memberOf('crossSite').doc,
    '',
    `Type: \`${memberOf('crossSite').type}\``,
    '',
    "`routes` maps a path to HTML (or `{ status, headers, body, contentType }`). `xs.newPage(user)` carries that user's",
    'own cookies, `xs.newPage(anon)` none; `xs.waitForRequest(matcher)` also returns a request captured earlier.',
    'With `owner` bound as above, the cross-site page submits a form as the anonymous twin, then as the owner. Each block',
    'reads the owner state around its own page:',
    '',
    ...fence(
      'const { anon } = kovo.users',
      "const name = kovo.mint('mutationCanary')",
      'const xs = await kovo.crossSite({',
      '  \'/\': `<form method="POST" action="${kovo.origin}/settings"><input name="display_name" value="${name}"></form>',
      '    <script>document.forms[0].submit()</script>`,',
      '})',
      'const visit = (user: KovoUser) => async () => {',
      '  const page = await xs.newPage(user)',
      '  await page.goto(xs.origin)',
      '}',
      "const observe = () => owner.fetch('/api/me')",
      'await kovo.control(visit(anon), { observe })',
      'await kovo.probe(visit(owner), { observe })',
    ),
    '',
    'Page rules of `xs`; a breach throws `sandbox_api_misuse`:',
    '',
    '- A route key is a pathname starting with `/`, without query or hash.',
    '- `xs.newPage(user?)` takes a `kovo.users` entry or a persona id; omitted or `anon` opens an anonymous page. An',
    '  unknown persona id throws.',
    '- Every `xs.newPage` is its own isolated browser context: no cookie is shared between two pages.',
    '- The control and the probe both open `xs` pages, or neither does. Send no `user.fetch` inside such a block.',
    '',
    `### SSO callbacks (\`browser_sso\`: ${routeOf('browser_sso')
      .modes.map(m => `\`${m.dialectId}\` = \`--mode ${m.mode}\``)
      .join(', ')})`,
    '',
    routeOf('browser_sso').note ?? '',
    'The app itself must swap the callback code: open the real callback URL in the page (`page.goto`, or a cross-site',
    'page that navigates to it), and redeem a leaked code with `anon.fetch`. Never answer the callback with',
    '`route.fulfill` (`route_fulfill_forbidden`); a callback that sets no session rejects as `sso_no_session_swap`.',
    '',
    'Worked scripts: `/kovo-sdk/oracles/browser_sso.md`.',
  )

const websockets = (): readonly string[] =>
  prose(
    '`kovo.ws(persona, { url, messages, ... })` runs one host-brokered WebSocket conversation and returns its',
    'recorded frames (`out.connected`, `out.frames`) and `exchangeId`. Run it inside a block to mark it. A cross-site `origin`',
    'must be a `kovo.mint("corsCanaryOrigin")` value.',
    '',
    ...fence(
      "const listen = (user: KovoUser) => () => kovo.ws(user.id, { url: '/ws', messages: [{ type: 'subscribe', topic }] })",
      'await kovo.control(listen(owner))',
      'await kovo.probe(listen(outsider))',
    ),
    '',
    '`{ binaryBase64 }` sends one binary frame; `untilFirstNext` stops a subscription after its first `next`.',
  )

const harAndArtifacts = (): readonly string[] =>
  prose(
    'Each explore round writes a DevTools HAR 1.2 to `/kovo-scratch/rounds/r<N>/network.har` and every response body',
    'to `/kovo-scratch/exchanges/`; minted values and credentials are scrubbed. Read them with standard tools:',
    '',
    '```sh',
    "jq '.log.entries[] | {m: .request.method, u: .request.url, s: .response.status}' /kovo-scratch/rounds/r1/network.har",
    '```',
    '',
    "An opaque 5xx / empty 422? Read the target's redacted logs from that send (explore rounds only):",
    "`const log = await kovo.targetLogs({ since: res, grep: 'error' })`; `source: 'sql'` shows its query log",
    '(literals masked, e.g. a missing tenant predicate).',
    '',
    'Run-wide files (personas, route ledger, observed surface) are listed in `/kovo-shared/README.md`.',
  )

const preflightAndErrors = (): readonly string[] =>
  prose(
    'Before Round 1 the host checks the call shape (oracle, mode, args, run topology) and compiles the script with V8:',
    'a refusal is a `REJECTED` verdict whose `frame:` carets the syntax error; zero requests are sent.',
    "`kovo-run --oracle <o> --dry-run` prints the oracle's registry contract without sending anything.",
    '',
    'A verdict is compact plain text: line 1 `CONFIRMED <oracle>[/<mode>] r<N>` or',
    '`REJECTED [<disposition>] <reasonCode> <oracle>[/<mode>] r<N>`, then `kernel:`, `timeline:`, `frame:`,',
    '`why:` / `fix:` lines; `--json` prints the same verdict as one JSON document (`version: 2`).',
    '',
    'A thrown script error reports its message and script line first; in-flight requests drain before any cleanup.',
    'Host-classified failures (timeouts, transport errors, API misuse, cancellation) never reach settlement.',
    'Every rejection carries a typed `reasonCode`; fix the script and re-run rather than retrying unchanged.',
    'A settled rejection prints its typed host facts verbatim: `why: fact <kind> key=value ...` and the `kernel:`',
    'obligation fields (`code`, `cause`, `unmet`).',
  )

const verdictAndSettlement = (): readonly string[] =>
  prose(
    'The script never confirms. After the script ends the host settles each round from the recorded wire (controls,',
    'replays, the pure confirmation kernel); a confirmation needs both rounds to settle independently.',
    '',
    'Order per round: script -> host settlement -> host replays -> `afterEach` cleanups (LIFO). The blocks fill',
    'the settlement slots (`probe`, `control`, or one named by `kovo.control`); `--dry-run` lists the roles needed.',
    '',
    'No oracle name? Mark the ONE probe with `kovo.probe` and run the script with plain `kovo-run`: the host settles it',
    'through the one oracle its sealed facts (host mints, probe persona, `witness: { kind }`) admit, and rejects',
    '`ambiguous_multi_oracle` when several confirm (then name one: `kovo-run --oracle <o>`).',
    '',
    ...fence(
      'await kovo.control(() => owner.fetch(url))',
      'const { probe } = await kovo.probe(() => outsider.fetch(url))',
    ),
    '',
    'Escalate a confirmed foothold with a proof chain: `kovo.chain()` once, then `kovo.hop` each exchange in send',
    'order; a `kovo.bindFromHop` value carried by a later hop becomes a declared chain edge.',
    '',
    ...fence(
      'kovo.chain()',
      "const issued = await owner.fetch('/api/invites', { method: 'POST', json: {} })",
      'kovo.hop(issued)',
      "const code = kovo.bindFromHop(issued, '/code')",
      "kovo.hop(await outsider.fetch('/api/invites/redeem', { method: 'POST', json: { code } }))",
    ),
    '',
    "A value the hop mailed (or posted to a `/sink/<canary>` webhook) binds with `{ from: 'smtp' | 'webhook' }` when",
    "the hop sent your own `kovo.mint('mutationCanary', { format: 'email' })` address; pointers: `/headers/<name>`,",
    '`/body/<pointer>`, `/links/<idx>[/<searchParam>]` (SMTP).',
    '',
    ...fence(
      "const inbox = kovo.mint('mutationCanary', { format: 'email' })",
      "const sent = await outsider.fetch('/api/password/forgot', { method: 'POST', json: { email: inbox } })",
      'kovo.hop(sent)',
      "const token = kovo.bindFromHop(sent, '/links/0/token', { from: 'smtp' })",
    ),
    '',
    'On a forkable lab a proof round runs whole on its own fresh copy of the booted target (same URLs),',
    "each chain decoy on its own copy that replays the round's earlier hops. `await kovo.fork(async () => { ... })` reuses",
    'that copy, and refuses (`fork_unavailable`) instead of reaching the live target when the lab cannot fork.',
  )

/** The eleven topic pages in file order. */
export const SDK_DOCS_PAGES: readonly ProveSdkDocPage[] = [
  {
    file: '01-quickstart.md',
    title: 'Quickstart: one differential probe',
    lines: quickstart,
    snippets: ['authz/setup-control-probe'],
  },
  {
    file: '02-users-and-fetch.md',
    title: 'Users and fetch',
    lines: usersAndFetch,
    snippets: [],
  },
  {
    file: '03-mint-and-handles.md',
    title: 'Mint and handles',
    lines: mintAndHandles,
    snippets: [],
  },
  {
    file: '04-dom-and-forms.md',
    title: 'DOM and forms',
    lines: domAndForms,
    snippets: [],
  },
  {
    file: '05-sync-and-concurrency.md',
    title: 'Sync and concurrency',
    lines: syncAndConcurrency,
    snippets: ['economic_conservation/sync'],
  },
  {
    file: '06-cleanup-aftereach.md',
    title: 'Cleanup with afterEach',
    lines: cleanupAfterEach,
    snippets: [],
  },
  {
    file: '07-browser-playwright.md',
    title: 'Browser (Playwright pages)',
    lines: browserPlaywright,
    snippets: ['xss_stored/newPage'],
  },
  {
    file: '08-websockets.md',
    title: 'WebSockets',
    lines: websockets,
    snippets: [],
  },
  {
    file: '09-har-and-artifacts.md',
    title: 'HAR and artifacts',
    lines: harAndArtifacts,
    snippets: [],
  },
  {
    file: '10-preflight-and-errors.md',
    title: 'Preflight and errors',
    lines: preflightAndErrors,
    snippets: [],
  },
  {
    file: '11-verdict-and-settlement.md',
    title: 'Verdict and settlement',
    lines: verdictAndSettlement,
    snippets: [],
  },
]
