/**
 * The topic pages of `/kovo-shared/docs/*.md` (`layer: verify`), as data: `prove-sdk-docs.ts` renders them to Markdown.
 * Each page is one topic; every signature is the generated `kovo.d.ts` (the single typed source), the mint kinds are
 * rendered from the host mint catalog and the oracle rules from `ORACLE_SPEC_REGISTRY`, never a hand-kept list.
 * The request and browser topics are `sdk-docs-request-topics.ts` and `sdk-docs-browser-topics.ts`.
 */
import {
  browserPlaywright,
  domAndForms,
  harAndArtifacts,
  websockets,
} from './sdk-docs-browser-topics.ts'
import { fence, prose, type ProveSdkDocPage } from './sdk-docs-page-kit.ts'
import { mintAndHandles, quickstart, usersAndFetch } from './sdk-docs-request-topics.ts'

export type { ProveSdkDocFile, ProveSdkDocPage } from './sdk-docs-page-kit.ts'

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
    'typed reason. Use `kovo.settle(read)` to wait for an eventually consistent read. The standard `setTimeout` /',
    '`clearTimeout` work too (`await new Promise(r => setTimeout(r, 200))` between two polls of a queued job); a wait',
    "spends the round's time, and every timer still pending when the round ends is cleared.",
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
    'Failures are never swallowed: a non-2xx cleanup response, a thrown error or a timeout is in `cleanup_warnings`,',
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
      'console.log(item.id, control?.status, probe.status)',
    ),
  )

const preflightAndErrors = (): readonly string[] =>
  prose(
    'Before Round 1 the host checks the call shape (oracle, mode, args, run topology) and compiles the script with V8:',
    'a refusal is a `REJECTED` verdict whose `frame:` carets the syntax error; zero requests are sent.',
    "`kovo-run --oracle <o> --dry-run` prints the oracle's registry contract without sending anything.",
    '',
    'A verdict is compact plain text: line 1 `CONFIRMED <oracle>[/<mode>] r<N>`,',
    '`SEALED [policy_sealed] <reasonCode> <oracle>[/<mode>] r<N>` (effect handed to Tier-2 policy review) or',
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
    'replays, the pure confirmation kernel). Round 1 can confirm alone on its own fresh target copy; otherwise both',
    'rounds must settle independently.',
    '',
    'Order per round: script -> host settlement -> host replays -> `afterEach` cleanups (LIFO). The blocks fill',
    'the settlement slots (`probe`, `control`, or one named by `kovo.control`); `--dry-run` lists the roles needed.',
    '',
    'No oracle name? Mark the ONE probe with `kovo.probe` and run the script with plain `kovo-run`: the host settles it',
    'through every oracle its sealed facts (host mints, named controls, `params`, probe persona) admit. Each one both',
    'rounds confirm is its own finding with its own receipt; two that contradict each other reject `premise_conflict`.',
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
