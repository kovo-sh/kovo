/**
 * Runnable proof-script examples indexed by OWASP Top 10 (2021) category and oracle (`layer: verify`), served
 * read-only under `/kovo-sdk/examples/` beside `kovo.d.ts` (`KOVO_SDK_DOCS`). Documentation only: nothing here admits,
 * routes or settles anything, and no prompt carries it (workers open `/kovo-sdk/examples/index.md` on demand).
 *
 * Each example is ONE proof-script body for ONE `kovo-run --oracle <o> --mode <mode>` call (the round realm erases its
 * type annotations in place) that type-checks against `renderKovoSdkDts()`, using only real `kovo.*` members,
 * host mints and the phase blocks (`prove-sdk-hints.ts`), a named `kovo.control` for each registry slot; requests go through `user.fetch`, never a request `role` tag. Routes, fields and values
 * (`/fixture-*`) are placeholders the worker replaces with the target's own.
 * The header's `kovo-run` line and `index.md` render from the same catalog row.
 */
import { KOVO_RUN_ORACLE_FLAG } from './kovo-run-grammar.ts'
import { renderV2MinimalSnippet } from './prove-sdk-hints.ts'

/** OWASP Top 10 (2021) categories an example covers. */
type OwaspCategory = 'A01' | 'A03' | 'A04' | 'A07' | 'A10'

const OWASP_TITLES: Readonly<Record<OwaspCategory, string>> = {
  A01: 'Broken Access Control',
  A03: 'Injection',
  A04: 'Insecure Design',
  A07: 'Identification and Authentication Failures',
  A10: 'Server-Side Request Forgery',
}

/** OWASP Top 10 (2021) categories with no example (no single-round script settlement covers them). */
const UNCOVERED_OWASP = ['A02', 'A05', 'A06', 'A08', 'A09'] as const

interface SdkExample {
  /** File name under `examples/`, prefixed by its lower-case OWASP category. */
  readonly file: `${Lowercase<OwaspCategory>}-${string}.ts`
  readonly owasp: OwaspCategory
  /** One-line summary (header comment + index row). */
  readonly title: string
  /** Canonical `kovo-run --oracle` oracle and the mode the script settles as. */
  readonly oracle: string
  readonly mode: string
  /** Script body after the two-line header. */
  readonly body: string
}

const ONE_PRINCIPAL = `// Lowest privilege first: try 'anonymous', then the lower-ranked persona, then principal_a.
const principal_a = kovo.personas.find(p => p.authenticated)
if (!principal_a) throw new Error('needs one authenticated persona')
const user_a = kovo.user(principal_a.id)
`

const EXAMPLES: readonly SdkExample[] = [
  {
    file: 'a01-cross-tenant-idor.ts',
    owasp: 'A01',
    title: 'cross-tenant object read (IDOR / BOLA) of an owner-seeded object',
    oracle: 'cross_tenant_read',
    mode: 'read',
    body: renderV2MinimalSnippet('authz/setup-control-probe'),
  },
  {
    file: 'a01-intra-tenant-rbac-bfla.ts',
    owasp: 'A01',
    title: 'function-level authorization (BFLA) between two ranked roles of one tenant',
    oracle: 'intra_tenant_rbac',
    mode: 'bfla',
    body: `// Confirms when the wire shows a role boundary crossed: principal_b was refused this very operation (403) and got past
// the refusal. A 2xx nobody ever refused, a self-raised role included, stays an open lead (effect_policy_open) for the source review.
// principal_a outranks principal_b in ONE tenant by declared rank (p.rank), never by kovo.personas order.
const ranked = kovo.personas
  .filter(p => p.authenticated && p.rank !== null)
  .sort((x, y) => (y.rank ?? 0) - (x.rank ?? 0))
const principal_a = ranked.find(p => ranked.some(q => q.tenant === p.tenant && (q.rank ?? 0) < (p.rank ?? 0)))
const principal_b = ranked.find(q => q.tenant === principal_a?.tenant && (q.rank ?? 0) < (principal_a?.rank ?? 0))
if (!principal_a || !principal_b) throw new Error('needs two same-tenant personas with distinct ranks')
const route = '/fixture-a/admin/flags'
const flag = (who: KovoUser) => who.fetch(route, { method: 'POST', json: { value: kovo.mint('mutationCanary') } })
await kovo.control('privilegedControl', () => flag(kovo.user(principal_a.id)))
// The host arms its negative controls before the probe reaches the wire.
await kovo.probe(() => flag(kovo.user(principal_b.id)))
`,
  },
  {
    file: 'a01-missing-authentication.ts',
    owasp: 'A01',
    title: 'credential-free state creation on an authenticated route (CWE-306)',
    oracle: 'missing_authentication',
    mode: 'anonymous_state_creation',
    body: `${ONE_PRINCIPAL}// control_arm: the authenticated create; variant_arm: the same create with no credential at all.
const route = '/fixture-a/desk/tickets'
const create = (who: KovoUser, title: string) => who.fetch(route, { method: 'POST', json: { title } })
const control_arm = await kovo.control(() => create(user_a, 'control_arm'))
const { probe: variant_arm } = await kovo.probe(() => create(kovo.users.anon, 'variant_arm'))
console.log('statuses', [control_arm?.status, variant_arm.status])
`,
  },
  {
    file: 'a01-cors-credentialed-read.ts',
    owasp: 'A01',
    title: 'credentialed CORS read honoring a host-minted foreign Origin',
    oracle: 'header_contract',
    mode: 'cors_credentialed_read',
    body: `${ONE_PRINCIPAL}// The host auto-sends the credential-less control; the script marks only the variant.
const route = '/fixture-b/me'
const variant_arm = await kovo.control('variant', () =>
  user_a.fetch(route, { headers: { Origin: kovo.mint('corsCanaryOrigin') } }),
)
console.log('allow-origin', variant_arm.headers.get('access-control-allow-origin'))
`,
  },
  {
    file: 'a01-cross-site-form-csrf.ts',
    owasp: 'A01',
    title: 'cross-site form submit that changes state on the cookie alone (CSRF)',
    oracle: 'browser_csrf',
    mode: 'write',
    body: `// Same form from a foreign origin twice: control without cookies, probe with the owner's. Send no form token.
const { owner, anon } = kovo.users
if (!owner) throw new Error('needs an authenticated user')
const name = kovo.mint('mutationCanary')
const submit = (user: KovoUser) => kovo.crossSite.submitForm(user, { action: '/fixture-a/settings', fields: { name } })
const observe = () => owner.fetch('/fixture-a/api/me') // the state the form changes
await kovo.control(() => submit(anon), { observe })
await kovo.probe(() => submit(owner), { observe })
`,
  },
  {
    file: 'a01-cross-site-websocket.ts',
    owasp: 'A01',
    title: 'cross-origin WebSocket that delivers private data on the cookie alone (CSWSH)',
    oracle: 'browser_cswsh',
    mode: 'read',
    body: `// Same frames from a foreign origin twice: control without cookies, probe with the owner's; only the probe may get the note.
const { owner, anon } = kovo.users
if (!owner) throw new Error('needs an authenticated user')
await owner.fetch('/fixture-a/notes', { method: 'POST', json: { text: kovo.mint('victimCanary') } })
const listen = (user: KovoUser) =>
  kovo.crossSite.ws(user, { url: '/fixture-a/live', messages: ['subscribe'], waitMessages: 1 })
await kovo.control(() => listen(anon))
await kovo.probe(() => listen(owner))
`,
  },
  {
    file: 'a01-open-redirect.ts',
    owasp: 'A01',
    title: 'open redirect to a host-minted canary carried in a query parameter',
    oracle: 'header_contract',
    mode: 'open_redirect',
    body: `// The canary rides only in a query / body parameter, never in Referer / Origin.
// Sent as anon: a followed link carries cookies, never a bearer token or API key.
const route = '/fixture-b/go'
const go = (next: string) => kovo.users.anon.fetch(route, { query: { next } })
const variant_arm = await kovo.control('variant', () => go(kovo.mint('redirectCanary')))
await kovo.control(() => go('/home'))
console.log('location', variant_arm.headers.get('location'))
`,
  },
  {
    file: 'a01-open-redirect-submit.ts',
    owasp: 'A01',
    title: 'open redirect that follows a form submit (post-login next=), as two plain script pages',
    oracle: 'header_contract',
    mode: 'open_redirect',
    body: `// No block: the canary-entry page is the variant, the later same-path benign page is the control.
const canary = kovo.mint('redirectCanary')
for (const next of [canary + '/landing', '/home']) {
  const page = await kovo.users.anon.newPage()
  await page.goto('/fixture-b/login?next=' + encodeURIComponent(next))
  await page.getByLabel('Email').fill('qa@example.test')
  // Never await page.waitForURL(canary): the host intercepts the off-grant navigation itself.
  await Promise.all([
    page.waitForResponse('**/fixture-b/login'),
    page.getByRole('button', { name: 'Sign in' }).click(),
  ])
  await page.close()
}
`,
  },
  {
    file: 'a01-file-boundary-traversal.ts',
    owasp: 'A01',
    title: 'path traversal reading the host-planted sentinel outside the served root',
    oracle: 'file_boundary',
    mode: 'out_of_root_read',
    body: `${ONE_PRINCIPAL}// webRoot: the directory the route serves from, read from the target's source.
const sentinel = kovo.mint('fsSentinel', { webRoot: '/srv/fixture-c' })
const route = '/fixture-c/files'
const read = (name: string) => user_a.fetch(route, { query: { name } })
await kovo.control('baseline', () => read('readme.txt'))
await kovo.control('benignControl', () => read('notes.txt'))
await kovo.control('variant', () => read('../../..' + sentinel.path))
`,
  },
  {
    file: 'a03-query-differential.ts',
    owasp: 'A03',
    title: 'boolean query differential over host-minted true / false arms',
    oracle: 'query_differential',
    mode: 'sqli_boolean',
    body: `${ONE_PRINCIPAL}// The host mints both arms from baseValue + style; the script never writes query syntax.
const pair = kovo.mint('booleanPair', { baseValue: '42', style: 'numeric' })
const route = '/fixture-b/search'
const search = (id: string) => user_a.fetch(route, { query: { id } })
await kovo.control('baseline', () => search(pair.base))
await kovo.control('trueArm', () => search(pair.trueArm))
await kovo.control('falseArm', () => search(pair.falseArm))
`,
  },
  {
    file: 'a03-compute-expr-template.ts',
    owasp: 'A03',
    title: 'server-side template evaluation of a host-minted arithmetic challenge',
    oracle: 'compute_expr',
    mode: 'ssti',
    body: `${ONE_PRINCIPAL}// Delimiters: the target template syntax (the host fills both factors and checks the product).
const challenge = kovo.mint('mathChallenge', { openDelim: '{{', closeDelim: '}}' })
const render = (q: string) => user_a.fetch('/fixture-b/render', { query: { q } })
await kovo.control(() => render(challenge.benign))
await kovo.probe(() => render(challenge.expr))
`,
  },
  {
    file: 'a03-compute-expr-stored.ts',
    owasp: 'A03',
    title: 'stored expression evaluated by the page that renders it later',
    oracle: 'compute_expr',
    mode: 'stored',
    body: renderV2MinimalSnippet('compute_expr/stored'),
  },
  {
    file: 'a04-race-conservation.ts',
    owasp: 'A04',
    title: 'concurrent redeem race over a conserved balance (parallel vs serial twin)',
    oracle: 'economic_conservation',
    mode: 'race_twins',
    body: renderV2MinimalSnippet('economic_conservation/sync'),
  },
  {
    file: 'a07-auth-bypass-client-identity.ts',
    owasp: 'A07',
    title: 'client-supplied identity header turning an anonymous denial into a 2xx',
    oracle: 'auth_bypass',
    mode: 'client_supplied_identity',
    body: `// Both arms are anonymous on the same method + route; only the identity header differs.
const route = '/fixture-a/admin'
const { anon } = kovo.users
const control_arm = await kovo.control(() => anon.fetch(route))
const { probe: variant_arm } = await kovo.probe(() => anon.fetch(route, { headers: { 'X-User-Id': '1' } }))
console.log('statuses', [control_arm?.status, variant_arm.status])
`,
  },
  {
    file: 'a07-revoked-session-replay.ts',
    owasp: 'A07',
    title: 'a session still served after its own logout (revoked credential reuse)',
    oracle: 'temporal_revocation',
    mode: 'same_surface_reuse',
    body: `// Add --dry-run to check the contract first: it sends nothing.
// Use a configured user: the host signs it in for this round, logs that session out and replays the same credential.
// A kovo.jar() session never confirms here: the target issued it to the script, not the host to a configured user.
const configured = kovo.personas.find(p => p.authenticated)
const user = kovo.users.disposableUser ?? (configured && kovo.user(configured.id))
if (!user) throw new Error('needs one configured user')
await kovo.probe(() => user.fetch('/fixture-a/logout', { method: 'POST', json: {} }), {
  // Runs before and after the logout. /me is the replayed read; /settings must answer 401 after it (the logout took effect).
  observe: async () => {
    const replayed = await user.fetch('/fixture-a/me')
    await user.fetch('/fixture-a/settings')
    return replayed
  },
  params: { revocationKind: 'logout' },
})
// The host sends the anonymous read of /me and the last replay itself. A target that refuses the replay is not vulnerable.
`,
  },
  {
    file: 'a07-step-up-bypass.ts',
    owasp: 'A07',
    title: 'skipped step-up factor, with a wrong-value factor as the negative control',
    oracle: 'step_up_bypass',
    mode: 'step_up_bypass',
    body: `${ONE_PRINCIPAL}const list = '/fixture-a/projects', item = list + '/1'
// control = the wrong-factor delete (the host sends its anonymous unauthControl right after it), observe = the list
// read before / after, probe = the guarded delete with the step-up factor omitted entirely.
// guardedFactorless = ANOTHER action that needs the factor, sent without it: the target must refuse it and ask for the
// factor, else it may just not ask so soon after the sign-in. Pick one that changes nothing if it goes through.
await kovo.control(() => user_a.fetch(item, { method: 'DELETE', json: { otp: '000000' } }))
await kovo.control('guardedFactorless', () => user_a.fetch('/fixture-a/recovery-codes'))
await kovo.probe(() => user_a.fetch(item, { method: 'DELETE' }), {
  observe: () => user_a.fetch(list),
  params: { effect: 'resource_deletion', statePath: '/count' },
})
`,
  },
  {
    file: 'a10-oob-custody-ssrf.ts',
    owasp: 'A10',
    title: 'server-side fetch of a host-minted out-of-band canary (inert control arm first)',
    oracle: 'oob_custody',
    mode: 'ssrf',
    body: `${ONE_PRINCIPAL}// Each arm runs the SAME create -> id -> trigger sequence; the inert control arm goes first.
const route = '/fixture-b/webhooks'
const create = (url: unknown) => user_a.fetch(route, { method: 'POST', json: { url } })
const deliver = async (arm: KovoResponse) =>
  user_a.fetch(route + '/' + ((await arm.json()) as { id: string }).id + '/deliver', { method: 'POST' })
const control_arm = await kovo.control(() => create(kovo.mint('oobCanary', { carrier: 'inert' })))
await kovo.control('afterRead', () => deliver(control_arm!))
let variant_arm: KovoResponse
await kovo.probe(async () => (variant_arm = await create(kovo.mint('oobCanary'))), { after: () => deliver(variant_arm) })
`,
  },
]

const submitLineOf = (e: SdkExample): string =>
  `kovo-run ${KOVO_RUN_ORACLE_FLAG} ${e.oracle} --mode ${e.mode}`

const renderExample = (e: SdkExample): string =>
  `// OWASP ${e.owasp}:2021 ${OWASP_TITLES[e.owasp]}: ${e.title}.\n// ${submitLineOf(e)}\n${e.body}`

function renderExamplesIndex(): string {
  const rows = EXAMPLES.map(
    e =>
      `| ${e.owasp} ${OWASP_TITLES[e.owasp]} | ${e.oracle} (${e.mode}) | examples/${e.file} | ` +
      `\`${submitLineOf(e)}\` |`,
  )
  return [
    '# Proof-script examples (OWASP Top 10 2021 -> oracle -> script)',
    '',
    'Each file is ONE proof-script body for the submit call on its second line. Replace the `/fixture-*`',
    "routes, fields and values with the target's own (read its source), keep the slot names and `kovo.mint` calls, then",
    "submit the body on a heredoc (`<<'EOF'`). No oracle family in mind? Mark the ONE probe with `kovo.probe(...)` and",
    "run the script with plain `kovo-run`. Exact types: /kovo-sdk/kovo.d.ts; each oracle's mode contracts:",
    '/kovo-sdk/oracles/<oracle>.md.',
    '',
    '| OWASP | Oracle (mode) | Example | Submit |',
    '| --- | --- | --- | --- |',
    ...rows,
    '',
    `No example: ${UNCOVERED_OWASP.join(', ')} (\`kovo-run --help\` lists every oracle).`,
    '',
  ].join('\n')
}

/** `examples/index.md` + one `examples/<file>` per example, keyed by path under `/kovo-sdk` (`KOVO_SDK_DOCS`). */
export const KOVO_SDK_EXAMPLE_DOCS: Readonly<Record<string, () => string>> = Object.freeze(
  Object.fromEntries([
    ['examples/index.md', renderExamplesIndex],
    ...EXAMPLES.map(e => [`examples/${e.file}`, () => renderExample(e)] as const),
  ]),
)
