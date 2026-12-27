/**
 * Runnable proof-script examples indexed by OWASP Top 10 (2021) category and oracle (`layer: verify`), served
 * read-only under `/kovo-sdk/examples/` beside `kovo.d.ts` (`KOVO_SDK_DOCS`). Documentation only: nothing here admits,
 * routes or settles anything, and no prompt carries it (workers open `/kovo-sdk/examples/index.md` on demand).
 *
 * Each example is ONE proof-script body for ONE `kovo-run --oracle <o> --mode <mode>` call: plain JavaScript (the
 * round realm compiles it as-is) that also type-checks against `renderKovoSdkDts()`, using only real `kovo.*` members,
 * host mints and the mode's registry slot names (`kovo.bind` / `kovo.diff` keys; requests go through `user.fetch`,
 * never a request `role` tag). Routes, fields and values (`/fixture-*`) are placeholders the worker replaces with the
 * target's own. The header's `kovo-run` line and `index.md` render from the same catalog row.
 */
import { KOVO_RUN_ORACLE_FLAG } from './kovo-run-grammar.ts'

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

const CROSS_TENANT_PAIR = `// principal_a (prober) and principal_b (owner) are authenticated personas in DIFFERENT tenants.
const tenanted = kovo.personas.filter(p => p.authenticated && p.tenant !== null)
const principal_a = tenanted[0]
const principal_b = tenanted.find(p => p.tenant !== principal_a?.tenant)
if (!principal_a || !principal_b) throw new Error('needs two authenticated personas in distinct tenants')
const user_a = kovo.user(principal_a.id), user_b = kovo.user(principal_b.id)
`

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
    body: `${CROSS_TENANT_PAIR}// principal_b creates the object carrying the host victim canary and reads it back; principal_a's
// probe follows, then the host sends the anonymous control and settles the verdict.
const route = '/fixture-a/items'
const created = await user_b.fetch(route, {
  method: 'POST',
  json: { name: kovo.mint('victimCanary') },
})
kovo.bind({ victimSetup: created })
const item = route + '/' + ((await created.json()) as { id: string }).id
kovo.bind({ beforeRead: await user_b.fetch(item) })
const probe = (await kovo.diff({ probe: () => user_a.fetch(item) })).probe
console.log('probe', probe.status)
`,
  },
  {
    file: 'a01-intra-tenant-rbac-bfla.ts',
    owasp: 'A01',
    title: 'function-level authorization (BFLA) between two ranked roles of one tenant',
    oracle: 'intra_tenant_rbac',
    mode: 'bfla',
    body: `// Confirms when the wire shows a role boundary crossed: principal_b was refused this very operation (403) and got past
// the refusal, or raised its own role. A 2xx nobody ever refused stays an open lead (effect_policy_open) for the source review.
// principal_a outranks principal_b in ONE tenant by declared rank (p.rank), never by kovo.personas order.
const ranked = kovo.personas
  .filter(p => p.authenticated && p.rank !== null)
  .sort((x, y) => (y.rank ?? 0) - (x.rank ?? 0))
const principal_a = ranked.find(p => ranked.some(q => q.tenant === p.tenant && (q.rank ?? 0) < (p.rank ?? 0)))
const principal_b = ranked.find(q => q.tenant === principal_a?.tenant && (q.rank ?? 0) < (principal_a?.rank ?? 0))
if (!principal_a || !principal_b) throw new Error('needs two same-tenant personas with distinct ranks')
const route = '/fixture-a/admin/flags'
const flag = (who: KovoUser) => who.fetch(route, { method: 'POST', json: { value: kovo.mint('mutationCanary') } })
kovo.bind({ privilegedControl: await flag(kovo.user(principal_a.id)) })
// The probe runs inside kovo.diff so the host arms its negative controls before it reaches the wire.
await kovo.diff({ probe: () => flag(kovo.user(principal_b.id)) })
`,
  },
  {
    file: 'a01-missing-authentication.ts',
    owasp: 'A01',
    title: 'credential-free state creation on an authenticated route (CWE-306)',
    oracle: 'missing_authentication',
    mode: 'anonymous_state_creation',
    body: `${ONE_PRINCIPAL}// control_arm: the authenticated create; variant_arm: the same create with no credential at all.
const route = '/fixture-a/tickets'
const create = (who: KovoUser, title: string) => who.fetch(route, { method: 'POST', json: { title } })
const control_arm = await create(user_a, 'control_arm')
kovo.bind({ control: control_arm })
const variant_arm = (await kovo.diff({ probe: () => create(kovo.users.anon, 'variant_arm') })).probe
console.log('statuses', [control_arm.status, variant_arm.status])
`,
  },
  {
    file: 'a01-cors-credentialed-read.ts',
    owasp: 'A01',
    title: 'credentialed CORS read honoring a host-minted foreign Origin',
    oracle: 'header_contract',
    mode: 'cors_credentialed_read',
    body: `${ONE_PRINCIPAL}// The host auto-sends the credential-less control; the script binds only the variant.
const route = '/fixture-b/me'
const variant_arm = await user_a.fetch(route, {
  headers: { Origin: kovo.mint('corsCanaryOrigin') },
})
kovo.bind({ variant: variant_arm })
console.log('allow-origin', variant_arm.headers.get('access-control-allow-origin'))
`,
  },
  {
    file: 'a01-open-redirect.ts',
    owasp: 'A01',
    title: 'open redirect to a host-minted canary carried in a query parameter',
    oracle: 'header_contract',
    mode: 'open_redirect',
    body: `${ONE_PRINCIPAL}// The canary rides only in a query / body parameter, never in Referer / Origin.
const route = '/fixture-b/go'
const variant_arm = await user_a.fetch(route, {
  query: { next: kovo.mint('redirectCanary') },
})
kovo.bind({ variant: variant_arm })
kovo.bind({ control: await user_a.fetch(route, { query: { next: '/home' } }) })
console.log('location', variant_arm.headers.get('location'))
`,
  },
  {
    file: 'a01-open-redirect-submit.ts',
    owasp: 'A01',
    title: 'open redirect that follows a form submit (post-login next=), as two plain script pages',
    oracle: 'header_contract',
    mode: 'open_redirect',
    body: `// No kovo.bind: the canary-entry page is the variant, the later same-path benign page is the control.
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
kovo.bind({ baseline: await user_a.fetch(route, { query: { name: 'readme.txt' } }) })
kovo.bind({ benignControl: await user_a.fetch(route, { query: { name: 'notes.txt' } }) })
kovo.bind({ variant: await user_a.fetch(route, { query: { name: '../../..' + sentinel.path } }) })
`,
  },
  {
    file: 'a03-browser-exec-stored-xss.ts',
    owasp: 'A03',
    title: 'stored markup executing in an attested browser visit of another persona',
    oracle: 'xss_stored',
    mode: 'attested_visit',
    body: `// principal_a writes; principal_b, a DIFFERENT persona, renders it (a self-render never confirms).
const [principal_a, principal_b] = kovo.personas.filter(p => p.authenticated)
if (!principal_a || !principal_b) throw new Error('needs two authenticated personas')
const nonce = kovo.mint('browserExecNonce')
const call = "__kovoAttestExecution('" + nonce + "')"
// The clean twin: the SAME page rendered by principal_b BEFORE the write, armed with the same handle. A browser
// navigation names its settlement slot in the visit options (the one slot-bearing option; requests never carry one).
const control_arm = await kovo.browser.visit(principal_b.id, '/fixture-a/comments', {
  attestationNonce: nonce,
  role: 'control',
})
await kovo.user(principal_a.id).fetch('/fixture-a/comments', {
  method: 'POST',
  json: { body: '<script>' + call + '</script>' },
})
const probe_arm = await kovo.browser.visit(principal_b.id, '/fixture-a/comments', {
  attestationNonce: nonce,
  role: 'probe',
})
console.log('attested', [probe_arm.c8Attested, control_arm.c8Attested])
// Playwright form of the probe (no visit options): a page opened AFTER the mint is auto-armed, popups included:
//   const page = await kovo.user(principal_b.id).newPage()
//   await page.goto('/fixture-a/comments')
// No page.route, and no nonce in its URLs or in fill / setInputFiles / route.continue values (each voids it).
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
kovo.bind({ baseline: await user_a.fetch(route, { query: { id: pair.base } }) })
kovo.bind({ trueArm: await user_a.fetch(route, { query: { id: pair.trueArm } }) })
kovo.bind({ falseArm: await user_a.fetch(route, { query: { id: pair.falseArm } }) })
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
const route = '/fixture-b/render'
kovo.bind({ benignControl: await user_a.fetch(route, { query: { q: challenge.benign } }) })
await kovo.diff({ probe: () => user_a.fetch(route, { query: { q: challenge.expr } }) })
`,
  },
  {
    file: 'a04-race-conservation.ts',
    owasp: 'A04',
    title: 'concurrent redeem race over a conserved balance (parallel vs serial twin)',
    oracle: 'protocol_state',
    mode: 'serial_twin_race',
    body: `${ONE_PRINCIPAL}kovo.bind({ params: { statePath: 'coupon.balance' } })
const N = 3 // one race size for BOTH twins (>= 2)
// Serial twin FIRST: its own fresh state (own mutationCanary), then N redeems awaited one by one.
const c1 = kovo.mint('mutationCanary')
kovo.bind({ freshState: await user_a.fetch('/fixture-a/coupons', { method: 'POST', json: { code: c1 } }) })
kovo.bind({ beforeRead: await user_a.fetch('/fixture-a/coupons/' + c1) })
const serial: KovoResponse[] = []
for (let i = 0; i < N; i++) {
  serial.push(await user_a.fetch('/fixture-a/redeem', { method: 'POST', json: { code: c1 } }))
}
kovo.bind({ serial })
kovo.bind({ afterRead: await user_a.fetch('/fixture-a/coupons/' + c1) })
// Parallel twin: a SECOND fresh state, then the same N redeems released together by one kovo.sync barrier. Binding
// freshState / beforeRead / afterRead again ADDS this twin's exchange (a repeated kovo.bind never moves the first).
const c2 = kovo.mint('mutationCanary')
kovo.bind({ freshState: await user_a.fetch('/fixture-a/coupons', { method: 'POST', json: { code: c2 } }) })
kovo.bind({ beforeRead: await user_a.fetch('/fixture-a/coupons/' + c2) })
const redeem = () => user_a.fetch('/fixture-a/redeem', { method: 'POST', json: { code: c2 } })
kovo.bind({ parallel: await kovo.sync(Array.from({ length: N }, () => redeem)) })
kovo.bind({ afterRead: await user_a.fetch('/fixture-a/coupons/' + c2) })
`,
  },
  {
    file: 'a07-auth-bypass-client-identity.ts',
    owasp: 'A07',
    title: 'client-supplied identity header turning an anonymous denial into a 2xx',
    oracle: 'auth_bypass',
    mode: 'client_supplied_identity',
    body: `// Both arms are anonymous on the same method + route; only the identity header differs.
const route = '/fixture-a/admin'
const control_arm = await kovo.users.anon.fetch(route)
kovo.bind({ control: control_arm })
const variant_arm = (await kovo.diff({ probe: () => kovo.users.anon.fetch(route, { headers: { 'X-User-Id': '1' } }) }))
  .probe
console.log('statuses', [control_arm.status, variant_arm.status])
`,
  },
  {
    file: 'a07-step-up-bypass.ts',
    owasp: 'A07',
    title: 'skipped step-up factor, with a wrong-value factor as the negative control',
    oracle: 'protocol_state',
    mode: 'step_up_bypass',
    body: `${ONE_PRINCIPAL}kovo.bind({ params: { effect: 'resource_deletion', statePath: '/count' } })
const list = '/fixture-a/projects', item = list + '/1'
// Zero slot tags: control = the wrong-factor delete (the host sends its anonymous unauthControl right after it),
// observe = the list read before / after, probe = the guarded delete with the step-up factor omitted entirely.
await kovo.diff({
  control: () => user_a.fetch(item, { method: 'DELETE', json: { otp: '000000' } }),
  observe: () => user_a.fetch(list),
  probe: () => user_a.fetch(item, { method: 'DELETE' }),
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
const control_arm = await create(kovo.mint('oobCanary', { carrier: 'inert' }))
kovo.bind({ control: control_arm })
kovo.bind({ afterRead: await deliver(control_arm) })
const variant_arm = (await kovo.diff({ probe: () => create(kovo.mint('oobCanary')) })).probe
// One afterRead per arm: a repeated kovo.bind adds the exchange, never moves the first.
kovo.bind({ afterRead: await deliver(variant_arm) })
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
    "submit the body on a heredoc (`<<'EOF'`). No oracle family in mind? Mark the ONE probe with `kovo.prove(...)` and",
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
