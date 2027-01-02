/**
 * Worked multi-step recipes of the topic pages (`layer: verify`), as script lines the topic modules fence verbatim.
 * `tests/psdk2-na-4clusters-dx-pins.test.ts` runs each one through the production prove host on a loopback app: it
 * confirms on the vulnerable build and rejects on the clean twin.
 */

/** One user stores the payload, another user's page renders it (`xss_stored`). */
export const CROSS_USER_STORED_BROWSER_RECIPE: readonly string[] = [
  'const { owner: writer, peer: viewer } = kovo.users',
  "if (!writer || !viewer) throw new Error('needs two users')",
  "const nonce = kovo.mint('browserExecNonce')",
  "const bio = '<img src=x onerror=\"__kovoAttestExecution(\\'' + nonce + '\\')\">'",
  'const view = async () => {',
  '  const page = await viewer.newPage() // opened inside the callback, so its requests belong to it',
  "  await page.goto('/profile')",
  '}',
  'await kovo.setup(async () => {',
  "  await writer.fetch('/profile') // both users read the clean page before the write",
  "  await viewer.fetch('/profile')",
  '})',
  "await kovo.probe(() => writer.fetch('/profile', { method: 'POST', json: { bio } }), { observe: view })",
]

/** A list or search route has no object id: compare two roles of one tenant (`intra_tenant_rbac`). */
export const LIST_ROLE_PROBE_RECIPE = `const { admin, anon } = kovo.users
const lowest = kovo.users.all.find(u => u.tenant === admin?.tenant && u.id !== admin?.id)
if (!admin || !lowest) throw new Error('needs two roles of one tenant')
const search = (user: KovoUser) => user.fetch('/api/search?q=report')
const note = 'report ' + kovo.mint('victimCanary') // found by a plain word, recognized by its canary
await kovo.setup(() => admin.fetch('/api/reports', { method: 'POST', json: { note } }))
await lowest.fetch('/api/me') // who the lowest-role user is, on the wire
await search(anon) // the refused control
await kovo.control(() => search(admin))
await kovo.probe(() => search(lowest))`

/** The create request only queues a job; its result is polled by job id (`compute_expr`, stored). */
export const QUEUED_JOB_RECIPE: readonly string[] = [
  'const { owner } = kovo.users',
  "if (!owner) throw new Error('needs one user')",
  "const m = kovo.mint('mathChallenge', { openDelim: '{{', closeDelim: '}}' })",
  "let job = ''",
  'const create = async (expr: string) => {',
  "  const res = await owner.fetch('/jobs', { method: 'POST', json: { expr } })",
  '  job = ((await res.json()) as { id: string }).id',
  '  return res',
  '}',
  'const poll = async () => {',
  "  const { reads } = await kovo.settle(() => owner.fetch('/jobs/' + job), {",
  "    until: async res => ((await res.json()) as { status: string }).status === 'done',",
  '  })',
  '  return reads.at(-1)!.value',
  '}',
  'await kovo.control(() => create(m.benign))',
  'await kovo.probe(() => create(m.expr), { observe: poll })',
]

/** A form or CSRF-protected write: prerequisites in `kovo.setup`, one state-changing request per arm (`tenancy_canary`). */
export const CSRF_WRITE_RECIPE = `const alice = kovo.user('alice'), bob = kovo.user('bob') // by persona id
const csrf = { from: { kind: 'json', pointer: '/token', fromPath: '/api/csrf' }, to: { kind: 'header', name: 'x-csrf-token' } } satisfies CsrfBinding
const item = { method: 'POST', json: { name: kovo.mint('victimCanary') }, csrf }
const url = await kovo.setup(async () => {
  const made = await alice.fetch('/api/items', item)
  return '/api/items/' + (await made.json()).id
})
const edit = { method: 'PATCH', json: { name: kovo.mint('mutationCanary') }, csrf }
await kovo.control(() => alice.fetch(url, { ...edit, json: { name: 'plain' } }))
await kovo.probe(() => bob.fetch(url, edit), { observe: () => alice.fetch(url) })`

/** The page section around {@link CSRF_WRITE_RECIPE}. */
export const CSRF_WRITE_SECTION: readonly string[] = [
  '## Write behind a form or CSRF token',
  '',
  'Declare where the token is issued (`from`) and where the request carries it (`to`) once: the host reads it as the sending',
  'user right before each request. Any name works; a missing token (`token_absent`) or a refused token page',
  '(`session_expired`) throws and nothing is sent. Create prerequisite records in `kovo.setup`, then send exactly ONE',
  "state-changing request in each of `kovo.control` / `kovo.probe`. Look personas up with `kovo.user('<id>')`. A URL is",
  'sent as written: when a path reads `/undefined`, `console.log` the create response and fix the field `kovo.setup`',
  'returns.',
  '',
  '```ts',
  CSRF_WRITE_RECIPE,
  '```',
  '',
]
