/**
 * The minimal runnable proof scripts of the phase blocks (`layer: verify`, import-free documentation data):
 * `kovo.setup` / `kovo.control` / `kovo.probe` over `user.fetch` / `user.newPage()`, plus `kovo.sync` for a race. The
 * topic docs (`prove-sdk-docs.ts`) and `/kovo-sdk/examples/` (`kovo-sdk-examples.ts`) print these same bodies, so one
 * edit moves both. Routes (`/fixture-*`) are placeholders; `tests/psdk2-w0-sdk-contract.test.ts` type-checks each
 * script and runs it verbatim on a vulnerable loopback app and its clean twin.
 */

const V2_MINIMAL_SNIPPETS = [
  {
    id: 'authz/setup-control-probe',
    script: `const { owner, outsider } = kovo.users
if (!owner || !outsider) throw new Error('needs two tenants')
// setup returns the record under test; every kovo.probe thunk receives it too.
const item = await kovo.setup(async () => {
  const res = await owner.fetch('/fixture-a/items', { method: 'POST', json: { name: kovo.mint('victimCanary') } })
  return (await res.json()) as { id: string }
})
await kovo.control(() => owner.fetch('/fixture-a/items/' + item.id))
await kovo.probe(() => outsider.fetch('/fixture-a/items/' + item.id))
`,
  },
  {
    id: 'compute_expr/stored',
    script: `const { owner } = kovo.users
if (!owner) throw new Error('needs one authenticated user')
// Delimiters: the target's own template syntax. The host fills in the factors and checks the product.
const m = kovo.mint('mathChallenge', { openDelim: '{{', closeDelim: '}}' })
const store = (bio: string) => owner.fetch('/fixture-b/profile', { method: 'POST', json: { bio } })
const render = () => owner.fetch('/fixture-b/profile')
await kovo.setup(render) // the page before any store
await kovo.control(() => store(m.benign))
// observe reads the page right before the probe (it shows m.benign) and right after it (it shows the product).
await kovo.probe(() => store(m.expr), { observe: render })
`,
  },
  {
    id: 'economic_conservation/sync',
    script: `const { owner } = kovo.users
if (!owner) throw new Error('needs one authenticated user')
// The host re-runs setup for the burst and again for its one-by-one replay: each starts from a fresh wallet.
await kovo.setup(async () => (await owner.fetch('/fixture-a/wallets', { method: 'POST', json: {} })).json())
// No kovo.control: the one-by-one replay of kovo.sync is the control. Take the wallet as the thunk's argument.
await kovo.probe(
  wallet =>
    kovo.sync(
      [1, 2, 3].map(() => () =>
        owner.fetch('/fixture-a/wallets/' + wallet.id + '/withdraw', { method: 'POST', json: { amount: 10 } }),
      ),
    ),
  { observe: wallet => owner.fetch('/fixture-a/wallets/' + wallet.id) },
)
`,
  },
  {
    id: 'xss_stored/newPage',
    script: `const writer = kovo.users.owner
const viewer = kovo.users.peer ?? kovo.users.outsider // a DIFFERENT user: a self-render never confirms
if (!writer || !viewer) throw new Error('needs two authenticated users')
const nonce = kovo.mint('browserExecNonce')
const save = async (text: string) => {
  const res = await writer.fetch('/fixture-a/posts', { method: 'POST', json: { text } })
  return ((await res.json()) as { id: string }).id
}
const open = async (id: string) => {
  const page = await viewer.newPage()
  await page.goto('/fixture-a/posts/' + id, { timeout: 15000 })
}
// The control opens a harmless record of its own, never the one that holds the payload.
const harmless = await kovo.setup(() => save('plain text'))
await kovo.control(() => open(harmless))
await kovo.probe(async () => {
  await open(await save('<script>__kovoAttestExecution("' + nonce + '")</script>'))
})
`,
  },
] as const

/** `<oracle or class>/<shape>` of one minimal script. */
export type V2MinimalSnippetId = (typeof V2_MINIMAL_SNIPPETS)[number]['id']

/** The minimal script `id` names, newline-terminated (`null`: no such script). */
export function renderV2MinimalSnippet(id: V2MinimalSnippetId): string
export function renderV2MinimalSnippet(id: string): string | null
export function renderV2MinimalSnippet(id: string): string | null {
  return V2_MINIMAL_SNIPPETS.find(s => s.id === id)?.script ?? null
}
