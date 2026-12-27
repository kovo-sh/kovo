/** Example-script copy more than one registry mode row shares (`layer: verify`, import-free). */

/** The registry `compute_expr_stored` mode row (same shape as the registry's other mode rows). */
export const STORED_COMPUTE_EXPR_MODE = {
  spec: 'compute_expr_stored stored | mathChallenge | afterRead',
  ex: `const m = kovo.mint('mathChallenge', { openDelim: '{{', closeDelim: '}}' })
const store = (bio: string) => a.fetch('/fixture-b/profile', { method: 'POST', json: { bio } })
const render = () => a.fetch('/fixture-b/profile')
await kovo.setup(render)
await kovo.control(() => store(m.benign))
await kovo.probe(() => store(m.expr), { observe: render })`,
  syntax: { kind: 'delimiters', openDelim: '{{', closeDelim: '}}' },
} as const

/** The tenancy recipes' opening: owner `b` creates one object holding its minted canary; `id` names it. */
export const TENANCY_SEED = `const c = kovo.mint('victimCanary')
const r = await kovo.control('victimSetup', () => b.fetch('/fixture-a/items', { method: 'POST', json: { name: c } }))
const id = (await r.json()).id`
