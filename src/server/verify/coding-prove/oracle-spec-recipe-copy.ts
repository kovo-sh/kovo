/** Example-script copy more than one registry mode row shares (`layer: verify`, import-free). */

/** The registry `compute_expr_stored` mode row (same shape as the registry's other mode rows). */
export const STORED_COMPUTE_EXPR_MODE = {
  spec: 'compute_expr_stored stored | mathChallenge | afterRead',
  ex: `const m = kovo.mint('mathChallenge', { openDelim: '{{', closeDelim: '}}' })
const store = bio => kovo.http(a.id, '/fixture-b/profile', { method: 'POST', json: { bio } })
const render = () => kovo.http(a.id, '/fixture-b/profile')
await render()
await store(m.benign)
await render()
await kovo.prove({ probe: () => store(m.expr), after: render })`,
  syntax: { kind: 'delimiters', openDelim: '{{', closeDelim: '}}' },
} as const

/** The tenancy recipes' opening: owner `b` creates one object holding its minted canary; `id` names it. */
export const TENANCY_SEED = `const c = kovo.mint('victimCanary')
const r = await kovo.http(b.id, 'POST /fixture-a/items', { json: { name: c } })
kovo.bind({ victimSetup: r })
const id = (await r.json()).id`
