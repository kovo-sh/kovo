/**
 * The two fixed `kovo.*` scripts of the floor's depth-0 browser bootstrap (`runDepthZeroBrowserBootstrap`): host code,
 * never prompt text. Every value rides `kovo.args` (never spliced into the source), so a persona id or path can never
 * change what the script does.
 */

/** Explore round: rendered landing visit; `kovo.fetchPageBundles` only on the typed `browser_unavailable` refusal. */
export const LANDING_VISIT_SCRIPT = `const { persona, url, path } = kovo.args
try {
  const page = await kovo.browser.visit(persona, url)
  return { via: 'browser', status: page.status }
} catch (err) {
  if (err?.reasonCode !== 'browser_unavailable') throw err
  const page = await kovo.fetchPageBundles(persona, path)
  return { via: 'fetch_page_bundles', status: page.status }
}`

/**
 * 2-round `tenancy_canary` read of a planted seed: the owner's readback returns the marker (`victimSetup`), then the
 * foreign persona reads the same concrete path (`probe`); the kernel alone judges seed exclusivity and the leak.
 */
export const GRANT_SEED_READ_SCRIPT = `const { owner, actor, path } = kovo.args
kovo.bind({ victimSetup: await kovo.http(owner, { method: 'GET', url: path }) })
await kovo.diff({ probe: () => kovo.http(actor, { method: 'GET', url: path }) })`
