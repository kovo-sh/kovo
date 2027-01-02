/**
 * The `browser_clickjacking` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`):
 * Mode 2 real-Chromium cross-origin frame-embedding verification. It settles through the terminal arm's per-oracle
 * handler (`prove-cross-site-settlement.ts` -> `evaluateBrowserClickjacking`), never a new settlement arm.
 */
import type { RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle } from '../oracle-module-contract.ts'
import { crossSiteClaimOf } from '../prove-sealed-round-facts.ts'

export const spec: RouteRow = {
  isolation: { kind: 'plant_scoped' },
  nonAuthz: false,
  effectPlane: 'cross_site_boundary',
  proofFamily: 'cross_site',
  anonControlPolicy: 'none',
  preProbeIntent: 'none',
  menuRank: 256,
  personas: 'any',
  route: ['browser_clickjacking', 'terminal', 'clickjacking'],
  summary:
    "A cross-site page frames the target and one trusted click inside that frame changes the victim's protected state.",
  note:
    'Open one `kovo.crossSite(routes?)` virtual origin embedding the target in an `<iframe>` and drive it in ' +
    'both blocks: `kovo.control(fn, { observe })` opens `xs.newPage(anon)` and `kovo.probe(fn, { observe })` opens ' +
    '`xs.newPage(owner)`, each clicking the framed control exactly once, and `observe()` reads the victim state. ' +
    'The host dispatches the click and reads the state again right before it.',
  modes: [
    {
      spec: 'browser_clickjacking_framed write | +witness |',
      ex: `const { owner, anon } = kovo.users
if (!owner) throw new Error('needs an authenticated user')
const xs = await kovo.crossSite({
  '/': \`<iframe src="\${kovo.origin}/fixture-a/settings/danger" width="600" height="400"></iframe>\`,
})
const observe = () => owner.fetch('/fixture-a/me')
await kovo.control(async () => {
  const page = await xs.newPage(anon)
  await page.goto(xs.origin)
  await page.frameLocator('iframe').getByRole('button').click()
}, { observe })
await kovo.probe(async () => {
  const page = await xs.newPage(owner)
  await page.goto(xs.origin)
  await page.frameLocator('iframe').getByRole('button').click()
}, { observe })`,
    },
  ],
}

/**
 * Universal `kovo-run --prove` candidate: a cross-site recording whose probe page clicked inside a target
 * document it framed.
 */
export const canSettle: RouteCanSettle = f => crossSiteClaimOf(f) === 'framed_click'
