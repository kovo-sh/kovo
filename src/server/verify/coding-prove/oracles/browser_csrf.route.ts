/**
 * The `browser_csrf` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`): the Mode 2
 * real-Chromium cross-site request verification. It settles through the terminal arm's per-oracle handler
 * (`prove-cross-site-settlement.ts`), never a new settlement arm.
 */
import type { RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle } from '../oracle-module-contract.ts'
import { crossSiteClaimOf } from '../prove-sealed-round-facts.ts'

export const spec: RouteRow = {
  isolation: { kind: 'plant_scoped' },
  nonAuthz: false,
  effectPlane: 'cross_site_boundary',
  anonControlPolicy: 'none',
  preProbeIntent: 'none',
  menuRank: 255,
  personas: 'any',
  route: ['browser_csrf', 'terminal', 'csrf'],
  summary:
    "A real cross-site page's request rides the victim's cookies and changes its protected state.",
  note:
    'Open one `kovo.crossSite(routes?)` virtual origin and drive it inside `kovo.diff({ observe, control, probe })`: ' +
    'the `control` arm opens `xs.newPage(anon)` (cookie-less twin), the `probe` arm opens `xs.newPage(owner)` ' +
    '(victim cookies), and `observe()` reads the victim state before and after each. Fields carry only cross-site-known values.',
  modes: [
    {
      spec: 'browser_csrf_write write | +witness |',
      ex: `const { owner, anon } = kovo.users
if (!owner) throw new Error('needs an authenticated user')
const email = kovo.mint('mutationCanary', { format: 'email' })
const xs = await kovo.crossSite({
  '/': \`<form method="POST" action="\${kovo.origin}/fixture-a/settings/email">
    <input name="email" value="\${email}">
  </form><script>document.forms[0].submit()</script>\`,
})
await kovo.diff({
  observe: () => owner.fetch('/fixture-a/me'),
  control: async () => {
    const page = await xs.newPage(anon)
    await page.goto(xs.origin)
  },
  probe: async () => {
    const page = await xs.newPage(owner)
    await page.goto(xs.origin)
  },
})`,
    },
  ],
}

/**
 * Universal `kovo-run --prove` candidate: a `kovo.diff` cross-site recording whose page neither opened a target socket
 * nor clicked inside a framed target.
 */
export const canSettle: RouteCanSettle = f => crossSiteClaimOf(f) === 'request'
