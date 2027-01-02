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
  proofFamily: 'cross_site',
  anonControlPolicy: 'none',
  preProbeIntent: 'none',
  menuRank: 255,
  personas: 'any',
  route: ['browser_csrf', 'terminal', 'csrf'],
  summary:
    "A real cross-site page's request rides the victim's cookies and changes its protected state.",
  note:
    'Send the same form in both blocks with `kovo.crossSite.submitForm(user, { action, fields })`: ' +
    '`kovo.control(fn, { observe })` with `kovo.users.anon` (cookie-less twin), `kovo.probe(fn, { observe })` with ' +
    '`kovo.users.owner` (victim cookies), and `observe()` reads the victim state before and after each. A request no form sends needs a page of ' +
    'your own: `kovo.crossSite(routes)`, then `xs.newPage(user)`. ' +
    'The request must write a `kovo.mint(...)` value (or delete an object you created under one before both blocks) that ' +
    '`observe()` shows; its other fields carry only cross-site-known values, never a form token.',
  modes: [
    {
      spec: 'browser_csrf_write write | +witness |',
      ex: `const { owner, anon } = kovo.users
if (!owner) throw new Error('needs an authenticated user')
const email = kovo.mint('mutationCanary', { format: 'email' })
const submit = (user: KovoUser) => () =>
  kovo.crossSite.submitForm(user, { action: '/fixture-a/settings/email', fields: { email } })
const observe = () => owner.fetch('/fixture-a/me')
await kovo.control(submit(anon), { observe })
await kovo.probe(submit(owner), { observe })`,
    },
  ],
}

/**
 * Universal `kovo-run --prove` candidate: a cross-site recording whose page neither opened a target socket
 * nor clicked inside a framed target.
 */
export const canSettle: RouteCanSettle = f => crossSiteClaimOf(f) === 'request'
