/**
 * The `browser_csrf` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`): the Mode 2
 * real-Chromium cross-site forgery. It settles through the terminal arm's per-oracle handler
 * (`prove-cross-site-settlement.ts`), never a new settlement arm.
 */
import type { RouteRow } from '../oracle-spec-row-helpers.ts'

export const spec: RouteRow = {
  menuRank: 255,
  personas: 'any',
  route: ['browser_csrf', 'terminal', 'csrf'],
  summary:
    "A real cross-site page's forged request rides the victim's cookies and changes its state.",
  note:
    'One kovo.crossSite() per round: the host sends the forgery cookie-less (twin) then as the victim, reading ' +
    'its `kovo.crossSite({ read })` URL as the victim around each. Fields are what an attacker page knows (never a token read as the victim).',
  modes: [
    {
      // No role column: `kovo.crossSite` records the forgery + readbacks itself (it takes no role tag).
      spec: 'browser_csrf_write write | +witness |',
      ex: `const r = await kovo.crossSite({ victim: a.id, method: 'POST', url: '/fixture-a/settings/email',
  form: { email: 'x@kovo-mint.invalid' }, read: '/fixture-a/me' })
console.log(r.reasonCode)`,
    },
  ],
}
