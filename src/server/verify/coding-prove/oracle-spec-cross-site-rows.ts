/**
 * Cross-site browser oracle routes (`layer: verify`): the route rows the auto-discovered `oracles/<canonical>.route.ts`
 * files rank into the routing table for the Mode 2 real-Chromium oracles. `browser_csrf` settles through the terminal arm's per-oracle handler
 * (`prove-cross-site-settlement.ts`), never a new settlement arm.
 */
import type { AuthzRouteRow } from './oracle-spec-authz-rows.ts'

/** The canonical route `kovo-run --prove browser_csrf` settles through `prove-cross-site-settlement.ts`. */
export const BROWSER_CSRF_ORACLE = 'browser_csrf'

export const BROWSER_CSRF_ROW: AuthzRouteRow = Object.freeze({
  personas: 'any',
  route: [BROWSER_CSRF_ORACLE, 'terminal', 'csrf'] as const,
  summary:
    "A real cross-site page's forged request rides the victim's cookies and changes its state.",
  note:
    'One kovo.crossSite() per round: the host sends the forgery cookie-less (twin) then as the victim, reading `read` ' +
    'as the victim around each. Fields are what an attacker page knows (never a token read as the victim).',
  modes: [
    {
      // No role column: `kovo.crossSite` records the forgery + readbacks itself (it takes no role tag).
      spec: 'browser_csrf_write write | +witness |',
      ex: `const r = await kovo.crossSite({ victim: a.id, method: 'POST', url: '/fixture-a/settings/email',
  form: { email: 'x@kovo-mint.invalid' }, read: '/fixture-a/me' })
console.log(r.reasonCode)`,
    },
  ],
})
