/** The `xff_ratelimit_bypass` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import type { RouteRow } from '../oracle-spec-row-helpers.ts'

export const spec: RouteRow = {
  menuRank: 240,
  personas: 'any',
  route: ['xff_ratelimit_bypass', 'missing_authentication', 'auth_bypass'],
  summary: 'A rotated client-IP header resets the rate limit.',
  modes: [
    {
      spec: 'xff_ratelimit_bypass xff_bypass | +witness | baseline > spoofed > spoofedFollowUp postSpoofControl',
      ex: `const hit = (ip, role) => kovo.http(a.id, '/fixture-a/search', { headers: { 'X-Forwarded-For': ip }, role })
for (const r of ['baseline', 'baseline', 'baseline']) await hit('203.0.113.7', r)
for (const r of ['spoofed', 'spoofedFollowUp']) await hit('198.51.100.9', r)
await hit('203.0.113.7', 'postSpoofControl')`,
    },
  ],
}
