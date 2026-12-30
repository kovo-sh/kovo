/** The `xff_ratelimit_bypass` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import type { RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle } from '../oracle-module-contract.ts'
import { unwitnessed } from '../prove-sealed-round-facts.ts'

export const spec: RouteRow = {
  isolation: { kind: 'plant_scoped' },
  nonAuthz: false,
  effectPlane: 'state',
  proofFamily: 'usage_limit',
  anonControlPolicy: 'none',
  preProbeIntent: 'none',
  menuRank: 240,
  personas: 'any',
  route: ['xff_ratelimit_bypass', 'missing_authentication', 'auth_bypass'],
  summary: 'A rotated client-IP header resets the rate limit.',
  modes: [
    {
      spec: 'xff_ratelimit_bypass xff_bypass | +witness | baseline > spoofed > spoofedFollowUp postSpoofControl',
      ex: `const search = ip => () => a.fetch('/fixture-a/search', { headers: { 'X-Forwarded-For': ip } })
// A page that issues a cookie or CSRF token first? Fetch it before the first arm, outside every named control: the
// anonymous arms then all send the cookies held at the first arm, even when each response sets new ones.
// One request per call: each repeat of a named slot adds its own request.
for (let i = 0; i < 3; i++) await kovo.control('baseline', search('203.0.113.7'))
await kovo.control('spoofed', search('198.51.100.9'))
await kovo.control('spoofedFollowUp', search('198.51.100.9'))
await kovo.control('postSpoofControl', search('203.0.113.7'))`,
    },
  ],
}

/** Universal `kovo-run --prove` candidate (auto): a bound `spoofed` arm (the broker-attested egress differential). */
export const canSettle: RouteCanSettle = f => unwitnessed(f) && f.boundSlots.has('spoofed')
