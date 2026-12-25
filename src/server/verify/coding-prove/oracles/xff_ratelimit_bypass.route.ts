/** The `xff_ratelimit_bypass` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import type { RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle } from '../oracle-module-contract.ts'
import { unwitnessed } from '../prove-sealed-round-facts.ts'

export const spec: RouteRow = {
  isolation: { kind: 'plant_scoped' },
  nonAuthz: false,
  effectPlane: 'state',
  anonControlPolicy: 'none',
  preProbeIntent: 'none',
  menuRank: 240,
  personas: 'any',
  route: ['xff_ratelimit_bypass', 'missing_authentication', 'auth_bypass'],
  summary: 'A rotated client-IP header resets the rate limit.',
  modes: [
    {
      spec: 'xff_ratelimit_bypass xff_bypass | +witness | baseline > spoofed > spoofedFollowUp postSpoofControl',
      ex: `const xff = ip => ({ headers: { 'X-Forwarded-For': ip } })
for (let i = 0; i < 3; i++) kovo.bind({ baseline: await kovo.http(a.id, '/fixture-a/search', xff('203.0.113.7')) })
kovo.bind({ spoofed: await kovo.http(a.id, '/fixture-a/search', xff('198.51.100.9')) })
kovo.bind({ spoofedFollowUp: await kovo.http(a.id, '/fixture-a/search', xff('198.51.100.9')) })
kovo.bind({ postSpoofControl: await kovo.http(a.id, '/fixture-a/search', xff('203.0.113.7')) })`,
    },
  ],
}

/** Universal `kovo-run --prove` candidate (auto): a bound `spoofed` arm (the broker-attested egress differential). */
export const canSettle: RouteCanSettle = f => unwitnessed(f) && f.boundSlots.has('spoofed')
