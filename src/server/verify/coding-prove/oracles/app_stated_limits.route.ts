/** The `app_stated_limits` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import type { RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle } from '../oracle-module-contract.ts'

export const spec: RouteRow = {
  isolation: { kind: 'plant_scoped' },
  nonAuthz: false,
  effectPlane: 'state',
  anonControlPolicy: 'none',
  preProbeIntent: 'none',
  menuRank: 250,
  personas: 'any',
  route: ['app_stated_limits', 'missing_authentication', 'auth_bypass'],
  summary: 'A header lifts a held limit.',
  modes: [
    {
      spec: 'limits header | mutationCanary | baseline > varied > recheck ? entitled',
      aliases: {
        baseline: ['baselineDenied'],
        varied: ['variedAllowed'],
        recheck: ['recheckDenied'],
      },
      ex: `const hit = (headers = {}) => kovo.http(a.id, '/fixture-a/r', { headers })
kovo.bind({ baseline: await hit() })
kovo.bind({ varied: await hit({ 'X-Hop': kovo.mint('mutationCanary') }) })
kovo.bind({ recheck: await hit() })`,
    },
  ],
}

/** Universal `kovo-run --prove` candidate: Never a universal candidate: explicit `--prove app_stated_limits`. */
export const canSettle: RouteCanSettle = () => false
