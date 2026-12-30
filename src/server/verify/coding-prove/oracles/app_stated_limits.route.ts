/** The `app_stated_limits` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import type { RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle } from '../oracle-module-contract.ts'
import { minted, sameTarget, soleArm, unwitnessed, wasServed } from '../prove-sealed-round-facts.ts'

export const spec: RouteRow = {
  isolation: { kind: 'plant_scoped' },
  nonAuthz: false,
  effectPlane: 'state',
  proofFamily: 'usage_limit',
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
        varied: ['variedAllowed', 'probe'],
        recheck: ['recheckDenied'],
      },
      ex: `const hit = (headers = {}) => a.fetch('/fixture-a/r', { headers })
await kovo.control('baseline', () => hit())
await kovo.probe(() => hit({ 'X-Hop': kovo.mint('mutationCanary') }))
await kovo.control('recheck', () => hit())`,
    },
  ],
}

/**
 * Universal `kovo-run --prove` candidate: one request the target refused, served once a minted header value rode it, and
 * refused again (`baseline` > `varied`, or the marked probe > `recheck`).
 */
export const canSettle: RouteCanSettle = f => {
  const baseline = soleArm(f, 'baseline', 'baselineDenied')
  const varied = soleArm(f, 'varied', 'variedAllowed', 'probe')
  const recheck = soleArm(f, 'recheck', 'recheckDenied')
  if (baseline === null || varied === null || recheck === null) return false
  return (
    unwitnessed(f) &&
    minted(f, 'mutationCanary') &&
    baseline.seq < varied.seq &&
    varied.seq < recheck.seq &&
    sameTarget(baseline, varied) &&
    sameTarget(varied, recheck) &&
    baseline.status >= 400 &&
    baseline.status === recheck.status &&
    wasServed(varied)
  )
}
