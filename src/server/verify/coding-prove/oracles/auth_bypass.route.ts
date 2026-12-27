/**
 * The `auth_bypass` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). It settles as
 * a sub-route of the anonymous-access arm, through the `auth_bypass` causal adapter (`projector/auth-bypass-settlement.ts`).
 */
import type { RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle } from '../oracle-module-contract.ts'

export const spec: RouteRow = {
  personas: 'any',
  route: ['auth_bypass', 'missing_authentication', 'auth_bypass'],
  summary: 'A client-supplied identity header / cookie turns an anonymous denial into a 2xx.',
  note:
    'Single-request bypass: a `control` the target denies anonymously (401/403, or a 3xx redirect leaving ' +
    'the probed path) plus a `probe` on the same method + route differing only in a client-supplied ' +
    'identity header/cookie that the target answers 2xx.',
  modes: [
    {
      spec: 'auth_bypass_client_identity client_supplied_identity | +anon | control probe',
      ex: `kovo.bind({ control: await kovo.http('anonymous', '/fixture-a/admin') })
await kovo.diff({ probe: () => kovo.http('anonymous', '/fixture-a/admin', { headers: { 'X-User-Id': '1' } }) })`,
    },
  ],
  menuRank: 230,
  isolation: { kind: 'plant_scoped' },
  nonAuthz: false,
  effectPlane: 'state',
  anonControlPolicy: 'script_bound',
  preProbeIntent: 'none',
}

/** Universal `kovo-run --prove` candidate: Never a universal candidate: explicit `--prove auth_bypass`. */
export const canSettle: RouteCanSettle = () => false
