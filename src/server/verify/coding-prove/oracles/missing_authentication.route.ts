/** The `missing_authentication` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import { AUTHZ_ROUTE_ROWS } from '../oracle-spec-authz-rows.ts'
import type { RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle } from '../oracle-module-contract.ts'
import { unwitnessed, singleProbe } from '../prove-sealed-round-facts.ts'

export const spec: RouteRow = {
  ...AUTHZ_ROUTE_ROWS.missing_authentication,
  menuRank: 140,
  isolation: { kind: 'plant_scoped' },
  nonAuthz: false,
  effectPlane: 'state',
  anonControlPolicy: 'script_bound',
  preProbeIntent: 'none',
}

/** Universal `kovo-run --prove` candidate (auto): an unauthenticated probe. */
export const canSettle: RouteCanSettle = f =>
  unwitnessed(f) && singleProbe(f)?.authenticated === false
