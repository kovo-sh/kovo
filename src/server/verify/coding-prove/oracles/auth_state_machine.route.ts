/** The `auth_state_machine` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import { AUTHZ_ROUTE_ROWS } from '../oracle-spec-authz-rows.ts'
import type { RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle } from '../oracle-module-contract.ts'
import { witnessedOnly } from '../prove-sealed-round-facts.ts'

export const spec: RouteRow = {
  ...AUTHZ_ROUTE_ROWS.auth_state_machine,
  menuRank: 120,
  isolation: { kind: 'plant_scoped' },
  nonAuthz: false,
  effectPlane: 'state',
  anonControlPolicy: 'script_bound',
  preProbeIntent: 'none',
}

/**
 * Universal `kovo-run --prove` candidate: C80: account-link / invite clean twins; explicit `identity_binding`
 * witness only.
 */
export const canSettle: RouteCanSettle = f => witnessedOnly(f, 'identity_binding')
