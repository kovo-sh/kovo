/** The `field_scope_rls` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import { AUTHZ_ROUTE_ROWS } from '../oracle-spec-authz-rows.ts'
import type { RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle } from '../oracle-module-contract.ts'
import { witnessedOnly } from '../prove-sealed-round-facts.ts'

export const spec: RouteRow = {
  ...AUTHZ_ROUTE_ROWS.field_scope_rls,
  menuRank: 60,
  isolation: { kind: 'quiet_window', hold: 'exclusive_prove' },
  nonAuthz: false,
  effectPlane: 'state',
  anonControlPolicy: 'host_replay',
  preProbeIntent: 'none',
}

/**
 * Universal `kovo-run --prove` candidate: C5: `objectId` / membership pairs disambiguate; explicit `field_scope`
 * witness only.
 */
export const canSettle: RouteCanSettle = f => witnessedOnly(f, 'field_scope')
