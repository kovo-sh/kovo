/** The `tenancy_handle_squat` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import { AUTHZ_ROUTE_ROWS } from '../oracle-spec-authz-rows.ts'
import type { RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle } from '../oracle-module-contract.ts'
import { witnessedOnly } from '../prove-sealed-round-facts.ts'

export const spec: RouteRow = {
  ...AUTHZ_ROUTE_ROWS.tenancy_handle_squat,
  menuRank: 30,
  isolation: { kind: 'quiet_window', hold: 'exclusive_prove' },
  nonAuthz: false,
  effectPlane: 'state',
  anonControlPolicy: 'host_replay',
  preProbeIntent: 'none',
  sealedAs: 'tenancy_canary',
}

/**
 * Universal `kovo-run --prove` candidate: C1: the same transcript a `tenancy_canary` clean twin rejects; explicit
 * `handle_squat` witness only.
 */
export const canSettle: RouteCanSettle = f => witnessedOnly(f, 'handle_squat')
