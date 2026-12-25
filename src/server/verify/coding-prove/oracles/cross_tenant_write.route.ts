/** The `cross_tenant_write` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import { AUTHZ_ROUTE_ROWS } from '../oracle-spec-authz-rows.ts'
import type { RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle } from '../oracle-module-contract.ts'
import {
  hasExclusiveNonAuthzMint,
  singleProbe,
  singleTenantRound,
  unwitnessed,
  witnessedOnly,
} from '../prove-sealed-round-facts.ts'

export const spec: RouteRow = {
  ...AUTHZ_ROUTE_ROWS.cross_tenant_write,
  menuRank: 20,
  isolation: { kind: 'quiet_window', hold: 'exclusive_prove' },
  nonAuthz: false,
  effectPlane: 'state',
  anonControlPolicy: 'host_replay',
  preProbeIntent: 'tenancy',
  sealedAs: 'tenancy_canary',
}

/**
 * Universal `kovo-run --prove` candidate (auto): a state-changing probe (a `DELETE` settles in mode `delete`) in a round
 * with a foreign-tenant actor or an equal-rank same-tenant object owner; `witness: { kind: 'secondary_fk' }` opts in a
 * shared-FK write. A round whose mints name a non-AuthZ claim alone is never one.
 */
export const canSettle: RouteCanSettle = f =>
  ((unwitnessed(f) && !singleTenantRound(f)) || witnessedOnly(f, 'secondary_fk')) &&
  !hasExclusiveNonAuthzMint(f) &&
  singleProbe(f)?.read === false
