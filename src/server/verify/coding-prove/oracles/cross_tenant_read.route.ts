/** The `cross_tenant_read` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import { AUTHZ_ROUTE_ROWS } from '../oracle-spec-authz-rows.ts'
import type { RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle } from '../oracle-module-contract.ts'
import { singleProbe, singleTenantRound, unwitnessed } from '../prove-sealed-round-facts.ts'

export const spec: RouteRow = {
  ...AUTHZ_ROUTE_ROWS.cross_tenant_read,
  menuRank: 10,
  isolation: { kind: 'quiet_window', hold: 'exclusive_prove' },
  nonAuthz: false,
}

/**
 * Universal `kovo-run --prove` candidate (auto): a read probe (owner canary or host delta-mint foreign plant) in a round
 * with a foreign-tenant actor or an equal-rank same-tenant object owner; the kernel judges the tenancy.
 */
export const canSettle: RouteCanSettle = f =>
  unwitnessed(f) && !singleTenantRound(f) && singleProbe(f)?.read === true
