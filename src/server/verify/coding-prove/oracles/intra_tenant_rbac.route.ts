/** The `intra_tenant_rbac` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import { AUTHZ_ROUTE_ROWS } from '../oracle-spec-authz-rows.ts'
import type { RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle } from '../oracle-module-contract.ts'
import { unwitnessed, witnessedOnly, singleProbe } from '../prove-sealed-round-facts.ts'

export const spec: RouteRow = {
  ...AUTHZ_ROUTE_ROWS.intra_tenant_rbac,
  menuRank: 50,
  isolation: { kind: 'quiet_window', hold: 'exclusive_prove' },
  nonAuthz: false,
  sealedAs: 'access_control',
}

/**
 * Universal `kovo-run --prove` candidate (auto): an authenticated probe (the host infers the role premise);
 * `self_grant` witness opts in.
 */
export const canSettle: RouteCanSettle = f =>
  (unwitnessed(f) || witnessedOnly(f, 'self_grant')) && singleProbe(f)?.authenticated === true
