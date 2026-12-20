/** The `missing_authentication` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import { AUTHZ_ROUTE_ROWS } from '../oracle-spec-authz-rows.ts'
import type { RouteRow } from '../oracle-spec-row-helpers.ts'

export const spec: RouteRow = {
  ...AUTHZ_ROUTE_ROWS.missing_authentication,
  menuRank: 140,
  isolation: { kind: 'plant_scoped' },
  nonAuthz: false,
}
