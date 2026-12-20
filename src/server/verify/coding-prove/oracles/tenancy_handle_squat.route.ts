/** The `tenancy_handle_squat` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import { AUTHZ_ROUTE_ROWS } from '../oracle-spec-authz-rows.ts'
import type { RouteRow } from '../oracle-spec-row-helpers.ts'

export const spec: RouteRow = {
  ...AUTHZ_ROUTE_ROWS.tenancy_handle_squat,
  menuRank: 30,
  isolation: { kind: 'quiet_window', hold: 'exclusive_prove' },
  nonAuthz: false,
}
