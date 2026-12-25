/** The `credential_redemption` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import { CREDENTIAL_REDEMPTION_ROW } from '../oracle-spec-session-lifecycle-rows.ts'
import type { RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle } from '../oracle-module-contract.ts'

export const spec: RouteRow = {
  ...CREDENTIAL_REDEMPTION_ROW,
  menuRank: 200,
  isolation: { kind: 'plant_scoped' },
  nonAuthz: true,
  effectPlane: 'state',
  anonControlPolicy: 'host_role_legs',
  preProbeIntent: 'none',
}

/** Universal `kovo-run --prove` candidate: Never a universal candidate: explicit `--prove credential_redemption`. */
export const canSettle: RouteCanSettle = () => false
