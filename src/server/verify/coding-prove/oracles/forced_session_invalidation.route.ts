/** The `forced_session_invalidation` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import { FORCED_SESSION_INVALIDATION_ROW } from '../oracle-spec-session-lifecycle-rows.ts'
import type { RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle } from '../oracle-module-contract.ts'

export const spec: RouteRow = {
  ...FORCED_SESSION_INVALIDATION_ROW,
  menuRank: 190,
  isolation: { kind: 'plant_scoped' },
  nonAuthz: true,
  effectPlane: 'state',
  anonControlPolicy: 'none',
  preProbeIntent: 'none',
}

/**
 * Universal `kovo-run --prove` candidate: Never a universal candidate: explicit `--prove
 * forced_session_invalidation`.
 */
export const canSettle: RouteCanSettle = () => false
