import type { NegControlReject } from '../../../kernel/causal/neg-control.ts'
import type { RowWithheldGap } from '../../../kernel/causal/visibility-denial.ts'
import type {
  SameTenantCode,
  SameTenantMiss,
} from '../../../kernel/causal/visibility-entitlement.ts'
import type { NonRefutedRejectClass, OracleRejectCodes } from './types.ts'

/** The C108 codes this registry owns (the shared `principal_not_contrasted` and generic misses stay unregistered). */
type CausalVisibilityCode =
  | RowWithheldGap
  | Exclude<SameTenantCode, 'principal_not_contrasted'>
  | Exclude<
      SameTenantMiss['kind'],
      'arm_foreign' | 'custody_mismatch' | 'visibility' | 'obligation'
    >
  | Extract<NegControlReject['reason'], 'row_uncorroborated' | 'same_tenant_unentitled'>

/**
 * C108 W0: the typed visibility-denial and same-tenant entitlement codes (`kernel/causal/visibility-denial.ts`,
 * `kernel/causal/visibility-entitlement.ts`, surfaced through `kernel/causal/neg-control.ts`). None is a refutation: a
 * withheld row never corroborated by a pre-probe canonical denial, or a missing / unbound actor scope twin, names
 * evidence the host can re-witness. A projection entitlement routed to this judge is a malformed spec (integrity).
 */
const KERNEL = {
  visibility_row_canonical_after_probe: 'flash_suppliable',
  visibility_row_list_unbound: 'flash_suppliable',
  visibility_row_list_not_whole: 'flash_suppliable',
  visibility_row_list_not_served: 'flash_suppliable',
  visibility_row_list_not_positional: 'flash_suppliable',
  visibility_row_probe_entity_unbound: 'flash_suppliable',
  visibility_row_not_withheld: 'flash_suppliable',
  actor_scope_twin_unbound: 'flash_suppliable',
  actor_scope_twin_op_not_contrasted: 'flash_suppliable',
  actor_scope_twin_unordered: 'flash_suppliable',
  actor_scope_twin_window_intruded: 'flash_suppliable',
  actor_scope_twin_object_unbound: 'flash_suppliable',
  actor_scope_twin_not_denied: 'flash_suppliable',
  actor_scope_twin_superseded: 'flash_suppliable',
  peer_not_outranking: 'flash_suppliable',
  projection_custody_elsewhere: 'script_defect',
  row_uncorroborated: 'flash_suppliable',
  same_tenant_unentitled: 'flash_suppliable',
} as const satisfies Record<CausalVisibilityCode, NonRefutedRejectClass>

export const CAUSAL_VISIBILITY_REJECT_CODES: OracleRejectCodes = {
  registry: 'causal-visibility',
  kernel: KERNEL,
  host: {},
  refuted: {},
}
