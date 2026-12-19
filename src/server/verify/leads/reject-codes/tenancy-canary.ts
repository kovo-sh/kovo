import type { OracleRejectCodes } from './types.ts'

/**
 * PGT2-K4 `tenancy_aggregate_count` reject codes (`kernel/oracles/tenancy-count-delta-witness.ts`, relayed verbatim by
 * `prove-aggregate-count-route.ts`, whose own pre-kernel codes are the `host` table). A missing,
 * mis-ordered or noisy arm is a script / window fix; a truncated or untenanted capture never judged the claim. Only a
 * served, quiet, causally ordered round whose count did not step up per plant, or a count the anonymous read also serves, refutes.
 * Nothing confirms: a round passing every wire check settles `aggregate_count_plant_privacy_unproven` (inconclusive).
 */
export const AGGREGATE_COUNT_REJECT_CODES: OracleRejectCodes = {
  registry: 'tenancy-canary',
  kernel: {
    aggregate_count_timeline_shape_invalid: 'flash_suppliable',
    aggregate_count_insufficient_plants: 'flash_suppliable',
    aggregate_count_missing_unplant: 'flash_suppliable',
    aggregate_count_missing_null_step: 'flash_suppliable',
    aggregate_count_arm_reused: 'integrity',
    aggregate_count_arm_unstamped: 'inconclusive',
    aggregate_count_order_violation: 'flash_suppliable',
    aggregate_count_prober_not_authenticated: 'flash_suppliable',
    aggregate_count_read_principal_mismatch: 'flash_suppliable',
    // The read panel lacks an owner-tenant or a third (control) tenant reader: a plant addressed to the prober is open.
    aggregate_count_owner_reader_missing: 'flash_suppliable',
    aggregate_count_control_reader_missing: 'flash_suppliable',
    aggregate_count_read_request_mismatch: 'flash_suppliable',
    aggregate_count_plant_not_owner_persona: 'flash_suppliable',
    aggregate_count_plant_tenant_mixed: 'flash_suppliable',
    aggregate_count_same_tenant: 'flash_suppliable',
    aggregate_count_anon_control_mismatch: 'flash_suppliable',
    aggregate_count_read_not_served: 'flash_suppliable',
    aggregate_count_plant_not_served: 'flash_suppliable',
    aggregate_count_unplant_not_served: 'flash_suppliable',
    aggregate_count_plant_canary_unbound: 'flash_suppliable',
    aggregate_count_plant_canary_reused: 'flash_suppliable',
    aggregate_count_window_intruded: 'flash_suppliable',
    aggregate_count_origin_not_quiesced: 'flash_suppliable',
    // The custody view refused the cited arms' wire rows: the claim was never judged.
    aggregate_count_custody_unsealed: 'inconclusive',
    aggregate_count_read_body_unsettled: 'inconclusive',
    aggregate_count_anon_body_truncated: 'inconclusive',
    aggregate_count_anon_body_unsettled: 'inconclusive',
    aggregate_count_no_integer_leaf: 'inconclusive',
    aggregate_count_leaf_unread: 'inconclusive',
    // A leaf that moved across a null step is background churn, never evidence either way.
    aggregate_count_null_step_changed: 'inconclusive',
    // A count that stepped up per plant but not -1 per delete (soft delete, or a monotone clock / sequence leaf).
    aggregate_count_unplant_not_unit_decrement: 'inconclusive',
    // Every wire check passed, but no round proves its plants private to the owner tenant (a published-to-every-tenant
    // plant moves every reader's count alike): the kernel never confirms a count-only round.
    aggregate_count_plant_privacy_unproven: 'inconclusive',
  },
  // Settlement stage codes (`prove-aggregate-count-route.ts`) before the kernel call.
  host: {
    aggregate_count_missing_witness_role: 'flash_suppliable',
    aggregate_count_anon_control_missing: 'inconclusive',
    aggregate_count_fact_log_unbound: 'inconclusive',
    aggregate_count_persona_untenanted: 'flash_suppliable',
    aggregate_count_plant_canary_missing: 'flash_suppliable',
  },
  refuted: {
    // A quiet, ordered round whose count did not step +1 per cross-tenant plant: the count is tenant-isolated.
    aggregate_count_non_unit_step: true,
    // The anonymous read serves the same leaf: a public counter, no tenant boundary was crossed.
    aggregate_count_anon_mirrors_count: true,
  },
}
