import type { OracleRejectCodes } from './types.ts'

/**
 * `intra_tenant_rbac` oracle reject codes (`kernel/oracles/intra-tenant-rbac*.ts`) plus the C59-M2
 * `resource_scoped_rbac` oracle (`kernel/oracles/resource-scoped-rbac.ts`).
 */
export const RBAC_REJECT_CODES: OracleRejectCodes = {
  registry: 'rbac',
  kernel: {
    missing_role_restriction_premise: 'premise_gap',
    unverified_role_restriction_premise: 'premise_gap',
    premise_operation_mismatch: 'premise_gap',
    cross_tenant_denial_not_role_premise: 'premise_gap',
    // A malformed role-premise CITATION (bad whitebox guard / schema annotation / effect field, unknown kind) says nothing
    // about the security claim: it is the same gap as a missing premise and must never poison a pending premise_gap key.
    invalid_whitebox_guard_premise: 'premise_gap',
    invalid_schema_role_premise: 'premise_gap',
    invalid_role_defining_mutation_premise: 'premise_gap',
    invalid_dynamic_sibling_scope: 'premise_gap',
    unknown_premise_kind: 'premise_gap',
    missing_target_tenant_binding: 'flash_suppliable',
    missing_privileged_control: 'flash_suppliable',
    // A mis-ordered / malformed SCRIPT-authored privilegedControl is refused identically on every unchanged re-run (the
    // host cannot reorder it): a malformed-input hard drop whose next move names the required role order (never a retry).
    invalid_privileged_control: 'integrity',
    privileged_control_not_before_readback: 'integrity',
    // C26-W2: a malformed disposable-twin DELETE control is host-resuppliable (re-mint a distinct same-template twin).
    disposable_twin_operation_mismatch: 'flash_suppliable',
    disposable_twin_entity_collision: 'flash_suppliable',
    disposable_twin_unattested: 'flash_suppliable',
    missing_anon_denied_control: 'flash_suppliable',
    missing_capability_unlock_pair: 'flash_suppliable',
    // C21 R3-05: an unbound shared-resource readback / absent victim-context anon replay is suppliable evidence.
    tenant_resource_readback_unbound: 'flash_suppliable',
    // C32-W0-K1 dynamic RBAC premises: missing/mis-ordered denial or post-denial alive witness is host-resuppliable.
    denial_witness_not_before_probe: 'flash_suppliable',
    denial_witness_session_unproven: 'flash_suppliable',
    sibling_witness_not_found: 'flash_suppliable',
    readback_marker_provenance_tainted: 'integrity',
    // C59-M2 resource_scoped_rbac: a missing / mis-ordered superior privileged control, anonymous denial, post-denial
    // alive read or an unquiesced window is host-resuppliable evidence (mirrors self_role_grant).
    priv_control_unbound: 'flash_suppliable',
    anon_denial_unbound: 'flash_suppliable',
    member_alive_unbound: 'flash_suppliable',
    origin_not_quiesced: 'flash_suppliable',
  },
  host: {
    // intra_tenant_rbac settlement (`prove-rbac-settlement.ts`): no member-role probe exchange; never judged.
    missing_member_probe: 'inconclusive',
  },
  refuted: {
    actor_role_not_below_required: true,
    after_read_patch_not_benign: true,
    before_read_patch_not_benign: true,
    capability_unlock_after_not_ok: true,
    capability_unlock_before_not_denied: true,
    capability_unlock_credential_mismatch: true,
    capability_unlock_effect_unbound: true,
    capability_unlock_persona_mismatch: true,
    capability_unlock_target_mismatch: true,
    enum_role_not_escalated: true,
    enum_role_not_observed: true,
    enum_role_not_submitted: true,
    graphql_null_delete_unproven: true,
    intervening_role_mutation: true,
    invalid_capability_unlock_premise: true,
    missing_principal_role: true,
    missing_readback_field: true,
    non_monotonic_sibling_effect_rank: true,
    page_gate_member_not_denied: true,
    page_gate_owner_not_ok: true,
    page_gate_probe_is_read: true,
    page_gate_self_mutation: true,
    peer_privileged_control_requires_delete_effect: true,
    probe_empty_data: true,
    // C59-M2 resource_scoped_rbac: the probe names principal_a's own self token / entitlement id (legitimately entitled
    // access), is not granted, or never binds the superior's resource R2: no resource-scoped boundary was crossed.
    probe_names_entitlement: true,
    probe_names_self: true,
    probe_not_granted: true,
    probe_resource_unbound: true,
    public_operation_veto: true,
    read_only_response_mismatch: true,
    readback_field_not_premise_effect: true,
    readback_marker_missing_or_weak: true,
    readback_marker_not_observed: true,
    readback_marker_not_submitted: true,
    readback_no_state_delta: true,
    readback_persona_mismatch: true,
    readback_sequence_invalid: true,
    readback_tenant_mismatch: true,
    sibling_401_denial_unguarded: true,
    sibling_entity_not_bound_by_probe: true,
    sibling_not_collection_read_gate: true,
    sibling_owner_not_ok: true,
    sibling_probe_is_read: true,
    sibling_witness_not_authz_denied: true,
    sibling_witness_target_mismatch: true,
    target_tenant_mismatch: true,
  },
}
