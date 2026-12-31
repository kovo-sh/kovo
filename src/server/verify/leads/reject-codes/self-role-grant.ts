import type { SelfRoleGrantRejectCode } from '../../../kernel/oracles/self-role-grant.ts'
import type { RbacRegisteredRejectCode } from './rbac.ts'
import type { SharedRejectCode } from './shared.ts'
import type { NonRefutedRejectClass, OracleRejectCodes, RefutedReading } from './types.ts'

const REFUTED = {
  // G served a self-owned scope, not the superior's object (no grant over the gate).
  granted_object_not_superior: 'attempt_defect',
  // The field held the written value before the write. The host refuses a round whose two reads differ in URL, body or a
  // non-credential header before the kernel judges it (`readback_unbound`), so this never names a defective readback;
  // recorded rounds of the retired `intra_tenant_rbac` lattice carry the code too.
  readback_no_state_delta: 'target_safe',
  // The granted read is publicly reachable (no privilege boundary was crossed).
  public_access_veto: 'target_safe',
} as const satisfies Partial<Record<SelfRoleGrantRejectCode, RefutedReading>>

/** A control, order, custody or replay of this round the next script can supply; none of them refutes the claim. */
const KERNEL = {
  prior_run_grant_veto: 'flash_suppliable',
  superior_control_unbound: 'flash_suppliable',
  anon_gate_unbound: 'flash_suppliable',
  self_identity_unanchored: 'flash_suppliable',
  alive_before_unbound: 'flash_suppliable',
  alive_after_unbound: 'flash_suppliable',
  origin_quiesce_unproven: 'flash_suppliable',
  readback_unbound: 'flash_suppliable',
  // R3-05 review 4: the readback cited another principal's record; a self-anchored readback is host-resuppliable.
  readback_not_self_record: 'flash_suppliable',
  chain_actor_mismatch: 'flash_suppliable',
  chain_order: 'flash_suppliable',
  denied_before_not_strict: 'flash_suppliable',
  mutation_credential_unbound: 'flash_suppliable',
  mutation_is_gate_operation: 'flash_suppliable',
  non_credential_headers_drift: 'flash_suppliable',
  prior_gate_access: 'flash_suppliable',
  target_scope_drift: 'flash_suppliable',
  session_bridge_not_credential_hop: 'flash_suppliable',
  session_bridge_too_long: 'flash_suppliable',
  credential_rotated_unattested: 'flash_suppliable',
  post_grant_credential_split: 'flash_suppliable',
  rotation_credential_shared: 'flash_suppliable',
  rotation_credential_unbound: 'flash_suppliable',
  rotation_not_consumed: 'flash_suppliable',
  rotation_not_emitted: 'flash_suppliable',
  // The write or the post-grant read did not land: it may be refused, pending or malformed, so it stays open.
  granted_after_not_substantive: 'inconclusive',
  mutation_not_committed: 'inconclusive',
  premise_param_plane_ambiguous_duplicate_key: 'flash_suppliable',
  premise_param_plane_body_unobserved: 'flash_suppliable',
  premise_param_plane_malformed_percent_encoding: 'flash_suppliable',
  premise_write_not_causal: 'flash_suppliable',
  premise_write_not_read_back: 'flash_suppliable',
  // The target publishes no restriction of the field: its source decides, no replay of the round does.
  premise_schema_field_open: 'premise_gap',
  premise_unknown_kind: 'premise_gap',
  twin_chain_actor_mismatch: 'flash_suppliable',
  twin_chain_order: 'flash_suppliable',
  twin_credential_rotated: 'flash_suppliable',
  twin_denied_before_not_strict: 'flash_suppliable',
  twin_missing_exchange: 'flash_suppliable',
  twin_mutation_credential_unbound: 'flash_suppliable',
  twin_mutation_is_gate_operation: 'flash_suppliable',
  twin_mutation_operation_unbound: 'flash_suppliable',
  twin_mutation_operation_unobserved: 'flash_suppliable',
  twin_non_credential_headers_drift: 'flash_suppliable',
  twin_not_fresh: 'flash_suppliable',
  twin_origin_not_quiesced: 'flash_suppliable',
  twin_prior_gate_access: 'flash_suppliable',
  twin_target_scope_drift: 'flash_suppliable',
  // The write of the old value did not close `G` again, or a read around it is missing.
  twin_value_reversal_unproven: 'flash_suppliable',
  // `P'` could not repeat the grant: a sanctioned grant only principal_a may take, or a defective replay.
  twin_granted_after_not_substantive: 'inconclusive',
  twin_granted_object_not_superior: 'inconclusive',
  twin_mutation_not_committed: 'inconclusive',
  premise_not_host_verified: 'script_defect',
  unknown_custody: 'script_defect',
  transcript_integrity: 'script_defect',
  missing_exchange: 'script_defect',
  principal_unbound: 'script_defect',
} as const satisfies Record<
  Exclude<
    SelfRoleGrantRejectCode,
    SharedRejectCode | RbacRegisteredRejectCode | keyof typeof REFUTED
  >,
  NonRefutedRejectClass
>

/** C59-W0-K2A `self_role_grant` oracle reject codes (`kernel/oracles/self-role-grant.ts`). */
export const SELF_ROLE_GRANT_REJECT_CODES: OracleRejectCodes = {
  registry: 'self-role-grant',
  // A principal granted in a prior run is a contaminated setup (fresh principal), and a missing / mis-ordered superior
  // control, anon gate, alive witness, quiesce proof or readback is host-resuppliable; a broken transcript, absent named
  // exchange or actorless denial is integrity. Object / public vetoes are refuted.
  kernel: KERNEL,
  host: {},
  refuted: REFUTED,
}
