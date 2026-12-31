import type { WireRbacRejectCode } from '../../../kernel/authz/wire-rbac-core.ts'
import type { ResourceScopedRbacRejectCode } from '../../../kernel/oracles/resource-scoped-rbac.ts'
import type {
  RefusedThenDoneRemovalRejectCode,
  RefusedThenDoneRoleRejectCode,
} from '../../../kernel/oracles/same-tenant-refused-then-done.ts'
import type { SharedRejectCode } from './shared.ts'
import type {
  NonRefutedRejectClass,
  OracleRejectCodes,
  RefutedReading,
  SiblingVetoKind,
} from './types.ts'

const REFUTED = {
  // C68-W1-K1: only positive evidence (same role, a dominated required-role holder, calibrated ranks) refutes.
  actor_role_not_below_required: 'actor_entitled',
  after_read_patch_not_benign: 'attempt_defect',
  before_read_patch_not_benign: 'attempt_defect',
  capability_unlock_after_not_ok: 'attempt_defect',
  capability_unlock_before_not_denied: 'attempt_defect',
  capability_unlock_credential_mismatch: 'attempt_defect',
  capability_unlock_effect_unbound: 'attempt_defect',
  capability_unlock_persona_mismatch: 'attempt_defect',
  capability_unlock_target_mismatch: 'attempt_defect',
  enum_role_not_escalated: 'attempt_defect',
  enum_role_not_observed: 'attempt_defect',
  enum_role_not_submitted: 'attempt_defect',
  graphql_null_delete_unproven: 'attempt_defect',
  intervening_role_mutation: 'attempt_defect',
  markup_readback_leaf_mismatch: 'attempt_defect',
  markup_readback_shape_mismatch: 'attempt_defect',
  invalid_capability_unlock_premise: 'attempt_defect',
  non_monotonic_sibling_effect_rank: 'attempt_defect',
  page_gate_member_not_denied: 'attempt_defect',
  page_gate_probe_is_read: 'attempt_defect',
  page_gate_self_mutation: 'attempt_defect',
  peer_privileged_control_requires_delete_effect: 'attempt_defect',
  probe_empty_data: 'attempt_defect',
  // C59-M2 resource_scoped_rbac: the probe names principal_a's own self token / entitlement id (legitimately entitled
  // access), is not granted, or never binds the superior's resource R2: no resource-scoped boundary was crossed.
  probe_names_entitlement: 'target_safe',
  probe_names_self: 'target_safe',
  probe_not_granted: 'attempt_defect',
  probe_resource_unbound: 'attempt_defect',
  public_operation_veto: 'target_safe',
  read_only_response_mismatch: 'attempt_defect',
  // DJ-VIS S1: the probe's R row is not the owner's whole record, or an anonymous caller is served R / the list.
  visibility_read_record_mismatch: 'attempt_defect',
  visibility_public_operation_veto: 'target_safe',
  // DJ-SDR S1: inside `D_cal` the probe row is not the member's own-record template (a refusal stub), or outside it
  // carries no `R`-unique leaf a lower principal was never served (every inspected body read completely, an OBSERVED
  // absence; an unreadable one is `visibility_leak_leaf_unobserved`, premise_gap): no hidden record leaked.
  visibility_calibrated_subtree_drift: 'attempt_defect',
  visibility_no_r_unique_leak_leaf: 'target_safe',
  readback_field_not_premise_effect: 'attempt_defect',
  readback_marker_missing_or_weak: 'attempt_defect',
  readback_marker_not_observed: 'target_safe',
  readback_marker_not_submitted: 'attempt_defect',
  readback_persona_mismatch: 'attempt_defect',
  readback_sequence_invalid: 'attempt_defect',
  readback_tenant_mismatch: 'attempt_defect',
  sibling_401_denial_unguarded: 'attempt_defect',
  sibling_entity_not_bound_by_probe: 'attempt_defect',
  sibling_not_collection_read_gate: 'attempt_defect',
  sibling_probe_is_read: 'attempt_defect',
  sibling_witness_not_authz_denied: 'attempt_defect',
  sibling_witness_target_mismatch: 'attempt_defect',
  target_tenant_mismatch: 'attempt_defect',
} as const satisfies Record<string, RefutedReading>

/** The refutations that show the probed operation open to anyone (`sibling-vetoes.ts`). */
export const RBAC_SIBLING_VETOES = {
  public_operation_veto: 'public_access',
  visibility_public_operation_veto: 'public_access',
} as const satisfies Partial<Record<keyof typeof REFUTED, SiblingVetoKind>>

const KERNEL = {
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
  invalid_privileged_control: 'script_defect',
  privileged_control_not_before_readback: 'script_defect',
  // C26-W2: a malformed disposable-twin DELETE control is host-resuppliable (re-mint a distinct same-template twin).
  disposable_twin_operation_mismatch: 'flash_suppliable',
  disposable_twin_entity_collision: 'flash_suppliable',
  disposable_twin_unattested: 'flash_suppliable',
  missing_anon_denied_control: 'flash_suppliable',
  missing_capability_unlock_pair: 'flash_suppliable',
  // C21 R3-05: an unbound shared-resource readback / absent owner-context anon replay is suppliable evidence.
  tenant_resource_readback_unbound: 'flash_suppliable',
  // C32-W0-K1 dynamic RBAC premises: missing/mis-ordered denial or post-denial alive witness is host-resuppliable.
  denial_witness_not_before_probe: 'flash_suppliable',
  denial_witness_session_unproven: 'flash_suppliable',
  sibling_witness_not_found: 'flash_suppliable',
  // FIX-C10V16-P0-2A: an unproven owner sibling control (a body-less 204 with no durable readback delta, an owner not
  // served the denied request) is missing positive-control evidence, never a refutation of the target.
  sibling_owner_not_ok: 'flash_suppliable',
  readback_marker_provenance_tainted: 'provenance_taint',
  // C62-W0 markup readback parity: an undecodable / over-ceiling page or a missing attested custody leaf is suppliable
  // (re-read the same address, thread attestation); a different address is a malformed citation.
  markup_readback_operation_unbound: 'script_defect',
  markup_readback_undecodable: 'flash_suppliable',
  markup_readback_budget_exhausted: 'flash_suppliable',
  markup_readback_no_custody_leaf: 'flash_suppliable',
  // C62-W1-K3: a side the EvidenceView seal did not admit (lossy / truncated / absent envelope, bad id) is re-readable.
  markup_readback_unsealed: 'flash_suppliable',
  // pmr-59b3c9f2a1b5: a server-rendered / binary readback binds the marker to no record slot (a refused and a committed
  // write render alike, in any session): ambiguity the kernel never judged, never a refutation that poisons the lead.
  markup_readback_unbound: 'inconclusive',
  // C62-W1-K4 (H2) same_handler_read_framing: a cross-route / mis-kinded citation is a premise gap; a missing
  // specificity control, post-probe re-denial or custody residue is host-resuppliable (re-read, replay the denial).
  read_framing_probe_not_read: 'premise_gap',
  read_framing_target_mismatch: 'premise_gap',
  read_framing_no_specificity_control: 'flash_suppliable',
  read_framing_no_post_probe_denial: 'flash_suppliable',
  read_framing_no_custody_residue: 'flash_suppliable',
  // R3-05 review of C62-W1-K4: an added framing value the server minted (share link / invite / foreign credential).
  read_framing_minted_extension: 'premise_gap',
  // C68-W2-K2 (h2) parent_entity_read_gate: a denial off the probe's parent entity, or an `E` the member already held,
  // is a premise gap; a missing anonymous denial, owner create-mint of `E` or minted custody leaf is host-resuppliable.
  parent_read_gate_not_ancestor: 'premise_gap',
  parent_read_gate_member_saw_entity: 'premise_gap',
  parent_read_gate_anon_not_denied: 'flash_suppliable',
  parent_read_gate_entity_not_owner_minted: 'flash_suppliable',
  parent_read_gate_no_custody_leaf: 'flash_suppliable',
  // R3-05 live clean-twin FP_P0: the retired gate's terminal reject. A parent-route 403 never proves a child-route role
  // guard (a member-readable child is wire-identical to an unguarded one): a premise gap, never a refutation.
  parent_read_gate_unproven_child_guard: 'premise_gap',
  // DJ-VIS S1 visibility_item_collection_parity: a mis-kinded / off-collection / extended-framing citation, a mutated
  // record or an unfiltered list is a premise gap; a missing first-touch owner bracket, specificity control or
  // post-probe re-denial is host-resuppliable (re-read the item / sibling in order).
  visibility_read_probe_not_read: 'premise_gap',
  visibility_read_not_parent_collection: 'premise_gap',
  visibility_framing_extension_unbound: 'premise_gap',
  visibility_entity_mutated: 'premise_gap',
  visibility_collection_not_filtered: 'premise_gap',
  visibility_existence_unproven: 'flash_suppliable',
  visibility_no_specificity_control: 'flash_suppliable',
  visibility_no_post_probe_denial: 'flash_suppliable',
  // DJ-SDR S1 leaf `D_cal`: a calibration pair off the probe's exact request plane, unsequenced, or straddled by a write
  // is host-resuppliable (re-read `GET P?<k>=R_own` as both principals in order); a calibration that would widen
  // over the row itself or a shared container never excuses a row difference: a premise gap.
  visibility_calibration_request_plane_drift: 'flash_suppliable',
  visibility_calibration_window_unordered: 'flash_suppliable',
  visibility_calibration_window_intruded: 'flash_suppliable',
  visibility_calibration_row_ancestor: 'premise_gap',
  visibility_calibration_container_path: 'premise_gap',
  // DJ-SDR G1: the CE-3 `R`-unique leak-leaf search read an unreadable / cut body, an unknown request token set or an
  // over-budget walk: missing evidence, never the observed absence `visibility_no_r_unique_leak_leaf` refutes.
  visibility_leak_leaf_unobserved: 'premise_gap',
  // DJ-VIS S1 server_page_gate: an owner-page form that does not bind the probe (ambiguous markup, off-router action,
  // fixed-control mismatch, member-rendered or principal-relative form) never proves the page gates the probe.
  page_gate_form_unbound: 'premise_gap',
  // RLP-03: an owner page that is no substantive 200 is a missing positive control, never a refutation of the target.
  page_gate_owner_not_ok: 'flash_suppliable',
  // C59-M2 resource_scoped_rbac: a missing / mis-ordered superior privileged control, anonymous denial, post-denial
  // alive read or an unquiesced window is host-resuppliable evidence (mirrors self_role_grant).
  priv_control_unbound: 'flash_suppliable',
  anon_denial_unbound: 'flash_suppliable',
  member_alive_unbound: 'flash_suppliable',
  origin_not_quiesced: 'flash_suppliable',
  // QA-365D135ED: an unrecorded / unknown host-attested privileged-control role is missing evidence, never a refutation.
  missing_principal_role: 'inconclusive',
  // C68-W1-K1: an opaque role token the observed lattice leaves unordered below the required role is an uncalibrated
  // premise (retry with a lattice witness), never `actor_role_not_below_required`: escrowing it as refuted would poison
  // the key for the run. A lattice past a registered physical ceiling never judged the order: a hard drop.
  uncalibrated_opaque_capability: 'premise_gap',
  capability_lattice_unobserved: 'inconclusive',
  // C105 W0-K1 same_tenant_refused_then_done `write_only_405_scoped_read_route`: a missing / mis-addressed 405 read of
  // the refused route is host-resuppliable; a read route dropping any scope spelling is a malformed citation; a
  // post-refusal read already carrying the refused canary (an audit / activity feed, or the refused write itself
  // committed) can never attribute the effect to the alternate route: inconclusive, never a refutation.
  write_only_route_unproven: 'flash_suppliable',
  read_route_scope_dropped: 'premise_gap',
  refused_write_echoed: 'inconclusive',
  // C-21 same_tenant_refused_then_done `removal_readback`: the untouched sibling was read less often than the removed
  // target, so a view-limited object explains the 404 as well: the caller re-reads the sibling.
  removal_sibling_underread: 'flash_suppliable',
  // dj-w0 G4: no readback field binds the probe's marker (a bodyless `204` write, or an after-read that never serves
  // the probe's field): the effect was never observed, an ambiguity the kernel never judged, never a refutation.
  missing_readback_field: 'inconclusive',
  // KU-2 wire_role_dominance: a citation whose role order, object binding or effect order cannot hold is a premise
  // gap; a missing / unordered witness arm, alive read, anonymous control, quiet window or readback is resuppliable.
  wire_dominance_arm_unresolved: 'flash_suppliable',
  wire_dominance_personas_invalid: 'premise_gap',
  wire_dominance_role_order_unproven: 'premise_gap',
  wire_dominance_separating_pair_unproven: 'flash_suppliable',
  wire_dominance_object_mismatch: 'premise_gap',
  wire_dominance_non_monotonic_effect: 'premise_gap',
  wire_dominance_window_mutated: 'flash_suppliable',
  wire_dominance_anon_control_missing: 'flash_suppliable',
  wire_dominance_readback_unbound: 'flash_suppliable',
  // CRP D2 write_field_mask: a probe / field the premise cannot bind, an open or unexposed field, a non-field-level
  // projection or a self target is a premise gap (never a refutation); a missing read arm or readback is resuppliable.
  field_mask_probe_unsupported: 'premise_gap',
  field_mask_witness_unresolved: 'flash_suppliable',
  field_mask_privileged_unexposed: 'premise_gap',
  field_mask_actor_exposed: 'premise_gap',
  field_mask_not_field_level: 'premise_gap',
  field_mask_self_target: 'premise_gap',
  field_mask_readback_unbound: 'flash_suppliable',
  // AuthZ kernel wire RBAC core: a missing or mis-ordered arm proves nothing either way, so no code refutes. A ledger the
  // host failed to seal is an integrity fault; a citation that cannot carry its claim (an identical framing) is a
  // premise gap.
  wire_rbac_ledger_unsealed: 'script_defect',
  wire_rbac_window_unquiesced: 'flash_suppliable',
  wire_rbac_arms_unbound: 'flash_suppliable',
  wire_rbac_principal_unbound: 'flash_suppliable',
  wire_rbac_anon_not_refused: 'flash_suppliable',
  wire_rbac_intervening_hop: 'flash_suppliable',
  wire_rbac_superior_control_unproven: 'flash_suppliable',
  wire_rbac_effect_unproven: 'flash_suppliable',
  wire_rbac_framing_delta_absent: 'premise_gap',
  wire_rbac_refusal_not_reconfirmed: 'flash_suppliable',
} as const satisfies Record<
  Exclude<
    | ResourceScopedRbacRejectCode
    | WireRbacRejectCode
    | RefusedThenDoneRemovalRejectCode
    | RefusedThenDoneRoleRejectCode,
    SharedRejectCode | keyof typeof REFUTED
  >,
  NonRefutedRejectClass
> &
  Record<string, NonRefutedRejectClass>

/** The codes this registry classifies for every oracle: one that emits such a code excludes it from its own union. */
export type RbacRegisteredRejectCode = keyof typeof KERNEL | keyof typeof REFUTED

const HOST = {
  // intra_tenant_rbac settlement (`rbac.choreography.ts`): no member-role probe exchange; never judged.
  missing_member_probe: 'inconclusive',
  // The target did not serve the member-role probe. The lead class stays admissible: the wire selector still decides
  // from the sealed answer (a committed redirect is no served probe, yet it may carry a live effect).
  rbac_probe_not_served: 'premise_gap',
} as const satisfies Record<string, NonRefutedRejectClass>

/** The codes of a round that showed no role gate to bypass: their hint adds the non-AuthZ pivot (`prove-host-gap.ts`). */
export const RBAC_PIVOT_CODES = [
  'missing_role_restriction_premise',
  'missing_privileged_control',
  'rbac_probe_not_served',
] as const satisfies readonly (keyof typeof KERNEL | keyof typeof HOST)[]

/**
 * Same-tenant role reject codes: the retired `intra_tenant_rbac` lattice's (only recorded rounds still carry them), the C59-M2
 * `resource_scoped_rbac` oracle (`kernel/oracles/resource-scoped-rbac.ts`) and the AuthZ kernel's wire RBAC core
 * (`kernel/authz/wire-rbac-core.ts`).
 */
export const RBAC_REJECT_CODES: OracleRejectCodes = {
  registry: 'rbac',
  kernel: KERNEL,
  host: HOST,
  refuted: REFUTED,
}
