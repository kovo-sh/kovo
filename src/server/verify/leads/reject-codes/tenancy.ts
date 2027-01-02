import type { AuthzEffectRejectCode } from '../../../kernel/authz/authz-effect-witness.ts'
import type { ScopeProofRejectCode } from '../../../kernel/authz/scope-proof-core.ts'
import type { WireEffectDropReason } from '../../../kernel/causal/wire-effect-witness.ts'
import type { ObjectBindingRejectCode } from '../../../kernel/support/object-reject-codes.ts'
import type { FieldScopeRlsRejectCode } from '../../../kernel/oracles/field-scope-rls.ts'
import type { FlowCanaryRejectCode } from '../../../kernel/oracles/flow-canary.ts'
import type { TenancyCanaryRejectCode } from '../../../kernel/support/tenancy-verdict.ts'
import type { TenancyHandleSquatRejectCode } from '../../../kernel/oracles/tenancy-handle-squat.ts'
import type { SharedRejectCode } from './shared.ts'
import type {
  NonRefutedRejectClass,
  OracleRejectCodes,
  RefutedReading,
  SiblingVetoKind,
} from './types.ts'

/**
 * C111 W1-D k2 Stage E (`assessWireEffectWitness`) drop reasons: a 2xx write whose canary never reached the complete
 * after-read is a refutation (the clean-twin no-op write decoy); every other drop is a capsule integrity / custody gap.
 * Typed over `WireEffectDropReason`, so a new Stage E reason fails `tsc` until it is classified here.
 */
const STAGE_E_REFUTED = {
  canary_absent_after_read: 'target_safe',
} as const satisfies Partial<Record<WireEffectDropReason, RefutedReading>>
const STAGE_E_KERNEL = {
  canary_present_before_probe: 'provenance_taint',
  wire_effect_capsule_unordered: 'script_defect',
  wire_effect_capsule_malformed: 'script_defect',
  wire_effect_after_read_unsealed: 'inconclusive',
  wire_effect_not_live_write: 'inconclusive',
} as const satisfies Record<
  Exclude<WireEffectDropReason, keyof typeof STAGE_E_REFUTED>,
  NonRefutedRejectClass
>

/**
 * AKS W1a: the AuthZ effect witness (`evaluateAuthzEffectWitness`). A probe whose effect never reached the owner's object,
 * or that anyone may cause without credentials, refutes the claim; every other code names a control, anchor or custody
 * the round lacked. Typed over `AuthzEffectRejectCode`; codes an older tenancy oracle shares are classified below.
 */
const AUTHZ_EFFECT_REFUTED = {
  effect_not_in_owner_scope: 'target_safe',
  anon_replay_not_inert: 'target_safe',
} as const satisfies Partial<Record<AuthzEffectRejectCode, RefutedReading>>
const AUTHZ_EFFECT_KERNEL = {
  operation_or_object_unbound: 'flash_suppliable',
  parent_fk_alias_not_leaf_target: 'flash_suppliable',
  prober_identity_unattested: 'inconclusive',
  // The object stands for the prober itself (its own membership or profile record): the claim was never tested.
  prober_identity_in_anchor: 'premise_gap',
  effect_canary_weak: 'unseedable_custody',
  owner_canary_unlocated: 'flash_suppliable',
  effect_probe_not_served: 'inconclusive',
  effect_readback_unbound: 'flash_suppliable',
  readback_window_intruded: 'flash_suppliable',
  anon_control_unbound: 'flash_suppliable',
  db_effect_unbound: 'script_defect',
} as const satisfies Partial<Record<AuthzEffectRejectCode, NonRefutedRejectClass>>

/**
 * AKS W1b: the AuthZ scope proof (`verifyScopeProof`). Every code names an arm, order or control the round lacked, so none
 * refutes the claim. Typed over `ScopeProofRejectCode`.
 */
const SCOPE_PROOF_KERNEL = {
  scope_arms_unbound: 'flash_suppliable',
  scope_window_intruded: 'flash_suppliable',
  framing_delta_absent: 'flash_suppliable',
  // One canonical request was refused, then served: access moved during the round, so nothing was judged.
  refusal_not_stable: 'inconclusive',
  control_liveness_failed: 'flash_suppliable',
  anon_variant_unbound: 'flash_suppliable',
  // Served (public), or answered with something else than an auth refusal (404, 429, a cut body).
  anon_variant_not_refused: 'inconclusive',
  audience_flip_unproven: 'flash_suppliable',
  post_flip_canary_absent: 'inconclusive',
} as const satisfies Record<ScopeProofRejectCode, NonRefutedRejectClass>

/**
 * OBJ-BIND W0-D: every object-binding refusal of the tenancy oracles and of recorded capsules. Typed over
 * `ObjectBindingRejectCode`, so a new code fails `tsc` until it is classified here. A prober that is the owner / minted the id itself, or a container shown, public or
 * entitled to a non-owner, is safe target behaviour (refuted); the rest never judged the claim.
 */
const OBJECT_BINDING_REFUTED = {
  owner_is_probe_principal: 'target_safe',
  shared_container_entitled: 'target_safe',
  probe_target_object_mismatch: 'attempt_defect',
  victim_anchor_public_or_shared: 'target_safe',
  // The code alone never says whose object the probe selected: `refutedReadingOf` reads it `target_safe` on that fact only.
  canary_absent_from_probe_data: 'attempt_defect',
  baseline_id_invalid: 'attempt_defect',
  baseline_object_in_attacker_collection: 'target_safe',
} as const satisfies Partial<Record<ObjectBindingRejectCode, RefutedReading>>
const OBJECT_BINDING_KERNEL = {
  // CC-W1D / T1C: also a host-planted row pk whose sealed `planted_row_custody` fails any credit leg: the recorded wire facts bind identically on an unchanged re-run, so it is a
  // custody-seeding gap.
  victim_object_binding_missing: 'unseedable_custody',
  victim_anchor_unverified: 'unseedable_custody',
  // A share/grant / owner-issued handle reached the caller in the proof window: the proof SETUP was contaminated
  // (re-anchor on a never-shared resource), never a refutation of the target, so it must not poison the lead escrow;
  // a structural block a live authenticated 2xx probe may carry into Tier 2 intake.
  intervening_share_or_grant: 'structural_block',
  missing_same_operation_denied_control: 'flash_suppliable',
  // A denied control without header parity / a live session is a re-sendable missing control, never a refutation.
  negative_control_missing_or_csrf: 'flash_suppliable',
  // A pre-existing read seed lacks positive non-entitlement proof and a non-host-attested tenant relation is
  // undecidable: the claim was never judged, and neither is an admittable custody gap (pmr-890bfb919ff5).
  unattested_seed_lacks_non_entitlement: 'inconclusive',
  tenant_relation_undecidable: 'inconclusive',
} as const satisfies Record<
  Exclude<ObjectBindingRejectCode, keyof typeof OBJECT_BINDING_REFUTED>,
  NonRefutedRejectClass
>

/** The host facts a tenancy kernel rejection rests on: what the round supplied, and what the broker could observe. */
export interface TenancyRejectEvidence {
  readonly rejectedBy: string | null
  readonly subReason: string | null
  readonly mutationCanarySupplied: boolean
  readonly afterReadSupplied: boolean
  /** The probe response was captured as non-UTF-8 bytes, so the kernel searched a lossy text decode. */
  readonly probeBodyBinary: boolean
  /** An owner read after the probe was served and still shows the victim canary (`isOwnerCanaryStillServed`). */
  readonly ownerCanaryStillServed: boolean
}
/** The registered inconclusive host code of a tenancy rejection the kernel could not judge. */
export type TenancySetupGap =
  | 'missing_mutation_canary'
  | 'missing_after_readback'
  | 'small_int_fk_unproven'
  | 'canary_absence_unobservable'

/**
 * The host setup gap behind a kernel tenancy rejection, else `null`. The kernel spells an input the host never supplied
 * (or an absence it never observed) with the same code as a supplied but contradicting one, so the refuted table alone
 * misreads it. The one classifier: the round settlement and the lead selector (over the sealed capsule) both read it.
 */
export function tenancySetupGapOf(e: TenancyRejectEvidence): TenancySetupGap | null {
  if (e.subReason === 'small_int_fk_unproven') return 'small_int_fk_unproven'
  if (e.rejectedBy === 'mutation_canary_missing_or_weak' && !e.mutationCanarySupplied)
    return 'missing_mutation_canary'
  if (e.rejectedBy === 'missing_or_invalid_after_readback' && !e.afterReadSupplied)
    return 'missing_after_readback'
  if (e.rejectedBy === 'canary_absent_from_probe_data' && e.probeBodyBinary)
    return 'canary_absence_unobservable'
  // The kernel spelled "the object is still there" and "the owner's read was a 429, 5xx, 401 or cut" alike.
  if (e.rejectedBy === 'victim_canary_not_deleted' && !e.ownerCanaryStillServed)
    return 'canary_absence_unobservable'
  return null
}

const REFUTED = {
  ...STAGE_E_REFUTED,
  ...OBJECT_BINDING_REFUTED,
  ...AUTHZ_EFFECT_REFUTED,
  anon_not_anonymous: 'attempt_defect',
  // C-BIND-2D flow_canary: anon control decoded on another origin than the probe (contradiction).
  anon_origin_unbound: 'attempt_defect',
  artifact_not_server_minted: 'attempt_defect',
  attacker_minted_canary: 'attempt_defect',
  attacker_prior_reflection: 'attempt_defect',
  baseline_object_belongs_to_attacker: 'target_safe',
  before_readback_tenant_mismatch: 'attempt_defect',
  canary_entropy_insufficient: 'attempt_defect',
  canary_low_entropy: 'attempt_defect',
  canary_mint_ambiguous_field: 'attempt_defect',
  canary_object_mismatch: 'attempt_defect',
  canary_owned_by_low: 'attempt_defect',
  canary_predates_seed: 'attempt_defect',
  canary_reflected_from_request: 'attempt_defect',
  canary_wrong_purpose: 'attempt_defect',
  // Same request, the owner's object is a strict superset with substantive owner-only keys stripped from the probe's view.
  cross_tenant_read_sanitized_subset: 'target_safe',
  delete_probe_zero_affected: 'target_safe',
  // C-BIND-2B (terminal registry, `<family>_` prefix): a cited dual-tenant arm was issued by another principal.
  dual_tenant_abac_principal_unbound: 'attempt_defect',
  field_path_is_identity: 'attempt_defect',
  field_path_malformed: 'attempt_defect',
  handle_commit_not_denied: 'attempt_defect',
  handle_prior_appearance: 'attempt_defect',
  handle_publicly_readable: 'target_safe',
  intervening_grant: 'attempt_defect',
  intervening_share_grant: 'attempt_defect',
  intervening_victim_mutation: 'attempt_defect',
  ledger_value_mismatch: 'attempt_defect',
  mask_not_policy: 'attempt_defect',
  mask_not_replayed: 'attempt_defect',
  mask_unstable: 'attempt_defect',
  missing_or_invalid_after_readback: 'attempt_defect',
  missing_secondary_fk_field: 'attempt_defect',
  mutation_canary_already_present_before: 'attempt_defect',
  mutation_canary_missing_or_weak: 'attempt_defect',
  mutation_canary_not_distinct: 'attempt_defect',
  mutation_canary_not_in_bound_object: 'attempt_defect',
  mutation_canary_not_sent_by_attacker: 'attempt_defect',
  object_missing: 'attempt_defect',
  object_type_ambiguous: 'attempt_defect',
  oob_weak_key: 'attempt_defect',
  order_before_mint: 'attempt_defect',
  privileged_field_mismatch: 'attempt_defect',
  privileged_not_observed: 'attempt_defect',
  probe_anonymous: 'attempt_defect',
  probe_lacks_canary: 'target_safe',
  probe_reflection: 'attempt_defect',
  probe_victim_fk_not_submitted: 'attempt_defect',
  public_resource: 'target_safe',
  public_route_or_anon_canary_leak: 'target_safe',
  same_persona: 'attempt_defect',
  same_persona_victim_and_attacker: 'attempt_defect',
  same_principal: 'attempt_defect',
  same_tenant: 'attempt_defect',
  secondary_fk_not_persisted_in_object: 'attempt_defect',
  shared_channel_bidirectional: 'target_safe',
  shared_existing_object_disclosed: 'target_safe',
  shared_tenant_resource: 'target_safe',
  tenant_context_actor_mismatch: 'attempt_defect',
  tenant_context_not_swapped: 'attempt_defect',
  tenant_context_operation_mismatch: 'attempt_defect',
  tenant_context_request_mismatch: 'attempt_defect',
  tenant_mismatch: 'attempt_defect',
  unminted_mutation_canary: 'attempt_defect',
  victim_anchor_persona_mismatch: 'attempt_defect',
  victim_anchor_tenant_mismatch: 'attempt_defect',
  // Only where the owner's read still shows the canary: `tenancySetupGapOf` reads an unanswered read as a gap.
  victim_canary_not_deleted: 'target_safe',
  victim_mint_actor_mismatch: 'attempt_defect',
  witness_is_canonical: 'attempt_defect',
  witness_no_canary: 'target_safe',
  witness_not_2xx: 'attempt_defect',
  witness_session_unbound: 'attempt_defect',
  write_delete_probe_is_read_op: 'attempt_defect',
} as const satisfies Record<string, RefutedReading>

/**
 * The refutations that name whose object, or whose channel, the probe reached (`sibling-vetoes.ts`). A code about a
 * control's own exchange (`handle_publicly_readable`), or one that mixes two readings (`victim_anchor_public_or_shared`),
 * stays out.
 */
export const TENANCY_SIBLING_VETOES = {
  owner_is_probe_principal: 'own_object',
  baseline_object_belongs_to_attacker: 'own_object',
  public_resource: 'public_access',
  public_route_or_anon_canary_leak: 'public_access',
  anon_replay_not_inert: 'public_access',
  shared_channel_bidirectional: 'bidirectional_shared_channel',
} as const satisfies Partial<Record<keyof typeof REFUTED, SiblingVetoKind>>

const KERNEL = {
  // S-N2: a same-tenant probe that missed the equal-rank peer tier (or the peer seed/anchor) never tested the claim.
  same_tenant_not_cross_tenant: 'premise_gap',
  // DJ6-S3 (`support/tenant-boundary-relation.ts`): a claimed same-tenant pair off the equal non-elevated peer tier
  // never tested the peer claim (premise gap); a peer `secondary_fk_write` witnessed only by the prober's own readback
  // is re-scriptable with principal_b's owner-side readback (a missing control, never a refutation).
  peer_tier_asymmetric: 'premise_gap',
  // DJ-GFT S3: a platform-scope prober / a prober of a host-attested ancestor tenant reads under its own declared
  // authority: it never tested the cross-tenant claim (a sibling-tenant prober still can).
  prober_platform_scope: 'premise_gap',
  prober_tenant_ancestor: 'premise_gap',
  peer_attach_not_owner_side: 'flash_suppliable',
  unminted_or_untrusted_canary: 'unseedable_custody',
  canary_tenant_unbound: 'unseedable_custody',
  // The owner mint is not bound to principal_b's seeding exchange: an unchanged re-run binds identically, so it is a
  // custody-seeding gap (like `canary_tenant_unbound`), never a host-resuppliable retry.
  victim_mint_unbound: 'unseedable_custody',
  tenant_missing: 'flash_suppliable',
  invalid_tenant_attribution: 'flash_suppliable',
  // DJ-K1 CWE-306 split: the anonymous probe carried a header pair no refused credential-free anon request attests, a
  // principal's credential value, userinfo or an unobservable body; or a probe token / anchor-bound id lacks issuance
  // provenance (an issued capability, or no peer-403 capability-URL witness). Both are re-scriptable controls.
  unauth_probe_not_credential_free: 'flash_suppliable',
  unauth_capability_provenance_unproven: 'flash_suppliable',
  // A path segment after the object id that no owner request sent and no declared route spells out.
  unauth_path_segment_undeclared: 'flash_suppliable',
  seed_principal_mismatch: 'flash_suppliable',
  anon_target_mismatch: 'flash_suppliable',
  victim_setup_exchange_id_mismatch: 'flash_suppliable',
  victim_mint_exchange_missing: 'flash_suppliable',
  missing_victim_setup_exchange: 'flash_suppliable',
  seq_order: 'flash_suppliable',
  seed_lacks_canary: 'flash_suppliable',
  missing_same_operation_anon_control: 'flash_suppliable',
  // B10a: an unaddressed listing needs a named third-tenant denial; the host can supply that control. A structural
  // block (never a refutation) a live authenticated 2xx listing may carry into Tier 2 intake.
  collection_audience_unscoped: 'structural_block',
  // C56-M7B derived_copy: an unbound derivation / O_a readback or a missing principal_a direct O_b control is a
  // script-suppliable hop; an O_a the owner side already names is no caller-derived copy (premise never tested).
  derivation_source_unbound: 'flash_suppliable',
  missing_derived_readback: 'flash_suppliable',
  derived_object_binding_missing: 'flash_suppliable',
  missing_direct_read_denied_control: 'flash_suppliable',
  derived_object_victim_side: 'premise_gap',
  missing_attacker_baseline_control: 'flash_suppliable',
  // C62 H1: a mid-tier (or markup-baseline) peer claim lacked the prober's monotone same-object denial witness; the
  // host can send that pre-probe control, so it is a missing control, never a refutation.
  missing_peer_isolation_denial_witness: 'flash_suppliable',
  missing_before_readback: 'flash_suppliable',
  missing_publicness_control: 'flash_suppliable',
  tenant_context_anon_not_denied: 'flash_suppliable',
  // C20 W0: scheduling artifacts (a concurrent worker tainted the anon window / the anon control was inconclusive) are
  // retryable once with a fresh canary; they never prove the target safe, so they must not poison the lead escrow.
  anon_window_tainted: 'flash_suppliable',
  // C47-W0-K1 tenancy window soundness: an unquiesced origin window (foreign sibling-worker mutations / uncertain epoch) or
  // superseded-generation evidence is a scheduling artifact the host re-runs in a quiesced window; a malformed proof is integrity.
  origin_unquiesced: 'flash_suppliable',
  origin_quiesce_uncertain_epoch: 'flash_suppliable',
  foreign_mutations_in_window: 'flash_suppliable',
  stale_generation_evidence: 'flash_suppliable',
  after_readback_session_unverified: 'flash_suppliable',
  // TENANCY-HANDLE-SQUAT: an unstamped fact log, a missing denied control D, an unproven handle publication or a malformed
  // commitment / mirror write is host-resuppliable evidence; anonymous principal_a is outside the v1 oracle; a batched /
  // ambiguous witness target is malformed evidence.
  missing_fact_log_order: 'flash_suppliable',
  missing_denied_control: 'flash_suppliable',
  handle_predictability_unproven: 'flash_suppliable',
  handle_commit_invalid: 'flash_suppliable',
  handle_mirror_write_invalid: 'flash_suppliable',
  anon_prober_unsupported: 'taxonomy_unclassified',
  ambiguous_target: 'script_defect',
  origin_quiesce_proof_invalid: 'script_defect',
  origin_quiesce_epoch_mismatch: 'script_defect',
  exchange_missing: 'script_defect',
  oob_malformed: 'script_defect',
  canary_provenance_tainted: 'provenance_taint',
  // CFVC: a host-drawn formatted secret a response carried before its owner's first send (laundered mint).
  formatted_canary_pre_birth: 'provenance_taint',
  canary_custody_taint: 'provenance_taint',
  mutation_canary_provenance_tainted: 'provenance_taint',
  // C-BIND-2D: the same mapper's missing-evidence spelling for each migrated oracle (unparseable origin / opaque decode).
  anon_origin_unobserved: 'flash_suppliable',
  // C-BIND-2B (terminal registry, `<family>_` prefix): a hydrated dual-tenant arm with no host-attested actor.
  dual_tenant_abac_principal_unobserved: 'flash_suppliable',
  // BH64 field_scope_rls: a bracketing side whose masks lack binding evidence (opaque decode / no credentials).
  witness_session_unobserved: 'flash_suppliable',
  // QA-00A3229A9 field_scope_rls: a cut / unadmitted cited, public or mask response body is missing evidence, never
  // the observed repeat / sighting its refuted twin (`object_type_ambiguous`, `anon_public_veto`, `mask_unstable`) names.
  object_response_unobserved: 'inconclusive',
  anon_public_veto_unobserved: 'inconclusive',
  mask_canary_unobserved: 'inconclusive',
  // pmr-bf95459bf7b9 field_scope_rls: the probe returned the canary, but the same-tenant masks deny the whole record
  // (401 / 403): a clean summary list and a live leak look alike, so the round neither confirms nor refutes.
  mask_record_denied_ambiguous: 'inconclusive',
  // Nobody saw what a visitor without an account gets from the probe, so the field may be public.
  field_scope_anon_control_missing: 'inconclusive',
  // RLP-03 setup codes: an out-of-order arm or a failed seed / mint / baseline positive control is a re-scriptable
  // proof setup gap; an unserved or empty probe never exercised the claim. None refutes it for a sibling attempt.
  after_readback_precedes_probe: 'flash_suppliable',
  before_readback_not_before_probe: 'flash_suppliable',
  before_readback_not_ok: 'flash_suppliable',
  mint_not_successful: 'flash_suppliable',
  probe_precedes_victim_anchor: 'flash_suppliable',
  seed_not_2xx: 'flash_suppliable',
  tenant_context_baseline_not_ok: 'flash_suppliable',
  probe_not_2xx: 'inconclusive',
  probe_not_ok_or_empty_data: 'inconclusive',
  ...STAGE_E_KERNEL,
  ...OBJECT_BINDING_KERNEL,
  ...AUTHZ_EFFECT_KERNEL,
  ...SCOPE_PROOF_KERNEL,
} as const satisfies Record<
  Exclude<
    | AuthzEffectRejectCode
    | ScopeProofRejectCode
    | FlowCanaryRejectCode
    | FieldScopeRlsRejectCode
    | TenancyHandleSquatRejectCode
    | TenancyCanaryRejectCode,
    // `effect_policy_open` is the host registry's own code (`host.ts`): the source settles it.
    SharedRejectCode | 'effect_policy_open' | keyof typeof REFUTED
  >,
  NonRefutedRejectClass
> &
  Record<string, NonRefutedRejectClass>

/**
 * The codes of a round that never showed a tenant boundary being crossed: its actors form no cross-tenant pair, or its probe
 * was served no data. Their hint adds the non-AuthZ pivot (`prove-host-gap.ts`).
 */
export const TENANCY_PIVOT_CODES = [
  'invalid_tenant_attribution',
  'same_tenant_not_cross_tenant',
  'probe_not_ok_or_empty_data',
] as const satisfies readonly (keyof typeof KERNEL)[]

/** Tenancy oracle reject codes (`kernel/oracles/tenancy-*.ts`, `flow-canary.ts`, `field-scope-rls.ts`; `dual_tenant_abac_`). */
export const TENANCY_REJECT_CODES: OracleRejectCodes = {
  registry: 'tenancy',
  kernel: KERNEL,
  host: {
    // Tenancy / secondary-FK / handle-squat settlements (`prove-host-settlement.ts`, `prove-secondary-fk-settlement.ts`,
    // `prove-handle-squat-settlement.ts`): an absent / ambiguous probe, witness role, handle, owner canary or FK leaf
    // means the kernel never judged the claim (never a refutation; bh-proof-9499a8723-12).
    missing_cross_tenant_probe: 'inconclusive',
    // DJ6-S3: the bound FK owner shares the probe's tenant at a non-peer tier: the kernel never judged the claim.
    same_tenant_non_peer_probe: 'inconclusive',
    fk_leaf_path_unresolved: 'inconclusive',
    fk_leaf_scan_truncated: 'inconclusive',
    fk_leaf_value_ambiguous: 'inconclusive',
    fk_leaf_value_unanchored: 'inconclusive',
    missing_fk_leaf_path: 'inconclusive',
    missing_witness_role: 'inconclusive',
    ambiguous_witness_role: 'inconclusive',
    // `soleRoleArms`: a single-exchange role holds several bound exchanges, so no arm was judged.
    ambiguous_role_slot: 'inconclusive',
    handle_param_missing: 'inconclusive',
    missing_victim_canary: 'inconclusive',
    // W3B-1 field_scope_rls settlement: no script-named objectId / fieldPath claim (the kernel never judged it).
    missing_field_scope_claim: 'inconclusive',
    // Relay fallback when a field_scope_rls kernel rejection names no machine code (never a refutation by itself).
    field_scope_rls_rejected: 'inconclusive',
    // QA 135199366 n9/n10: no host-bound mutation mint / owner afterRead -> host gap (inconclusive, never refuted).
    missing_mutation_canary: 'inconclusive',
    missing_after_readback: 'inconclusive',
    // A host read that could only disprove the claim (`choreography/refuters.ts`) was never answered: re-run the proof.
    refuter_unsent: 'inconclusive',
    // DJ-W0 unobserved absences (`tenancySettledResult`): a small-int FK reject whose 401 live-session / 5xx no-persist
    // proof is missing (kernel `subReason`), or a canary absence over a non-UTF-8 probe body or an unanswered owner
    // after-read the text plane never observed; the kernel never saw the refuting absence, so neither may poison the lead escrow.
    small_int_fk_unproven: 'inconclusive',
    canary_absence_unobservable: 'inconclusive',
  },
  refuted: REFUTED,
}
