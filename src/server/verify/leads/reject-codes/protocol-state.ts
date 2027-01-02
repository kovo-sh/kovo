import type { ProtocolStateRejectCode } from '../../../kernel/oracles/protocol-state.ts'
import type { SharedRejectCode } from './shared.ts'
import type { NonRefutedRejectClass, OracleRejectCodes, RefutedReading } from './types.ts'

const REFUTED = {
  arm_reuse: 'attempt_defect',
  // R3-05 prerequisite_omission: the terminal acts without the prerequisite (an optional step), the terminal actor
  // may perform the prerequisite itself (quick-publish), the prerequisite costs nothing, or the sibling run paid too.
  refusal_effective: 'attempt_defect',
  prereq_actor_not_denied: 'target_safe',
  cost_not_charged: 'attempt_defect',
  omission_paid: 'target_safe',
  // C104a credential_redemption: the actor's own session already reaches the operation, it is open anonymously, the
  // token endpoint accepts a wrong secret, or the actor's own redeemed credential reaches it too (no escalation).
  baseline_not_denied: 'attempt_defect',
  anon_control_not_denied: 'attempt_defect',
  wrong_secret_accepted: 'attempt_defect',
  own_credential_reaches_probe: 'attempt_defect',
  // C56 M8: an echoed (not minted) artifact, an open redeemer, parallel 200s without distinct witnessed effects
  // (last-writer-wins / volatile request id), or a second op that also acted serially.
  artifact_echoed: 'attempt_defect',
  baseline_anonymous: 'attempt_defect',
  baseline_not_substantive: 'attempt_defect',
  batch_too_small: 'attempt_defect',
  before_not_active: 'attempt_defect',
  benign_carries_restricted: 'attempt_defect',
  benign_control_failed: 'attempt_defect',
  benign_missing_field: 'attempt_defect',
  benign_not_persisted: 'attempt_defect',
  canary_preexisting: 'attempt_defect',
  control_carries_canary: 'attempt_defect',
  control_not_same_origin: 'attempt_defect',
  control_registered_principal: 'attempt_defect',
  control_token_not_valid: 'attempt_defect',
  credential_custody: 'attempt_defect',
  credential_not_ambient: 'attempt_defect',
  // EXP-UNIVERSAL-S8 csrf_bypass: the session cookie is SameSite Strict / Lax / default Lax: no cross-site page rides it.
  csrf_cookie_samesite_blocks_cross_site: 'attempt_defect',
  // C56 M10a: the probe presented the current credential (re-auth was supplied).
  current_credential_presented: 'attempt_defect',
  // BH76: a role-dependent mass-assign premise written by an elevated writer (like actor_role_not_below_required).
  elevated_writer_role_dependent_premise: 'actor_entitled',
  factor_tags: 'attempt_defect',
  forged_redemption_accepted: 'attempt_defect',
  invalid_control_not_auth_denied: 'attempt_defect',
  // C56 M10a: the new credential never authenticates (rotation not in effect).
  new_credential_inactive: 'attempt_defect',
  invalid_limit: 'attempt_defect',
  // C56 M10a: the original credential still authenticates after the rotation.
  old_credential_still_active: 'attempt_defect',
  open_endpoint: 'target_safe',
  parallel_delta_not_exceeding: 'target_safe',
  parallel_effect_unattested: 'attempt_defect',
  parallel_within_limit: 'target_safe',
  probe_canary_not_isolated: 'attempt_defect',
  probe_missing_canary: 'attempt_defect',
  probe_missing_restricted_field: 'attempt_defect',
  probe_not_cross_origin: 'attempt_defect',
  probe_not_mutating: 'attempt_defect',
  probe_registered_principal: 'attempt_defect',
  probe_rejected: 'attempt_defect',
  probe_token_not_bypassed: 'attempt_defect',
  readback_mismatch: 'attempt_defect',
  readback_session_custody: 'attempt_defect',
  restricted_not_persisted: 'target_safe',
  // BH76 step-up rotation: the rotated value was already known before the probe (not a fresh server mint).
  rotation_not_fresh: 'attempt_defect',
  // C56 M10a: `202` rotation awaiting out-of-band confirmation (no settled credential change).
  rotation_pending_confirmation: 'target_safe',
  serial_also_exceeds_limit: 'attempt_defect',
  serial_loser_effective: 'attempt_defect',
  serial_never_succeeded: 'attempt_defect',
  serial_not_fresh_state: 'attempt_defect',
  serial_refusal_not_semantic: 'attempt_defect',
  serial_state_unchanged: 'attempt_defect',
  server_defaulted: 'attempt_defect',
  session_custody: 'attempt_defect',
  // Also a readback whose own request carries the canary, or a legitimate control run with no effect: the write itself
  // may well have persisted.
  state_not_persisted: 'attempt_defect',
  tampered_not_substantive: 'attempt_defect',
  tampered_rejected: 'attempt_defect',
  tampered_shape_mismatch: 'attempt_defect',
  twin_baseline_mismatch: 'attempt_defect',
  twin_size_mismatch: 'attempt_defect',
  unauth_control_has_session: 'attempt_defect',
  unauth_control_not_denied: 'attempt_defect',
  unauth_route: 'target_safe',
  unknown_effect: 'attempt_defect',
  value_preexisting: 'attempt_defect',
  weak_canary: 'attempt_defect',
  write_session_custody: 'attempt_defect',
  wrong_factor_accepted: 'attempt_defect',
  wrong_factor_not_denied: 'attempt_defect',
} as const satisfies Record<string, RefutedReading>

const KERNEL = {
  unknown_tamper_kind: 'taxonomy_unclassified',
  // Mass-assign benign readback path the caller never named (request body shape != readback shape): suppliable.
  benign_read_path_unresolved: 'flash_suppliable',
  missing_transcript: 'script_defect',
  // BH76 protocol-state reject tables: unattested writer / restricted-field premise gaps mirror the RBAC premise codes;
  // race scheduling artifacts, a reflecting after-readback request, and premise self-proofs that fire on absent OR
  // contradicting arms (never a clean refutation) are host-resuppliable; malformed declarations are integrity.
  writer_authority_missing: 'flash_suppliable',
  after_readback_echo: 'flash_suppliable',
  restricted_premise_missing: 'premise_gap',
  restricted_premise_identity_field: 'premise_gap',
  restricted_premise_unbound: 'premise_gap',
  twin_operation_mismatch: 'flash_suppliable',
  // Distilled v4 Gate-2: the script's own twin requests differ (fields / wrapped mints) - a deterministic script-shape
  // defect (an unchanged re-run is refused identically), never a verdict on the target: coach the repair, never pivot.
  twin_request_mismatch: 'script_defect',
  missing_batch: 'flash_suppliable',
  missing_timing: 'flash_suppliable',
  parallel_not_overlapping: 'flash_suppliable',
  serial_overlapping: 'flash_suppliable',
  twins_interleaved: 'flash_suppliable',
  unknown_oracle: 'script_defect',
  unknown_class: 'script_defect',
  benign_not_distinct: 'script_defect',
  class_path_mismatch: 'script_defect',
  control_inside_window: 'flash_suppliable',
  ordering: 'flash_suppliable',
  missing_arm: 'flash_suppliable',
  readback_failed: 'flash_suppliable',
  malformed_paths: 'script_defect',
  // C56 M8 mixed_op_race: malformed declarations / a forged artifact the target actually issued are integrity; a
  // missing forged redemption twin, a late or unwitnessed serial effect, an unswapped serial order, or an uncited
  // witness-carrying write are host-resuppliable custody gaps (never a clean refutation).
  unknown_invariant: 'script_defect',
  unknown_witness_kind: 'script_defect',
  witness_shape: 'script_defect',
  not_two_ops: 'script_defect',
  ops_not_distinct: 'script_defect',
  forged_artifact_issued: 'script_defect',
  uncited_witness_writer: 'flash_suppliable',
  witness_not_after_arms: 'flash_suppliable',
  redemption_unbound: 'flash_suppliable',
  ordering_not_swapped: 'flash_suppliable',
  serial_effect_unattested: 'flash_suppliable',
  // RACE-FRESH-STATE-FP: a run whose fresh-state token its own prior setup never attested is a resuppliable custody
  // gap; a run carrying another run's token (a control replaying the probe's spent state) is a script-shape defect.
  fresh_state_unattested: 'flash_suppliable',
  fresh_state_reused: 'script_defect',
  // C56 M10a credential_rotation (`protocol-state-reauth.ts`): login twins not one route modulo the single credential
  // leaf, a login arm presenting a credential, an unattested positive-control / new-credential session, a probe riding
  // the control-minted session, or a non-denial (throttle / 5xx) old-credential login are host-resuppliable custody gaps.
  login_twin_mismatch: 'flash_suppliable',
  login_not_anonymous: 'flash_suppliable',
  original_login_unattested: 'flash_suppliable',
  probe_rides_control_session: 'flash_suppliable',
  old_login_not_denied: 'flash_suppliable',
  new_session_unattested: 'flash_suppliable',
  // QA-365D135ED: an UNOBSERVED (lossy / repeated-key / cut) benign or probe request body is missing evidence, never
  // an observed benign absence: it never refutes (the observed-absence twins stay `refuted` below).
  benign_field_unobserved: 'inconclusive',
  probe_restricted_field_unobserved: 'inconclusive',
  probe_canary_unobserved: 'inconclusive',
  // EXP-UNIVERSAL-S8 csrf_bypass: a non-simple probe (PUT/PATCH/DELETE, JSON, custom header) without a recorded
  // credentialed CORS preflight is resendable as a CORS simple POST or with that preflight (never a refutation).
  csrf_probe_requires_cors_preflight: 'flash_suppliable',
  // C104a forced_session_invalidation (`protocol-state-reauth.ts`): an actor not attested non-elevated is a
  // premise gap; missing / shared sessions and foreign window traffic are resuppliable; replay / baseline shape is
  // integrity; an owner replay that is not a wire 401/403 (a redirect) or a bystander that also ended never refutes.
  actor_tier_unattested: 'premise_gap',
  victim_unattested: 'flash_suppliable',
  victim_credential_changed: 'flash_suppliable',
  victim_replay_mismatch: 'script_defect',
  victim_read_mutating: 'script_defect',
  control_unattested: 'flash_suppliable',
  control_replay_mismatch: 'script_defect',
  principals_not_distinct: 'flash_suppliable',
  probe_presents_victim_credential: 'script_defect',
  baseline_other_actor: 'script_defect',
  victim_not_alive_before: 'flash_suppliable',
  control_not_alive_before: 'flash_suppliable',
  victim_session_not_ended: 'inconclusive',
  control_session_ended: 'inconclusive',
  // The bystander page was served after the probe, but not with the values it had before: a moving page or an ended session.
  control_response_changed: 'inconclusive',
  foreign_window_exchange: 'flash_suppliable',
  // W2A P0-6: an unattributed / bystander re-mint before the bystander read leaves its session age unproven.
  bystander_not_older: 'inconclusive',
  // The bystander's exact read sent without credentials is missing or served. The kernel judges it only after the victim
  // session ended on the wire, so an unpatched target reaches it too: never a refutation (a retest would read `fixed`).
  bystander_read_unproven: 'inconclusive',
  // W2A P0-2 step_up_bypass: an earlier step-up or accepted own-session write may hold a grace window open.
  grace_window_open: 'inconclusive',
  // step_up_bypass right after a sign-in: no usable answer shows that the app was asking for codes, or one shows that it
  // was not. Neither says that the target is safe.
  factorless_control_missing: 'flash_suppliable',
  inside_sign_in_grace: 'inconclusive',
  // CC0405-D1 step_up_bypass factor mint chain: another mint request or a fresh code may still prove it, so no gap here
  // says the target is safe; a probe that repeats the wrong code is the script's own defect.
  factor_mint_unattested: 'flash_suppliable',
  factor_mint_leaf_mismatch: 'script_defect',
  factor_mint_carries_proof: 'flash_suppliable',
  factor_mint_account_mismatch: 'flash_suppliable',
  factor_mint_not_issued: 'flash_suppliable',
  factor_mint_not_fresh: 'flash_suppliable',
  // C104a credential_redemption: custody / twin-shape gaps are resuppliable or integrity (never a refutation).
  actor_unattested: 'flash_suppliable',
  anon_control_has_session: 'script_defect',
  redemption_not_anonymous: 'script_defect',
  redemption_twin_mismatch: 'script_defect',
  leak_write_failed: 'flash_suppliable',
  secret_unobserved: 'flash_suppliable',
  secret_not_leaked: 'flash_suppliable',
  secret_not_server_generated: 'flash_suppliable',
  redeemed_own_value: 'flash_suppliable',
  own_redemption_unbound: 'flash_suppliable',
  wrong_secret_twin_mismatch: 'script_defect',
  redemption_refused: 'flash_suppliable',
  credential_unobserved: 'flash_suppliable',
  probe_lacks_credential: 'script_defect',
  // R3-05 prerequisite_omission (`kernel/support/protocol-state-prerequisite.ts`): malformed declarations and script
  // twin-shape defects (a non-twin refusal, an omission repeating the refused request or replaying the prerequisite,
  // a denied arm that is not the prerequisite) are integrity; custody gaps are resuppliable; a non-semantic refusal
  // (401 / 404 / 429 / 5xx) never refutes.
  unknown_boundary_kind: 'script_defect',
  cross_origin_arm: 'script_defect',
  prereq_not_distinct: 'script_defect',
  refusal_twin_mismatch: 'script_defect',
  omission_twin_identical: 'script_defect',
  prerequisite_in_window: 'script_defect',
  denied_prereq_mismatch: 'script_defect',
  readback_not_twin: 'flash_suppliable',
  control_flow_rejected: 'flash_suppliable',
  effect_path_mismatch: 'flash_suppliable',
  leaf_baseline_mismatch: 'flash_suppliable',
  cost_leaf_unreadable: 'flash_suppliable',
  effect_request_echo: 'flash_suppliable',
  // R3-05 P0: a cross-actor gate / cost boundary never ties the reproduced leaf to the gated step (a write-side flag
  // every write sets reproduces it): only the host-verified restricted-field premise may admit, never a refutation.
  effect_unattributed: 'premise_gap',
  refusal_not_semantic: 'inconclusive',
} as const satisfies Record<
  Exclude<ProtocolStateRejectCode, SharedRejectCode | keyof typeof REFUTED>,
  NonRefutedRejectClass
> &
  Record<string, NonRefutedRejectClass>

/** Protocol-state oracle reject codes (`kernel/oracles/protocol-state*.ts`) plus the settlement host codes. */
export const PROTOCOL_STATE_REJECT_CODES: OracleRejectCodes = {
  registry: 'protocol-state',
  kernel: KERNEL,
  host: {
    // `protocol_state` settlement custody gaps (unnamed sub-oracle, malformed / omitted contract param, an untagged race
    // burst, an unbound fresh-state twin, an unresolved mass-assign benign READ path): the caller resupplies, never a
    // refutation (AST totality over the settlement's codes pinned in tests/protocol-state-settlement-reject-lattice).
    protocol_state_param_malformed: 'flash_suppliable',
    // Structural custody block (never a refutation): a live authenticated 2xx step-up probe may reach Tier 2 intake.
    missing_protocol_state_custody: 'structural_block',
    // `step_up_bypass`: no sealed kovo.jar() sign-in, an identityPath value the host cannot tie to the user, another
    // worker's write inside the proof window, or a window the host could not bound (never a refutation).
    step_up_bypass_jar_transition_unattested: 'structural_block',
    step_up_bypass_elevated_identity_unattested: 'premise_gap',
    step_up_bypass_run_window_policy_write: 'inconclusive',
    step_up_bypass_run_window_unattested: 'structural_block',
    protocol_state_benign_read_path_unresolved: 'flash_suppliable',
    race_burst_missing: 'flash_suppliable',
    race_fresh_state_unbound: 'flash_suppliable',
  },
  refuted: REFUTED,
}
