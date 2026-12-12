/**
 * C19 W0: closed, fail-closed reject lattice. Maps every confirmation-kernel reject code (and the host glue / safety
 * stage codes) to exactly ONE `LeadRejectClass`. Unknown codes ALWAYS fall to `'refuted'`, so a new kernel code can
 * never silently become a lead. Pure, synchronous, no I/O.
 *
 * Classes:
 *   - `refuted`               kernel saw contradicting evidence / safe behaviour (data table `refuted-reject-codes.ts`)
 *   - `integrity`             evidence integrity / provenance / malformed input failed (never a lead)
 *   - `glue`                  host glue / preflight stage, not a kernel verdict (never a lead)
 *   - `flash_suppliable`      the host can rebind or supply the missing control itself (retry, not a lead)
 *   - `premise_gap`           only the verified role premise was missing (counterfactual + witness may admit)
 *   - `unseedable_custody`    victim custody could not be seeded host-side (custody witness may admit)
 *   - `safety_blocked_destructive` host safety gate held the probe (live sibling witness may admit)
 *   - `taxonomy_unclassified` no oracle covers the attempt's class (witness may admit)
 */
import type { LeadRejectClass } from '../../../lead.ts'
import type { ProtocolStateOracleId } from '../../kernel/oracles/protocol-state-helpers.ts'
import { REFUTED_KERNEL_REJECT_CODES } from './refuted-reject-codes.ts'

type C = LeadRejectClass
const P: C = 'premise_gap'
const U: C = 'unseedable_custody'
const T: C = 'taxonomy_unclassified'
const F: C = 'flash_suppliable'
const I: C = 'integrity'
const G: C = 'glue'
const S: C = 'safety_blocked_destructive'

/** Non-refuted kernel reject codes (oracle literals) -> class. */
const KERNEL_CODE_CLASS: Readonly<Record<string, C>> = Object.freeze({
  missing_role_restriction_premise: P,
  unverified_role_restriction_premise: P,
  premise_operation_mismatch: P,
  cross_tenant_denial_not_role_premise: P,
  // A malformed role-premise CITATION (bad whitebox guard / schema annotation / effect field, unknown kind) says nothing
  // about the security claim: it is the same gap as a missing premise and must never poison a pending premise_gap key.
  invalid_whitebox_guard_premise: P,
  invalid_schema_role_premise: P,
  invalid_role_defining_mutation_premise: P,
  invalid_dynamic_sibling_scope: P,
  invalid_causal_escalation_mode: P,
  unknown_premise_kind: P,
  // S-N2: a same-tenant probe that missed the equal-rank peer tier (or the peer seed/anchor) never tested the claim.
  same_tenant_not_cross_tenant: P,
  canary_unminted: U,
  unminted_or_untrusted_canary: U,
  canary_mint_unbound: U,
  canary_tenant_unbound: U,
  canary_not_victim_attributed: U,
  victim_object_binding_missing: U,
  victim_anchor_unverified: U,
  oob_unsupported_class: T,
  xss_unsupported_class: T,
  timing_dose_mechanism_unknown: T,
  // S-N2: a custody / follow-up step sent by a non-attacker persona is outside the oracle's actor model, not a refutation.
  actor_not_attacker: T,
  unknown_tamper_kind: T,
  tenant_missing: F,
  invalid_tenant_attribution: F,
  invalid_actor_attribution: F,
  clean_control_not_principal_bound: F,
  missing_target_tenant_binding: F,
  seed_principal_mismatch: F,
  anon_target_mismatch: F,
  victim_setup_exchange_id_mismatch: F,
  victim_mint_unbound: F,
  victim_mint_exchange_missing: F,
  missing_victim_setup_exchange: F,
  seq_order: F,
  // query_differential: the host re-sends nested (ABBA) rounds with freshly minted operands itself.
  arms_not_nested: F,
  same_request_repeats: F,
  seed_lacks_canary: F,
  missing_privileged_control: F,
  // A mis-ordered / malformed SCRIPT-authored privilegedControl is refused identically on every unchanged re-run (the
  // host cannot reorder it): a malformed-input hard drop whose next move names the required role order (never a retry).
  invalid_privileged_control: I,
  privileged_control_not_before_readback: I,
  // C26-W2: a malformed disposable-twin DELETE control is host-resuppliable (re-mint a distinct same-template twin).
  disposable_twin_operation_mismatch: F,
  disposable_twin_entity_collision: F,
  disposable_twin_unattested: F,
  missing_anon_denied_control: F,
  missing_same_object_anon_control: F,
  missing_same_operation_anon_control: F,
  missing_same_operation_denied_control: F,
  // B10a: an unaddressed listing needs a named third-tenant denial; the host can supply that control.
  collection_audience_unscoped: F,
  missing_attacker_baseline_control: F,
  // The script sent no benign request carrying the dose arg's data value: a control it re-supplies on retry.
  missing_timing_dose_baseline: F,
  missing_before_readback: F,
  missing_publicness_control: F,
  missing_valid_control: F,
  missing_post_spoof_control: F,
  oob_missing_inert_control: F,
  xss_missing_clean_twin: F,
  missing_capability_unlock_pair: F,
  // Mass-assign benign readback path the caller never named (request body shape != readback shape): suppliable.
  benign_read_path_unresolved: F,
  missing_state_readback: F,
  pre_binding_control_missing: F,
  missing_spoof_followup: F,
  missing_persona: F,
  // C21 R3-05: an unbound shared-resource readback / absent victim-context anon replay is suppliable evidence.
  tenant_resource_readback_unbound: F,
  tenant_context_anon_not_denied: F,
  // C20 W0: scheduling artifacts (a concurrent worker tainted the anon window / the anon control was inconclusive) are
  // retryable once with a fresh canary; they never prove the target safe, so they must not poison the lead escrow.
  anon_window_tainted: F,
  anon_control_inconclusive: F,
  // C23 W0 conservation / temporal-revocation oracles: a missing twin / control, or a scheduling artifact (non-concurrent
  // burst, interleaved windows, unexcluded intervening writes), is retryable host-suppliable evidence, never a refutation.
  intervening_mutations_not_excluded: F,
  missing_serial_twin: F,
  missing_concurrent_burst: F,
  burst_not_concurrent: F,
  twin_windows_interleave: F,
  anon_control_invalid: F,
  // BH6-C23: a caller-labelled logout / token revocation without a host revocation witness or witnessed effect is suppliable.
  revocation_effect_unwitnessed: F,
  // C32-W0-K1 dynamic RBAC premises: missing/mis-ordered denial or post-denial alive witness is host-resuppliable.
  denial_witness_not_before_probe: F,
  denial_witness_session_unproven: F,
  sibling_witness_not_found: F,
  // C47-W0-K1 tenancy window soundness: an unquiesced origin window (foreign sibling-worker mutations / uncertain epoch) or
  // superseded-generation evidence is a scheduling artifact the host re-runs in a quiesced window; a malformed proof is integrity.
  origin_unquiesced: F,
  origin_quiesce_uncertain_epoch: F,
  foreign_mutations_in_window: F,
  stale_generation_evidence: F,
  after_readback_session_unverified: F,
  // A share/grant / victim-issued handle reached the attacker in the proof window: the proof SETUP was contaminated
  // (re-anchor on a never-shared resource), never a refutation of the target, so it must not poison the lead escrow.
  intervening_share_or_grant: F,
  // C59-W0-K2A self_role_grant: a principal granted in a prior run is a contaminated setup (fresh principal), and a
  // missing / mis-ordered superior control, anon gate, alive witness, quiesce proof or readback is host-resuppliable;
  // a broken transcript, absent named exchange or actorless denial is integrity. Object / public vetoes are refuted.
  prior_run_grant_veto: F,
  superior_control_unbound: F,
  anon_gate_unbound: F,
  self_identity_unanchored: F,
  alive_before_unbound: F,
  alive_after_unbound: F,
  origin_quiesce_unproven: F,
  readback_unbound: F,
  transcript_integrity: I,
  missing_exchange: I,
  principal_unbound: I,
  // C59-M2 resource_scoped_rbac: a missing / mis-ordered superior privileged control, anonymous denial, post-denial alive
  // read or an unquiesced window is host-resuppliable evidence (mirrors self_role_grant); probe vetoes are refuted.
  priv_control_unbound: F,
  anon_denial_unbound: F,
  member_alive_unbound: F,
  origin_not_quiesced: F,
  // TENANCY-HANDLE-SQUAT: an unstamped fact log, a missing denied control D, an unproven handle publication or a malformed
  // commitment / mirror write is host-resuppliable evidence; anonymous principal_a is outside the v1 oracle; a batched /
  // ambiguous witness target is malformed evidence.
  missing_fact_log_order: F,
  missing_denied_control: F,
  handle_predictability_unproven: F,
  handle_commit_invalid: F,
  handle_mirror_write_invalid: F,
  anon_prober_unsupported: T,
  ambiguous_target: I,
  origin_quiesce_proof_invalid: I,
  origin_quiesce_epoch_mismatch: I,
  graph_integrity: I,
  transcript_integrity_failed: I,
  missing_host_transcript: I,
  missing_transcript: I,
  missing_exchange_sequence: I,
  unverified_exchange: I,
  duplicate_exchange: I,
  duplicate_exchange_id: I,
  input_malformed: I,
  malformed_input: I,
  malformed_exchange: I,
  invalid_input: I,
  invalid_sequence: I,
  exchange_missing: I,
  input_over_cap: I,
  malformed_request_carrier: I,
  unknown: I,
  oob_bad_signature: I,
  oob_hmac_unverified: I,
  oob_replayed: I,
  oob_run_mismatch: I,
  oob_token_minted_after_send: I,
  oob_malformed: I,
  oob_malformed_input: I,
  oob_readback_unattested: I,
  oob_imds_unattested: I,
  oob_internal_unattested: I,
  // Host could not attest public-external / private-internal disjointness: the blind internal hit stays unproven.
  oob_internal_address_class_unattested: I,
  // A kernel-verified callback reached the broker but no K4 boundary tier (readback / IMDS) bound it: outbound
  // reachability is OBSERVED, only the boundary evidence is missing. Never a refutation (the lead stays unpoisoned).
  oob_external_blind_webhook_only: I,
  xss_malformed_input: I,
  xss_nonce_mismatch: I,
  xss_nonce_run_mismatch: I,
  timing_dose_malformed_input: I,
  timing_dose_sample_cap_exceeded: I,
  timing_dose_carrier_unbound: I,
  timing_dose_carrier_frame_drift: I,
  sca_malformed_input: I,
  signed_url_policy_malformed_input: I,
  xff_malformed_input: I,
  // BH100: absent baseline reset/Retry-After evidence; the host re-probes a limiter that reports it.
  xff_missing_reset_evidence: F,
  canary_provenance_tainted: I,
  canary_custody_taint: I,
  mutation_canary_provenance_tainted: I,
  readback_marker_provenance_tainted: I,
  lattice_input_oversized: I,
  anon_wire_provenance_missing: I,
  credential_provenance_missing: I,
  // anti_abuse_parity: no host auth custody bound is missing evidence, never a refutation. The oracle prefixes its
  // literal (`custody_unbound`) at runtime, so both spellings are classified (pmr-dd42401c1358).
  custody_unbound: I,
  anti_abuse_custody_unbound: I,
  // C-BIND-1 evidence binding (`evidenceBindingRejectSuffix`): an unobserved fact (opaque / sentinel operation decode)
  // is missing evidence the host re-supplies, like `missing_valid_control`, never a refutation (a retest stays
  // inconclusive). The decoded contradiction `anti_abuse_operation_unbound` is in the refuted table.
  anti_abuse_operation_unobserved: F,
  // C-BIND-2D: the same mapper's missing-evidence spelling for each migrated oracle (unparseable origin / opaque decode).
  anon_origin_unobserved: F,
  auth_state_machine_control_operation_unobserved: F,
  auth_state_machine_readback_operation_unobserved: F,
  control_operation_unobserved: F,
  xss_clean_twin_origin_unobserved: F,
  // C-BIND-2: an undecoded control / arm operation (codec sentinel, repeated JSON key) is missing evidence, never a
  // refutation (query_differential unprefixed; protocol-state oracles prefix their id: `prefixedKernelLiteral`).
  operation_unobserved: F,
  // C-BIND-2B (terminal registry, `<family>_` prefix): a hydrated dual-tenant arm with no host-attested actor.
  dual_tenant_abac_principal_unobserved: F,
  // BH64 field_scope_rls: a bracketing side whose masks lack binding evidence (opaque decode / no credentials).
  witness_session_unobserved: F,
  // C23 W0: malformed / mis-shaped conservation or temporal-revocation evidence (never a lead).
  missing_input: I,
  invalid_leaf_path: I,
  twin_size_out_of_bounds: I,
  read_surface_mismatch: I,
  twin_workload_mismatch: I,
  mutation_is_read_surface: I,
  unknown_temporal_revocation_mode: I,
  unknown_revocation_kind: I,
  non_monotonic_revocation_sequence: I,
  // BH6-C23: cross-persona conservation reads / a revocation event not bound to the replayed principal are mis-bound evidence.
  read_binding_mismatch: I,
  revocation_event_not_bound_to_principal: I,
  // C27-W1-K3 auth state machine: a malformed / unattested custody claim is integrity; a mis-ordered, unpaired or
  // window-tainted choreography is host-resuppliable (the host re-runs B < N < T < R under one attacker arm).
  principal_missing: I,
  flawed_parameter_missing: I,
  custody_step_missing: I,
  custody_step_aliased: I,
  readback_not_read: I,
  transition_missing_flawed_parameter: I,
  credential_swap_unattested: I,
  credential_cross_actor: I,
  // A readback request that differs from the baseline request is a deterministic SCRIPT shape defect: the kernel refuses
  // the same script identically on every re-run, so it is a malformed-input hard drop, never a host-resuppliable retry.
  readback_shape_mismatch: I,
  custody_out_of_order: F,
  control_after_readback: F,
  control_not_before_transition: F,
  control_transition_gap: F,
  control_not_paired: F,
  control_carries_flawed_parameter: F,
  foreign_activity_in_window: F,
  confounding_transition_in_window: F,
  // C27-W1-K2 file boundary: an unattested / weak / mislocated sentinel, unsealed snapshot or exchange, or an unrecorded
  // plane is integrity; arm-shape, chronology and dirty-sentinel-dir defects are host-resuppliable controls.
  unknown_mode: I,
  sentinel_unattested: I,
  sentinel_kind_mismatch: I,
  sentinel_short_or_malformed: I,
  sentinel_predictable: I,
  sentinel_location_invalid: I,
  sentinel_inside_web_root: I,
  snapshot_unattested: I,
  snapshot_run_mismatch: I,
  snapshot_dir_mismatch: I,
  exchange_unattested: I,
  sentinel_echoed_in_request: I,
  response_unrecorded: I,
  request_unrecorded: I,
  arm_method_mismatch: F,
  control_surface_mismatch: F,
  arm_principal_mismatch: F,
  chronology_mismatch: F,
  baseline_not_2xx: F,
  variant_identical_to_control: F,
  sentinel_dir_not_empty: F,
  nonce_in_control_request: F,
  // C54-K4-ZIP archive_entry_traversal: a truncated archive or an echoed client-built archive is integrity; an invalid
  // benign control or a self / non-distinct downloader is a host-resuppliable arm.
  archive_body_truncated: I,
  archive_uploaded_echo: I,
  archive_control_invalid_zip: F,
  archive_self_download: F,
  // BH76 protocol-state reject tables: unattested writer / restricted-field premise gaps mirror the RBAC premise codes;
  // race scheduling artifacts, a reflecting after-readback request, and premise self-proofs that fire on absent OR
  // contradicting arms (never a clean refutation) are host-resuppliable; malformed declarations are integrity.
  writer_authority_missing: F,
  after_readback_echo: F,
  capability_unlock_unproven: F,
  cross_tenant_unproven: F,
  restricted_premise_missing: P,
  restricted_premise_unbound: P,
  twin_operation_mismatch: F,
  missing_batch: F,
  missing_timing: F,
  parallel_not_overlapping: F,
  serial_overlapping: F,
  twins_interleaved: F,
  unknown_oracle: I,
  unknown_class: I,
  benign_not_distinct: I,
  class_path_mismatch: I,
  // BH76 review: never a refutation (a retest reads only a refutation as `fixed`). An uncited concurrent mutation in
  // the window (every emitter: protocol-state, tenancy canary / secondary-FK, capability readback) or a control run
  // between readbacks is a scheduling artifact; out-of-order arms are an ordering artifact; an absent / malformed arm
  // or a non-substantive readback is missing evidence; malformed field / state paths are a malformed declaration.
  intervening_mutation: F,
  control_inside_window: F,
  ordering: F,
  missing_arm: F,
  readback_failed: F,
  malformed_paths: I,
  // BH71 header_contract open_redirect: the round transcript is not host evidence holding both arms (never a lead);
  // a control on another object address, or a round holding any exchange besides the two arms, is re-sendable in a
  // fresh round (never evidence the target is safe).
  redirect_transcript_missing_arms: I,
  redirect_transcript_unwitnessed: I,
  redirect_control_object_mismatch: F,
  redirect_round_exchange_outside_arms: F,
  redirect_canary_scan_budget_exceeded: F,
  redirect_control_before_variant: F,
  // OPEN-REDIRECT-CSRF-POST-FP: an unsafe-method variant carrying an anti-forgery header or a session, or one no HTML
  // form can submit (non-POST, non-form body, custom header), is a self-redirect; resendable as a credential-free form POST.
  redirect_unsafe_method_csrf_protected: F,
  redirect_unsafe_method_not_form_deliverable: F,
})

/** Host (non-kernel) stage codes -> class; any `preflight_*` code is glue as well. Every key here and in
 * `KERNEL_CODE_CLASS` must have a live `src/` emitter (reverse totality pinned in tests/reject-lattice-live-emitters). */
const HOST_CODE_CLASS: Readonly<Record<string, C>> = Object.freeze({
  verify_backend_unavailable: G,
  selector_undecodable: G,
  // A terminal prove round settled with no bound host fact log: host wiring, never a kernel refutation.
  fact_log_unbound: G,
  // Prove-host settlement never reached a kernel verdict: the victim setup / canary plumbing broke (a non-2xx setup,
  // an untransmitted or mis-owned canary) or settlement transport failed. Host glue, never a refutation (no poison).
  setup_rejected_non2xx: G,
  victim_canary_handle_not_transmitted: G,
  victim_owner_not_tenant_attributed: G,
  victim_canary_not_owner_sent: G,
  formatted_victim_canary_read_only: G,
  missing_host_victim_canary: G,
  settlement_transport_error: G,
  // A window-sensitive round's exclusive origin quiesce lease stayed contested past the barrier's wait ceiling: the round
  // never ran (no unleased setup), a host scheduling artifact like throttling — never a refutation.
  quiesce_lease_contested: G,
  // OOB settlement: the host drain observed >= 1 broker callback on the round's canaries that the kernel probe carrier
  // never bound (or a kernel-confirmed callback the carrier re-drain lost). Unattributed evidence, never a refutation.
  oob_callback_unattributed: I,
  body_destructive_mutation: S,
  destructive_payload: S,
  // C20 W0: transient throttling is a host scheduling artifact, not a kernel refutation (never poisons escrow).
  throttled_429: G,
  throttled_503: G,
  tier3_approval_required: S,
  tier3_redirect_approval_required: S,
  // `protocol_state` settlement custody gaps (unnamed sub-oracle, malformed / omitted contract param, an untagged race
  // burst, an unbound fresh-state twin, an unresolved mass-assign benign READ path): the caller resupplies, never a
  // refutation (AST totality over the settlement's codes pinned in tests/protocol-state-settlement-reject-lattice).
  missing_protocol_state_oracle: F,
  protocol_state_param_malformed: F,
  missing_protocol_state_custody: F,
  protocol_state_benign_read_path_unresolved: F,
  race_burst_missing: F,
  race_fresh_state_unbound: F,
})

/**
 * C56 M4b: every `ProveSandboxApiMisuseError.reasonCode` the prove host can emit (`errorClass: 'script_error'`). The
 * host narrows a thrown code onto this union at its single emission seam (`prove-host.ts`), and the forward-totality
 * scan in tests/reject-lattice-misuse-totality pins every producer literal to it, so a misuse code can never fall
 * through to `'refuted'` (which would poison the lead escrow for a worker's own script defect).
 */
export type ProveSandboxMisuseCode =
  | 'sandbox_api_misuse'
  | 'adopt_unusable_response'
  | 'unknown_persona'
  | 'browser_origin_denied'
  | 'browser_persona_denied'
  | 'match_regex_failed'
  | 'sentinel_inside_web_root'
  | 'invalid_base64'
  | 'invalid_multipart'
  | 'request_body_too_large'
  | 'binary_body_requires_byte_transport'
  | 'browser_unavailable'
  | 'browser_scratch_unavailable'
  | 'fs_sentinel_unavailable'
  | 'fs_sentinel_read_only'

/**
 * Exhaustive misuse table: `script_error` (the worker's own call shape / scope / input defect: a malformed-input hard
 * drop, retried with a fixed script, never a refutation) vs `environment` (the host or lab lacks the capability: glue).
 */
const PROVE_SANDBOX_MISUSE_KIND = Object.freeze({
  sandbox_api_misuse: 'script_error',
  adopt_unusable_response: 'script_error',
  unknown_persona: 'script_error',
  browser_origin_denied: 'script_error',
  browser_persona_denied: 'script_error',
  match_regex_failed: 'script_error',
  sentinel_inside_web_root: 'script_error',
  invalid_base64: 'script_error',
  invalid_multipart: 'script_error',
  request_body_too_large: 'script_error',
  binary_body_requires_byte_transport: 'script_error',
  browser_unavailable: 'environment',
  browser_scratch_unavailable: 'environment',
  fs_sentinel_unavailable: 'environment',
  fs_sentinel_read_only: 'environment',
} satisfies Record<ProveSandboxMisuseCode, 'script_error' | 'environment'>)

const MISUSE_KIND_CLASS = { script_error: I, environment: G } as const

/** True when `code` is a registered prove-sandbox misuse code (the host's emission-seam narrowing guard). */
export function isProveSandboxMisuseCode(code: string): code is ProveSandboxMisuseCode {
  return own(PROVE_SANDBOX_MISUSE_KIND, code)
}

/** Shared-object reject that is `refuted` unless paired with a same-object host `anon -> 401/403` witness. */
const VICTIM_ANCHOR_PUBLIC_OR_SHARED = 'victim_anchor_public_or_shared'

export interface RejectCodeWitnessContext {
  /** Host recorded an anonymous 401/403 on the exact same operation/object as the probe. */
  readonly anonDeniedOnSameObject?: boolean
}

const own = (table: object, key: string): boolean =>
  Object.prototype.hasOwnProperty.call(table, key)

/**
 * Host guard-anchor binding stages (`guard_anchor_<verifier reason>`, an open-ended suffix): the named white-box role
 * premise did not verify, the same premise gap as `invalid_whitebox_guard_premise`, never an unknown-code refutation.
 */
export const GUARD_ANCHOR_STAGE_PREFIX = 'guard_anchor_'

/** Oracle ids `rejectVerdict` prefixes onto protocol-state literals: a total record over the kernel union, so the
 * compiler rejects a missing or stale oracle id. */
const PREFIXED_ORACLE_IDS: readonly ProtocolStateOracleId[] = Object.keys({
  jwt_oauth_bypass: true,
  csrf_bypass: true,
  serial_twin_race: true,
  authority_twin_mass_assign: true,
  step_up_bypass: true,
  protocol_state: true,
} satisfies Record<ProtocolStateOracleId, true>) as ProtocolStateOracleId[]

/**
 * BH76: the kernel literal behind a runtime `<oracleId>_<literal>` protocol-state code, or `null`. The runtime spelling
 * classifies exactly like the literal; only those oracle ids strip and only onto a classified kernel literal, so an
 * unknown prefix or suffix still fails closed. Union parity pinned in tests/protocol-state-prefixed-reject-lattice.
 */
function prefixedKernelLiteral(c: string): string | null {
  for (const id of PREFIXED_ORACLE_IDS) {
    const lit = c.startsWith(`${id}_`) ? c.slice(id.length + 1) : ''
    if (own(KERNEL_CODE_CLASS, lit) || own(REFUTED_KERNEL_REJECT_CODES, lit)) return lit
  }
  return null
}

/** True when the code is explicitly classified (kernel table, refuted table, or host table); used by totality checks. */
export function isClassifiedRejectCode(code: string): boolean {
  const c = code.trim().toLowerCase()
  return (
    own(KERNEL_CODE_CLASS, c) ||
    own(REFUTED_KERNEL_REJECT_CODES, c) ||
    own(HOST_CODE_CLASS, c) ||
    isProveSandboxMisuseCode(c) ||
    c.startsWith(GUARD_ANCHOR_STAGE_PREFIX) ||
    prefixedKernelLiteral(c) !== null
  )
}

/** Total, closed, fail-closed classification. Unknown / empty codes ALWAYS return `'refuted'`. */
export function classifyKernelRejectCode(
  code: string,
  witness: RejectCodeWitnessContext = {},
): LeadRejectClass {
  if (typeof code !== 'string') return 'refuted'
  const c = code.trim().toLowerCase()
  if (!c) return 'refuted'
  if (c === VICTIM_ANCHOR_PUBLIC_OR_SHARED) {
    return witness.anonDeniedOnSameObject === true ? 'unseedable_custody' : 'refuted'
  }
  if (own(KERNEL_CODE_CLASS, c)) return KERNEL_CODE_CLASS[c]!
  if (own(HOST_CODE_CLASS, c)) return HOST_CODE_CLASS[c]!
  if (isProveSandboxMisuseCode(c)) return MISUSE_KIND_CLASS[PROVE_SANDBOX_MISUSE_KIND[c]]
  if (c.startsWith('preflight_')) return 'glue'
  if (c.startsWith(GUARD_ANCHOR_STAGE_PREFIX)) return 'premise_gap'
  const lit = prefixedKernelLiteral(c)
  return lit !== null && own(KERNEL_CODE_CLASS, lit) ? KERNEL_CODE_CLASS[lit]! : 'refuted'
}

/**
 * True ONLY for an explicitly classified refutation (kernel refuted table or an explicit host `'refuted'` entry). The
 * unknown -> `'refuted'` fallback above fails closed for LEADS (never admitted) but would fail OPEN for a retest
 * (`fixed`), so retest verdicts gate on this: an unclassified host settlement / setup code is never a refutation.
 */
export function isKernelRefutation(code: string): boolean {
  return isClassifiedRejectCode(code) && classifyKernelRejectCode(code) === 'refuted'
}

/** Classes that can never become a lead regardless of witnesses. */
export function isHardDropRejectClass(cls: LeadRejectClass): boolean {
  return cls === 'refuted' || cls === 'integrity' || cls === 'glue' || cls === 'flash_suppliable'
}
