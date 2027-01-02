import type { UniverseIsolationRejectCode } from '../../../kernel/authz/types.ts'
import type { AbsentRefusalUndecidableReason } from '../../../kernel/fact-graph/types.ts'
import type { SharedOracleRejectCode } from '../../../kernel/support/boundary-witness.ts'
import type { NonRefutedRejectClass, OracleRejectCodes, RefutedReading } from './types.ts'

/**
 * Settlement codes shared across families or with no owning registry: the generic kernel-relay fallback
 * (`machineCode('custody_oracle_rejected', ...)`), an unresolved settlement kernel class, unrecorded fact-log evidence,
 * and the missing_authentication relay fallback. The kernel never judged the claim: `inconclusive`, never `refuted`
 * (bh-proof-9499a8723-12).
 */
const HOST = {
  custody_oracle_rejected: 'inconclusive',
  kernel_class_unresolved: 'inconclusive',
  evidence_not_in_fact_log: 'inconclusive',
  missing_authentication_rejected: 'inconclusive',
  // `same_tenant_refused_then_done`: the alternate write was sent under another credential, so the claim was not judged.
  credential_fingerprint_mismatch: 'inconclusive',
  // `same_tenant_refused_then_done`: a refusal that says retry later is a throttle, so the role gate was not judged.
  retry_after_present: 'inconclusive',
} as const satisfies Record<string, NonRefutedRejectClass>

/** Shared settlement reject codes (closed union): a settlement typing its fallback against it cannot emit an
 * unregistered code. */
export type SharedSettlementRejectCode = keyof typeof HOST

const REFUTED = {
  after_readback_not_ok: 'attempt_defect',
  after_readback_persona_mismatch: 'attempt_defect',
  anon_public_veto: 'target_safe',
  artifact_not_minted: 'attempt_defect',
  artifact_not_validated: 'attempt_defect',
  artifact_principal_leak: 'attempt_defect',
  artifact_weak: 'attempt_defect',
  cache_hit_not_observed: 'attempt_defect',
  canary_echo: 'attempt_defect',
  canary_weak: 'attempt_defect',
  control_not_denied: 'attempt_defect',
  // C-BIND-2D compute_expr / file_boundary: an arm decodes to another operation than its control.
  control_operation_unbound: 'attempt_defect',
  credential_weak: 'attempt_defect',
  cross_principal_handoff: 'attempt_defect',
  invalid_method: 'attempt_defect',
  invalid_origin: 'attempt_defect',
  invalid_ratelimit_header: 'attempt_defect',
  minted_credential_not_live: 'attempt_defect',
  oob_out_of_window: 'attempt_defect',
  // C-BIND-2 (`operationBindingSuffix`): a control / arm DECODED to a different operation than the probe / baseline
  // (query_differential unprefixed; protocol-state oracles prefix their id). An undecoded one is `*_operation_unobserved`.
  operation_unbound: 'attempt_defect',
  origin_mismatch: 'attempt_defect',
  principal_not_distinct: 'attempt_defect',
  readback_operation_mismatch: 'attempt_defect',
  redeem1_not_successful: 'attempt_defect',
  redeem2_not_successful: 'attempt_defect',
  redeem_missing_artifact: 'attempt_defect',
  replay_not_fresh_mint: 'attempt_defect',
  rotation_enforced: 'target_safe',
  rotation_not_declared: 'attempt_defect',
  route_mismatch: 'attempt_defect',
  same_principal_credential_fingerprint: 'attempt_defect',
  self_read_no_canary: 'attempt_defect',
  target_mismatch: 'attempt_defect',
} as const satisfies Record<string, RefutedReading>

const KERNEL = {
  canary_unminted: 'unseedable_custody',
  canary_mint_unbound: 'unseedable_custody',
  // S-N2: a custody / follow-up step sent by a non-caller persona is outside the oracle's actor model, not a refutation.
  actor_not_attacker: 'taxonomy_unclassified',
  invalid_actor_attribution: 'flash_suppliable',
  clean_control_not_principal_bound: 'flash_suppliable',
  missing_same_object_anon_control: 'flash_suppliable',
  missing_state_readback: 'flash_suppliable',
  anon_control_inconclusive: 'flash_suppliable',
  graph_integrity: 'script_defect',
  transcript_integrity_failed: 'script_defect',
  missing_host_transcript: 'script_defect',
  missing_exchange_sequence: 'script_defect',
  unverified_exchange: 'script_defect',
  duplicate_exchange: 'script_defect',
  duplicate_exchange_id: 'script_defect',
  input_malformed: 'script_defect',
  malformed_input: 'script_defect',
  malformed_exchange: 'script_defect',
  invalid_input: 'script_defect',
  input_over_cap: 'script_defect',
  unknown: 'script_defect',
  oob_bad_signature: 'script_defect',
  oob_replayed: 'script_defect',
  lattice_input_oversized: 'script_defect',
  control_operation_unobserved: 'flash_suppliable',
  // C-BIND-2: an undecoded control / arm operation (codec sentinel, repeated JSON key) is missing evidence, never a
  // refutation (query_differential unprefixed; protocol-state oracles prefix their id: `prefixedKernelLiteral`).
  operation_unobserved: 'flash_suppliable',
  // P2-2D-4a1 / 4a2: no single decoded request leaf carries the varying slot (the `compute_expr` host producer's
  // operand leaf, the `query_differential` adapter's true / false split): re-send one value in exactly one leaf.
  slot_unresolved: 'flash_suppliable',
  // C23 W0: malformed / mis-shaped conservation or temporal-revocation evidence (never a lead).
  missing_input: 'script_defect',
  // BH76 review: never a refutation (a retest reads only a refutation as `fixed`). An uncited concurrent mutation in
  // the window (every emitter: protocol-state, tenancy canary / secondary-FK, capability readback) or a control run
  // between readbacks is a scheduling artifact; out-of-order arms are an ordering artifact; an absent / malformed arm
  // or a non-substantive readback is missing evidence; malformed field / state paths are a malformed declaration.
  intervening_mutation: 'flash_suppliable',
  // RLP-03: an ordering artifact or a failed valid control is a re-scriptable setup gap, and an unserved probe never
  // exercised the claim: none refutes it.
  order_violation: 'flash_suppliable',
  valid_control_failed: 'flash_suppliable',
  probe_not_ok: 'inconclusive',
  // C63-W1D: v8 access-differential / terminal-stub glue (kernel/oracles/family-3..5, terminal-oracle-registry),
  // newly AST-visible after the verbatim split; pinned at the runtime default (unknown -> inconclusive).
  variant_rejected: 'inconclusive',
  control_reuses_variant_exchange: 'inconclusive',
  readback_not_accepted: 'inconclusive',
  actor_record_mismatch: 'inconclusive',
  unauthenticated_baseline_control: 'inconclusive',
  control_and_variant_route_mismatch: 'inconclusive',
  variant_precedes_control: 'inconclusive',
  terminal_impact_unproven_intermediate_stub: 'inconclusive',
  non_monotonic_readback_timestamp: 'inconclusive',
  // Emitted but unregistered until the kernel emitter was typed: pinned at the runtime default (unknown -> inconclusive).
  canary_ambiguous_mint: 'inconclusive',
  victim_consent_present: 'inconclusive',
  // Owner-planted read (composite authz): the probe's answer does not provably serve the prose or host canary the owner
  // planted (withheld, seen earlier, or only an ordinary word). Registered as `inconclusive` (a hard-drop reject class
  // in `lead-admission.ts`) pending a 0% FP Tier-2 replay of locked-stub clean twins vs one-word TP twins.
  owner_planted_content_not_served: 'inconclusive',
  // AuthZ kernel universe isolation: a round that is not closed or not a pure address swap proves nothing either way, so
  // no code refutes. Only a ledger the host itself failed to seal is an integrity fault.
  round_ledger_unsealed: 'script_defect',
  round_arms_unbound: 'flash_suppliable',
  in_fork_intervening_mutation: 'flash_suppliable',
  canonical_unlisted_hop: 'flash_suppliable',
  canonical_window_unquiesced: 'flash_suppliable',
  canonical_sibling_control_unproven: 'flash_suppliable',
  probe_not_g_template_address_swap: 'flash_suppliable',
  address_atom_not_born_in_round: 'flash_suppliable',
  // AKS W1e: an anonymous soft error the absent-object differential could not decide (`hasPublicAccessVeto`, any family).
  // Neither a refusal nor a public sighting was shown, so no code refutes. A control can be sent (again); a reply that
  // varies per request, or differs from what absent objects get, stays open whatever is re-sent.
  missing_absent_controls: 'flash_suppliable',
  absent_control_custody_invalid: 'flash_suppliable',
  anon_refusal_varying_member_unscoped: 'inconclusive',
  anon_refusal_differs_from_absent: 'inconclusive',
  // The probe's exact anonymous replay was refused, but not at a time that speaks for the probe (a `403` after a
  // state-changing probe may be the spent operation's own): a replay sent first may decide it, so nothing is refuted.
  anon_operation_undetermined: 'flash_suppliable',
} as const satisfies Record<
  Exclude<
    SharedOracleRejectCode | UniverseIsolationRejectCode | AbsentRefusalUndecidableReason,
    keyof typeof REFUTED
  >,
  NonRefutedRejectClass
> &
  Record<string, NonRefutedRejectClass>

/** Kernel codes this registry classifies for every family: each family excludes exactly these from its own union, so a
 * code an oracle emits that is mapped in neither place fails `tsc`. */
export type SharedRejectCode = keyof typeof KERNEL | keyof typeof REFUTED

/** Reject codes emitted by more than one oracle family (or by shared kernel support / v8 family glue), plus
 * refuted pins with no single owning oracle. Codes owned by exactly one family belong in that family's module. */
export const SHARED_REJECT_CODES: OracleRejectCodes = {
  registry: 'shared',
  kernel: KERNEL,
  host: HOST,
  refuted: REFUTED,
}
