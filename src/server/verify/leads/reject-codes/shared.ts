import type { NonRefutedRejectClass, OracleRejectCodes, RetryDispositionRegistry } from './types.ts'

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
} as const satisfies Record<string, NonRefutedRejectClass>

/** Shared settlement reject codes (closed union): a settlement typing its fallback against it cannot emit an
 * unregistered code. */
export type SharedSettlementRejectCode = keyof typeof HOST

/** Reject codes emitted by more than one oracle family (or by shared kernel support / v8 family glue), plus
 * refuted pins with no single owning oracle. Codes owned by exactly one family belong in that family's module. */
export const SHARED_REJECT_CODES: OracleRejectCodes = {
  registry: 'shared',
  kernel: {
    canary_unminted: 'unseedable_custody',
    canary_mint_unbound: 'unseedable_custody',
    // S-N2: a custody / follow-up step sent by a non-attacker persona is outside the oracle's actor model, not a refutation.
    actor_not_attacker: 'taxonomy_unclassified',
    invalid_actor_attribution: 'flash_suppliable',
    clean_control_not_principal_bound: 'flash_suppliable',
    missing_same_object_anon_control: 'flash_suppliable',
    missing_state_readback: 'flash_suppliable',
    anon_control_inconclusive: 'flash_suppliable',
    graph_integrity: 'integrity',
    transcript_integrity_failed: 'integrity',
    missing_host_transcript: 'integrity',
    missing_exchange_sequence: 'integrity',
    unverified_exchange: 'integrity',
    duplicate_exchange: 'integrity',
    duplicate_exchange_id: 'integrity',
    input_malformed: 'integrity',
    malformed_input: 'integrity',
    malformed_exchange: 'integrity',
    invalid_input: 'integrity',
    input_over_cap: 'integrity',
    unknown: 'integrity',
    oob_bad_signature: 'integrity',
    oob_replayed: 'integrity',
    lattice_input_oversized: 'integrity',
    control_operation_unobserved: 'flash_suppliable',
    // C-BIND-2: an undecoded control / arm operation (codec sentinel, repeated JSON key) is missing evidence, never a
    // refutation (query_differential unprefixed; protocol-state oracles prefix their id: `prefixedKernelLiteral`).
    operation_unobserved: 'flash_suppliable',
    // C23 W0: malformed / mis-shaped conservation or temporal-revocation evidence (never a lead).
    missing_input: 'integrity',
    // BH76 review: never a refutation (a retest reads only a refutation as `fixed`). An uncited concurrent mutation in
    // the window (every emitter: protocol-state, tenancy canary / secondary-FK, capability readback) or a control run
    // between readbacks is a scheduling artifact; out-of-order arms are an ordering artifact; an absent / malformed arm
    // or a non-substantive readback is missing evidence; malformed field / state paths are a malformed declaration.
    intervening_mutation: 'flash_suppliable',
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
  },
  host: HOST,
  refuted: {
    after_readback_not_ok: true,
    after_readback_persona_mismatch: true,
    anon_public_veto: true,
    artifact_not_minted: true,
    artifact_not_validated: true,
    artifact_principal_leak: true,
    artifact_weak: true,
    cache_hit_not_observed: true,
    canary_echo: true,
    canary_weak: true,
    control_not_denied: true,
    // C-BIND-2D compute_expr / file_boundary: an arm decodes to another operation than its control.
    control_operation_unbound: true,
    credential_weak: true,
    cross_principal_handoff: true,
    invalid_method: true,
    invalid_origin: true,
    invalid_ratelimit_header: true,
    minted_credential_not_live: true,
    oob_out_of_window: true,
    // C-BIND-2 (`operationBindingSuffix`): a control / arm DECODED to a different operation than the probe / baseline
    // (query_differential unprefixed; protocol-state oracles prefix their id). An undecoded one is `*_operation_unobserved`.
    operation_unbound: true,
    order_violation: true,
    origin_mismatch: true,
    principal_not_distinct: true,
    probe_not_ok: true,
    readback_operation_mismatch: true,
    redeem1_not_successful: true,
    redeem2_not_successful: true,
    redeem_missing_artifact: true,
    replay_not_fresh_mint: true,
    rotation_enforced: true,
    rotation_not_declared: true,
    route_mismatch: true,
    same_principal_credential_fingerprint: true,
    self_read_no_canary: true,
    target_mismatch: true,
    valid_control_failed: true,
  },
}

/** C74 M7: retry dispositions of this registry's codes (coaching category only; never gates a prove round). */
export const SHARED_RETRY_DISPOSITIONS: RetryDispositionRegistry = {
  registry: 'shared',
  codes: {
    anon_control_inconclusive: 'window_scheduling',
    intervening_mutation: 'window_scheduling',
    // Serial-twin race readback: the unprefixed literal and ONLY its `serial_twin_race_` spelling (the mixed-op race
    // prefix of the same literal coaches by class).
    missing_state_readback: 'state_readback',
    serial_twin_race_missing_state_readback: 'state_readback',
  },
}
