import type { OracleRejectCodes } from './types.ts'

/** `anti_abuse_parity` oracle reject codes (`kernel/oracles/anti-abuse-parity.ts`; runtime `anti_abuse_` spellings). */
export const ANTI_ABUSE_REJECT_CODES: OracleRejectCodes = {
  registry: 'anti-abuse',
  kernel: {
    missing_valid_control: 'flash_suppliable',
    invalid_sequence: 'integrity',
    // anti_abuse_parity: no host auth custody bound is missing evidence, never a refutation. The oracle prefixes its
    // literal (`custody_unbound`) at runtime, so both spellings are classified (pmr-dd42401c1358).
    custody_unbound: 'integrity',
    anti_abuse_custody_unbound: 'integrity',
    // C-BIND-1 evidence binding (`evidenceBindingRejectSuffix`): an unobserved fact (opaque / sentinel operation decode)
    // is missing evidence the host re-supplies, like `missing_valid_control`, never a refutation (a retest stays
    // inconclusive). The decoded contradiction `anti_abuse_operation_unbound` is in the refuted table.
    anti_abuse_operation_unobserved: 'flash_suppliable',
  },
  host: {},
  refuted: {
    // C-BIND-1 (anti_abuse_parity, runtime `anti_abuse_` prefix): burst and control DECODED to different operations, a
    // contradicting observation like `target_mismatch`. An opaque decode is `anti_abuse_operation_unobserved` (lattice F).
    anti_abuse_operation_unbound: true,
    control_cadence_mismatch: true,
    control_fixed_field_mismatch: true,
    control_matches_invalid_guess: true,
    control_not_after_burst: true,
    control_shape_mismatch: true,
    duplicate_guess_payload: true,
    guess_not_varied: true,
    inconsistent_burst_error_code: true,
    inconsistent_burst_status: true,
    insufficient_invalid_burst: true,
    invalid_target: true,
    lockout_detected: true,
    non_auth_failure_in_burst: true,
    principal_not_fixed: true,
    ratelimit_remaining_decay: true,
    retry_after_present: true,
    server_error_in_burst: true,
    tarpit_backoff_detected: true,
  },
}
