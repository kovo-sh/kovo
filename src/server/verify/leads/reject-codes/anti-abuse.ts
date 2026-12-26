import type { AntiAbuseRejectCode } from '../../../kernel/oracles/anti-abuse-parity.ts'
import type { NonRefutedRejectClass, OracleRejectCodes, RefutedReading } from './types.ts'

const REFUTED = {
  // C-BIND-1 (anti_abuse_parity, runtime `anti_abuse_` prefix): burst and control DECODED to different operations, a
  // contradicting observation like `target_mismatch`. An opaque decode is `anti_abuse_operation_unobserved` (lattice F).
  anti_abuse_operation_unbound: 'attempt_defect',
  control_cadence_mismatch: 'attempt_defect',
  // DJ-AFL: the post-burst valid credential no longer answers like its pre-burst twin (step-up, lockout page).
  control_twin_mismatch: 'attempt_defect',
  anti_abuse_control_twin_mismatch: 'attempt_defect',
  control_fixed_field_mismatch: 'attempt_defect',
  control_matches_invalid_guess: 'attempt_defect',
  control_not_after_burst: 'attempt_defect',
  control_shape_mismatch: 'attempt_defect',
  duplicate_guess_payload: 'attempt_defect',
  guess_not_varied: 'attempt_defect',
  inconsistent_burst_error_code: 'attempt_defect',
  inconsistent_burst_status: 'attempt_defect',
  insufficient_invalid_burst: 'attempt_defect',
  invalid_target: 'attempt_defect',
  lockout_detected: 'target_safe',
  non_auth_failure_in_burst: 'attempt_defect',
  principal_not_fixed: 'attempt_defect',
  ratelimit_remaining_decay: 'target_safe',
  retry_after_present: 'attempt_defect',
  server_error_in_burst: 'attempt_defect',
  tarpit_backoff_detected: 'target_safe',
} as const satisfies Record<string, RefutedReading>

const KERNEL = {
  missing_valid_control: 'flash_suppliable',
  invalid_sequence: 'script_defect',
  // anti_abuse_parity: no host auth custody bound is missing evidence, never a refutation. The oracle prefixes its
  // literal (`custody_unbound`) at runtime, so both spellings are classified (pmr-dd42401c1358).
  custody_unbound: 'script_defect',
  anti_abuse_custody_unbound: 'script_defect',
  // C-BIND-1 evidence binding (`evidenceBindingRejectSuffix`): an unobserved fact (opaque / sentinel operation decode)
  // is missing evidence the host re-supplies, like `missing_valid_control`, never a refutation (a retest stays
  // inconclusive). The decoded contradiction `anti_abuse_operation_unbound` is in the refuted table.
  anti_abuse_operation_unobserved: 'flash_suppliable',
  // DJ-AFL wire-proven failed-guess parity (`kernel/support/anti-abuse-wire-parity.ts`, a `2xx` form-login burst):
  // absent or truncated host wire custody is missing evidence; an unproven pre-auth stage, ambient carrier, tenant
  // split, non-exclusive interval or unproven session carrier is a script fix. None refutes the claim. The literal and
  // its runtime `anti_abuse_` spelling are both classified.
  wire_parity_unbound: 'script_defect',
  anti_abuse_wire_parity_unbound: 'script_defect',
  set_cookie_truncated: 'script_defect',
  anti_abuse_set_cookie_truncated: 'script_defect',
  custody_tenant_unbound: 'flash_suppliable',
  anti_abuse_custody_tenant_unbound: 'flash_suppliable',
  interval_not_exclusive: 'flash_suppliable',
  anti_abuse_interval_not_exclusive: 'flash_suppliable',
  ambient_carrier_on_burst: 'flash_suppliable',
  anti_abuse_ambient_carrier_on_burst: 'flash_suppliable',
  preauth_stage_unproven: 'flash_suppliable',
  anti_abuse_preauth_stage_unproven: 'flash_suppliable',
  carrier_not_session: 'flash_suppliable',
  anti_abuse_carrier_not_session: 'flash_suppliable',
} as const satisfies Record<
  Exclude<AntiAbuseRejectCode, keyof typeof REFUTED>,
  NonRefutedRejectClass
> &
  Record<string, NonRefutedRejectClass>

/** `anti_abuse_parity` oracle reject codes (`kernel/oracles/anti-abuse-parity.ts`; runtime `anti_abuse_` spellings). */
export const ANTI_ABUSE_REJECT_CODES: OracleRejectCodes = {
  registry: 'anti-abuse',
  kernel: KERNEL,
  // Settlement stage codes (`oracles/anti-abuse-parity.variant.ts`), before or around the kernel call: a missing / ambiguous
  // role-tagged arm, a control sent before the burst landed or a foreign exchange inside the burst -> control window is a script fix; an arm the host never
  // recorded or timed, or a kernel rejection without a machine code, never judged the claim. None is a refutation.
  host: {
    missing_invalid_burst: 'flash_suppliable',
    ambiguous_valid_control: 'flash_suppliable',
    foreign_exchange_in_burst_window: 'flash_suppliable',
    // A control handed off before every guess landed (host event order) never tested the limiter: script fix.
    control_overlaps_burst: 'flash_suppliable',
    // C107 tokenReadback arm: more than one role-tagged readback, or a readback sent before the control landed (it
    // cannot read the control-minted token), is a script fix, never a refutation.
    ambiguous_token_readback: 'flash_suppliable',
    token_readback_overlaps_control: 'flash_suppliable',
    anti_abuse_arm_not_recorded: 'inconclusive',
    exchange_timing_unstamped: 'inconclusive',
    anti_abuse_parity_rejected: 'inconclusive',
    // DJ-AFL S3b host form-login drive (`prove-anti-abuse-form-login-drive.ts`): a template guess / control differing in
    // other than one form / JSON credential field is a script fix; a pre-flight session readback that fails (no private
    // redirect, a readback that is not `2xx`, no ablation-refused carrier) stops before any guess and never judged the
    // claim: inconclusive, never a script fix (the script cannot supply the host's readback).
    anti_abuse_form_login_slot_unbound: 'flash_suppliable',
    anti_abuse_preflight_readback_failed: 'inconclusive',
    // A drive send that failed in transport left the round incomplete: never judged, never a script fix.
    anti_abuse_form_login_drive_transport_failed: 'inconclusive',
  },
  refuted: REFUTED,
}
