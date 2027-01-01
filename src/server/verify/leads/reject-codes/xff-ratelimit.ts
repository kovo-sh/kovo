import type { XffRatelimitRejectCode } from '../../../kernel/oracles/xff-ratelimit-bypass.ts'
import type { SharedRejectCode } from './shared.ts'
import type { NonRefutedRejectClass, OracleRejectCodes, RefutedReading } from './types.ts'

const REFUTED = {
  actor_mismatch: 'attempt_defect',
  ambiguous_ratelimit_subparam: 'attempt_defect',
  baseline_inconsistent_step: 'attempt_defect',
  baseline_not_decrementing: 'attempt_defect',
  conflicting_ratelimit_policy_quota: 'attempt_defect',
  control_before_spoof: 'attempt_defect',
  control_xff_mismatch: 'attempt_defect',
  credential_fingerprint_mismatch: 'attempt_defect',
  duplicate_ratelimit_policy_param: 'attempt_defect',
  egress_ip_mismatch: 'attempt_defect',
  empty_ratelimit_params: 'attempt_defect',
  followup_before_spoof: 'attempt_defect',
  followup_xff_mismatch: 'attempt_defect',
  inconsistent_baseline_xff: 'attempt_defect',
  insufficient_baseline: 'attempt_defect',
  invalid_baseline_status: 'attempt_defect',
  invalid_baseline_xff: 'attempt_defect',
  invalid_control_status: 'attempt_defect',
  invalid_egress_ip: 'attempt_defect',
  invalid_followup_status: 'attempt_defect',
  invalid_path: 'attempt_defect',
  invalid_ratelimit_policy_name: 'attempt_defect',
  invalid_ratelimit_policy_quota: 'attempt_defect',
  invalid_ratelimit_policy_window: 'attempt_defect',
  invalid_reset_header: 'attempt_defect',
  invalid_spoofed_status: 'attempt_defect',
  invalid_timestamp: 'attempt_defect',
  limit_policy_mismatch: 'attempt_defect',
  missing_or_invalid_control_remaining: 'attempt_defect',
  missing_or_invalid_followup_remaining: 'attempt_defect',
  missing_or_invalid_limit_policy: 'attempt_defect',
  missing_or_invalid_remaining: 'attempt_defect',
  missing_or_invalid_spoofed_remaining: 'attempt_defect',
  missing_or_invalid_spoofed_xff: 'attempt_defect',
  missing_ratelimit_policy_quota: 'attempt_defect',
  missing_request_body_hash: 'attempt_defect',
  multi_policy_ratelimit_ambiguous: 'attempt_defect',
  multi_policy_ratelimit_policy_ambiguous: 'attempt_defect',
  non_monotonic_timestamps: 'attempt_defect',
  quota_not_reset_to_fresh_bucket: 'target_safe',
  ratelimit_window_rolled_over: 'attempt_defect',
  request_body_mismatch: 'attempt_defect',
  request_headers_asymmetric: 'attempt_defect',
  sequence_window_exceeded: 'attempt_defect',
  spoof_before_baseline: 'attempt_defect',
  spoof_delay_exceeded: 'attempt_defect',
  spoof_followup_inconsistent_decrement: 'attempt_defect',
  spoofed_ip_matches_baseline: 'attempt_defect',
  spoofed_ip_matches_egress_ip: 'attempt_defect',
  // K2 throttle witness: the spoofed identity was not let through, or the baseline limiter disengaged by the control.
  throttle_control_not_throttled: 'attempt_defect',
  throttle_followup_not_passed: 'attempt_defect',
  throttle_spoof_not_passed: 'attempt_defect',
  trace_id_partition: 'attempt_defect',
} as const satisfies Partial<Record<XffRatelimitRejectCode, RefutedReading>>

const KERNEL = {
  missing_post_spoof_control: 'flash_suppliable',
  missing_spoof_followup: 'flash_suppliable',
  // The host connects from a private address the app may trust as its proxy: re-send with three fixed public hops.
  private_egress_untrusted_proxy_chain: 'flash_suppliable',
  xff_malformed_input: 'script_defect',
  // BH100: absent baseline reset/Retry-After evidence; the host re-probes a limiter that reports it.
  xff_missing_reset_evidence: 'flash_suppliable',
  // K2 throttle witness (no limit-policy headers): a burst / probe arm the script can re-shape, never a refutation.
  throttle_baseline_not_burst: 'flash_suppliable',
  throttle_streak_too_short: 'flash_suppliable',
  // Emitted but unregistered until the kernel emitter was typed: pinned at the runtime default (unknown -> inconclusive).
  control_bucket_also_reset: 'inconclusive',
  control_did_not_decrement: 'inconclusive',
} as const satisfies Record<
  Exclude<XffRatelimitRejectCode, SharedRejectCode | keyof typeof REFUTED>,
  NonRefutedRejectClass
>

/** `xff_ratelimit_bypass` oracle reject codes (`kernel/oracles/xff-ratelimit-bypass.ts`). */
export const XFF_RATELIMIT_REJECT_CODES: OracleRejectCodes = {
  registry: 'xff-ratelimit',
  kernel: KERNEL,
  // Settlement stage codes (`prove-xff-ratelimit-route.ts`): an arm the host could not attest (no fact, egress address
  // or wire credential identity) or a kernel rejection without a machine code never judged the claim.
  host: {
    xff_arm_unattested: 'inconclusive',
    xff_ratelimit_bypass_rejected: 'inconclusive',
  },
  refuted: REFUTED,
}
