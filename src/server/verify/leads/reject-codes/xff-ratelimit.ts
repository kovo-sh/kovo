import type { XffRatelimitRejectCode } from '../../../kernel/oracles/xff-ratelimit-bypass.ts'
import type { SharedRejectCode } from './shared.ts'
import type { NonRefutedRejectClass, OracleRejectCodes, RefutedReading } from './types.ts'

const REFUTED = {
  actor_mismatch: true,
  ambiguous_ratelimit_subparam: true,
  baseline_inconsistent_step: true,
  baseline_not_decrementing: true,
  conflicting_ratelimit_policy_quota: true,
  control_before_spoof: true,
  control_xff_mismatch: true,
  credential_fingerprint_mismatch: true,
  duplicate_ratelimit_policy_param: true,
  egress_ip_mismatch: true,
  empty_ratelimit_params: true,
  followup_before_spoof: true,
  followup_xff_mismatch: true,
  inconsistent_baseline_xff: true,
  insufficient_baseline: true,
  invalid_baseline_status: true,
  invalid_baseline_xff: true,
  invalid_control_status: true,
  invalid_egress_ip: true,
  invalid_followup_status: true,
  invalid_path: true,
  invalid_ratelimit_policy_name: true,
  invalid_ratelimit_policy_quota: true,
  invalid_ratelimit_policy_window: true,
  invalid_reset_header: true,
  invalid_spoofed_status: true,
  invalid_timestamp: true,
  limit_policy_mismatch: true,
  missing_or_invalid_control_remaining: true,
  missing_or_invalid_followup_remaining: true,
  missing_or_invalid_limit_policy: true,
  missing_or_invalid_remaining: true,
  missing_or_invalid_spoofed_remaining: true,
  missing_or_invalid_spoofed_xff: true,
  missing_ratelimit_policy_quota: true,
  missing_request_body_hash: true,
  multi_policy_ratelimit_ambiguous: true,
  multi_policy_ratelimit_policy_ambiguous: true,
  non_monotonic_timestamps: true,
  quota_not_reset_to_fresh_bucket: true,
  ratelimit_window_rolled_over: true,
  request_body_mismatch: true,
  request_headers_asymmetric: true,
  sequence_window_exceeded: true,
  spoof_before_baseline: true,
  spoof_delay_exceeded: true,
  spoof_followup_inconsistent_decrement: true,
  spoofed_ip_matches_baseline: true,
  spoofed_ip_matches_egress_ip: true,
  // K2 throttle witness: the spoofed identity was not let through, or the baseline limiter disengaged by the control.
  throttle_control_not_throttled: true,
  throttle_followup_not_passed: true,
  throttle_spoof_not_passed: true,
  trace_id_partition: true,
} as const satisfies Partial<Record<XffRatelimitRejectCode, RefutedReading>>

const KERNEL = {
  missing_post_spoof_control: 'flash_suppliable',
  missing_spoof_followup: 'flash_suppliable',
  xff_malformed_input: 'integrity',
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
