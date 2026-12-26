import type { AppStatedLimitsRejectCode } from '../../../kernel/oracles/app-stated-limits.ts'
import type { SharedRejectCode } from './shared.ts'
import type { NonRefutedRejectClass, OracleRejectCodes, RefutedReading } from './types.ts'

const REFUTED = {
  stated_limit_baseline_not_denied: 'attempt_defect',
  stated_limit_recheck_not_denied: 'attempt_defect',
  stated_limit_credential_swap: 'attempt_defect',
  stated_limit_varied_not_allowed: 'attempt_defect',
  stated_limit_varied_echoes_denial: 'target_safe',
  stated_limit_varied_not_entitled_content: 'attempt_defect',
  stated_limit_entitled_control_denied: 'attempt_defect',
} as const satisfies Partial<Record<AppStatedLimitsRejectCode, RefutedReading>>

const KERNEL = {
  stated_limit_malformed_input: 'script_defect',
  stated_limit_arm_missing: 'flash_suppliable',
  stated_limit_out_of_host_order: 'flash_suppliable',
  stated_limit_activity_in_window: 'flash_suppliable',
  stated_limit_credential_unbound: 'inconclusive',
  stated_limit_request_mismatch: 'flash_suppliable',
  stated_limit_header_removed: 'flash_suppliable',
  stated_limit_no_variation: 'flash_suppliable',
  stated_limit_unsafe_method_denial: 'inconclusive',
  stated_limit_window_unproven: 'inconclusive',
  stated_limit_window_elapsed: 'flash_suppliable',
  stated_limit_varied_unreadable: 'inconclusive',
  stated_limit_varied_value_server_named: 'inconclusive',
  stated_limit_entitled_control_missing: 'flash_suppliable',
  stated_limit_entitled_control_same_principal: 'flash_suppliable',
  stated_limit_varied_value_unminted: 'flash_suppliable',
} as const satisfies Record<
  Exclude<AppStatedLimitsRejectCode, SharedRejectCode | keyof typeof REFUTED>,
  NonRefutedRejectClass
>

/** `app_stated_limits` oracle reject codes (`kernel/oracles/app-stated-limits.ts`) and its prove-route stage codes. */
export const APP_STATED_LIMITS_REJECT_CODES: OracleRejectCodes = {
  registry: 'app-stated-limits',
  kernel: KERNEL,
  // Settlement stage codes (`prove-app-stated-limits-route.ts`): an arm the host could not attest never judged the claim.
  host: {
    stated_limit_arm_unattested: 'inconclusive',
    stated_limit_foreign_in_window: 'flash_suppliable',
    app_stated_limits_rejected: 'inconclusive',
  },
  refuted: REFUTED,
}
