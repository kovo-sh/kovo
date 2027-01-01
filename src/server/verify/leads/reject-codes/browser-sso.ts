import type { BrowserSsoRejectCode } from '../../../kernel/oracles/browser-sso.ts'
import type { NonRefutedRejectClass, OracleRejectCodes, RefutedReading } from './types.ts'

const REFUTED = {
  sso_baseline_leaks_canary: 'attempt_defect',
  sso_invalid_callback_accepted: 'attempt_defect',
} as const satisfies Partial<Record<BrowserSsoRejectCode, RefutedReading>>

const KERNEL = {
  sso_unsupported_class: 'taxonomy_unclassified',
  sso_malformed_input: 'script_defect',
  sso_weak_canary: 'script_defect',
  sso_callback_untrusted: 'script_defect',
  sso_receiver_not_cross_site: 'flash_suppliable',
  sso_host_order_broken: 'flash_suppliable',
  sso_redemption_unbound: 'flash_suppliable',
  sso_redemption_credentialed: 'flash_suppliable',
  sso_redemption_no_disclosure: 'inconclusive',
  sso_canary_echo: 'flash_suppliable',
  sso_baseline_invalid: 'flash_suppliable',
  sso_contexts_not_disjoint: 'flash_suppliable',
  sso_callback_not_cross_site: 'flash_suppliable',
  sso_pre_callback_set_cookie: 'flash_suppliable',
  sso_victim_dispatched_inputs: 'flash_suppliable',
  sso_readback_body_unread: 'inconclusive',
  sso_no_session_swap: 'inconclusive',
  sso_readback_unbound: 'flash_suppliable',
  sso_missing_invalid_callback_control: 'flash_suppliable',
  sso_invalid_callback_control_invalid: 'flash_suppliable',
} as const satisfies Record<
  Exclude<BrowserSsoRejectCode, keyof typeof REFUTED>,
  NonRefutedRejectClass
>

/**
 * `browser_sso` oracle reject codes (`kernel/oracles/browser-sso.ts`). An unread or truncated login-CSRF
 * readback has its own code (`sso_readback_body_unread`); 3A still folds a non-lossless redemption body into "no
 * disclosure". Neither those nor "no session swap" ever refute; only an anonymous baseline that already discloses the
 * owner canary (3A) or a tampered callback that also logs into the caller account (3B) refutes the claim.
 */
export const BROWSER_SSO_REJECT_CODES: OracleRejectCodes = {
  registry: 'browser-sso',
  kernel: KERNEL,
  host: {},
  refuted: REFUTED,
}
