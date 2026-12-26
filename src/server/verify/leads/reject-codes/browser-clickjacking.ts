import type { BrowserClickjackingRejectCode } from '../../../kernel/oracles/browser-clickjacking.ts'
import type { NonRefutedRejectClass, OracleRejectCodes, RefutedReading } from './types.ts'

const REFUTED = {
  clickjacking_unauth_twin_changed_state: 'target_safe',
} as const satisfies Partial<Record<BrowserClickjackingRejectCode, RefutedReading>>

const KERNEL = {
  clickjacking_malformed_input: 'script_defect',
  clickjacking_framed_document_unsealed: 'script_defect',
  clickjacking_embedder_not_cross_site: 'flash_suppliable',
  clickjacking_framed_document_not_cross_site_iframe: 'flash_suppliable',
  clickjacking_framing_refused: 'inconclusive',
  clickjacking_hit_test_miss: 'flash_suppliable',
  clickjacking_control_invisible: 'flash_suppliable',
  clickjacking_host_order_broken: 'flash_suppliable',
  clickjacking_click_not_trusted_in_frame: 'flash_suppliable',
  clickjacking_click_count: 'flash_suppliable',
  clickjacking_dialog_event: 'inconclusive',
  clickjacking_frame_not_survived: 'inconclusive',
  clickjacking_no_state_change: 'inconclusive',
  clickjacking_missing_unauth_twin: 'flash_suppliable',
  clickjacking_unauth_twin_invalid: 'flash_suppliable',
} as const satisfies Record<
  Exclude<BrowserClickjackingRejectCode, keyof typeof REFUTED>,
  NonRefutedRejectClass
>

/**
 * `browser_clickjacking` oracle reject codes (`kernel/oracles/browser-clickjacking.ts`). Codes that fold an unreadable
 * or indeterminate fact into a target-behaviour reading (framing policy, dialog count, frame survival, pre-click drift)
 * never refute; only an unauthenticated framed click that also changed the protected state (no owner authority
 * exercised, read over lossless host-ordered readbacks) refutes the claim.
 */
export const BROWSER_CLICKJACKING_REJECT_CODES: OracleRejectCodes = {
  registry: 'browser-clickjacking',
  kernel: KERNEL,
  host: {},
  refuted: REFUTED,
}
