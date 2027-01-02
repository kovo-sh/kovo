import type { BrowserCsrfRejectCode } from '../../../kernel/oracles/browser-csrf.ts'
import type { NonRefutedRejectClass, OracleRejectCodes, RefutedReading } from './types.ts'

const REFUTED = {
  browser_csrf_unauth_twin_changed_state: 'target_safe',
} as const satisfies Partial<Record<BrowserCsrfRejectCode, RefutedReading>>

const KERNEL = {
  browser_csrf_malformed_input: 'script_defect',
  browser_csrf_custody_unsealed: 'script_defect',
  browser_csrf_exchange_unsealed: 'script_defect',
  browser_csrf_canary_not_cross_site: 'flash_suppliable',
  browser_csrf_unsupported_method: 'flash_suppliable',
  browser_csrf_not_cross_site_request: 'flash_suppliable',
  browser_csrf_initiator_unbound: 'flash_suppliable',
  browser_csrf_get_not_top_level_navigation: 'flash_suppliable',
  browser_csrf_ambient_cookie_unattested: 'flash_suppliable',
  browser_csrf_samesite_blocks: 'inconclusive',
  browser_csrf_host_order_broken: 'flash_suppliable',
  browser_csrf_request_refused: 'inconclusive',
  browser_csrf_no_state_change: 'inconclusive',
  browser_csrf_missing_unauth_twin: 'flash_suppliable',
  browser_csrf_unauth_twin_invalid: 'flash_suppliable',
  // Attribution: the script can drop a token no cross-site page knows, mint the value it writes or names, and move its
  // other requests out of the readback brackets. An unmoved canary is no refutation: `observe` may not show the field.
  browser_csrf_unforgeable_request: 'flash_suppliable',
  browser_csrf_mutation_canary_unbound: 'flash_suppliable',
  browser_csrf_mutation_canary_not_persisted: 'inconclusive',
  browser_csrf_traffic_interleaved: 'flash_suppliable',
  browser_csrf_traffic_unplaced: 'script_defect',
} as const satisfies Record<
  Exclude<BrowserCsrfRejectCode, keyof typeof REFUTED>,
  NonRefutedRejectClass
>

/**
 * `browser_csrf` oracle reject codes (`kernel/oracles/browser-csrf.ts`). Codes that fold an unreadable or
 * indeterminate fact into a target-behaviour reading (SameSite policy, refused request, unchanged state) never refute;
 * only an unauthenticated cross-site twin that also changed the protected state (no owner authority exercised, read
 * over lossless host-ordered readbacks) refutes the claim.
 */
export const BROWSER_CSRF_REJECT_CODES: OracleRejectCodes = {
  registry: 'browser-csrf',
  kernel: KERNEL,
  host: {},
  refuted: REFUTED,
}
