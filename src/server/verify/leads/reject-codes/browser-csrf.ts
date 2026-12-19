import type { OracleRejectCodes } from './types.ts'

/**
 * `browser_csrf` oracle reject codes (`kernel/oracles/browser-csrf.ts`). Codes that fold an unreadable or
 * indeterminate fact into a target-behaviour reading (SameSite policy, refused request, unchanged state) never refute;
 * only an unauthenticated cross-site twin that also changed the protected state (no victim authority exercised, read
 * over lossless host-ordered readbacks) refutes the claim.
 */
export const BROWSER_CSRF_REJECT_CODES: OracleRejectCodes = {
  registry: 'browser-csrf',
  kernel: {
    browser_csrf_malformed_input: 'integrity',
    browser_csrf_custody_unsealed: 'integrity',
    browser_csrf_exchange_unsealed: 'integrity',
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
  },
  host: {},
  refuted: {
    browser_csrf_unauth_twin_changed_state: true,
  },
}
