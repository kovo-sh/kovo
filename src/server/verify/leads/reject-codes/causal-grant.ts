import type { GrantWindowRejectCode } from '../../../kernel/causal/grant-window.ts'
import type { NonRefutedRejectClass, OracleRejectCodes } from './types.ts'

/**
 * C108 Change 5: the codes of `kernel/causal/grant-window.ts` `evaluateGrantWindow`. None is a refutation: each names
 * an exchange that may have granted the prober access inside the anchor..probe window (a write by any principal, a
 * redirecting or unanswered read, a new cookie (c111 W1-C1), a relayed or single-use token, an unattested
 * cross-tenant link, or an acknowledged GET action on the proof route (E5-2)). The host can re-witness the
 * proof in a fresh window without it, so each is flash-suppliable. An anchor that does not precede the probe leaves no
 * window to inspect, which is an integrity fault.
 */
const KERNEL = {
  grant_window_unordered: 'script_defect',
  grant_window_write: 'flash_suppliable',
  grant_window_set_cookie: 'flash_suppliable',
  grant_window_redirect_read: 'flash_suppliable',
  grant_window_token_relay: 'flash_suppliable',
  grant_window_single_use_redemption: 'flash_suppliable',
  grant_window_unattested_link: 'flash_suppliable',
  grant_window_action_read: 'flash_suppliable',
} as const satisfies Record<GrantWindowRejectCode, NonRefutedRejectClass>

export const CAUSAL_GRANT_REJECT_CODES: OracleRejectCodes = {
  registry: 'causal-grant',
  kernel: KERNEL,
  host: {},
  refuted: {},
}
