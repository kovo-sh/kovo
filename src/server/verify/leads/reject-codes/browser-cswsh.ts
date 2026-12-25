import type { BrowserCswshRejectCode } from '../../../kernel/oracles/browser-cswsh.ts'
import type { NonRefutedRejectClass, OracleRejectCodes, RefutedReading } from './types.ts'

const REFUTED = {
  cswsh_unauth_twin_disclosed: true,
  cswsh_unauth_twin_changed_state: true,
} as const satisfies Partial<Record<BrowserCswshRejectCode, RefutedReading>>

const KERNEL = {
  cswsh_malformed_input: 'integrity',
  cswsh_custody_unsealed: 'integrity',
  cswsh_session_unsealed: 'integrity',
  cswsh_frames_truncated: 'integrity',
  cswsh_canary_not_cross_site: 'flash_suppliable',
  cswsh_initiator_unbound: 'flash_suppliable',
  cswsh_ambient_cookie_unattested: 'flash_suppliable',
  cswsh_samesite_blocks: 'inconclusive',
  cswsh_not_upgraded: 'inconclusive',
  cswsh_weak_canary: 'flash_suppliable',
  cswsh_canary_echo: 'flash_suppliable',
  cswsh_no_disclosure: 'inconclusive',
  cswsh_host_order_broken: 'flash_suppliable',
  cswsh_no_state_change: 'inconclusive',
  cswsh_missing_unauth_twin: 'flash_suppliable',
  cswsh_unauth_twin_invalid: 'flash_suppliable',
  // Socket attribution (P0 78ab731fb5c4): the script can move its other requests out of the evidence window, or
  // send a client frame; an unplaced round request is a host recording gap. None refutes the claim.
  cswsh_traffic_interleaved: 'flash_suppliable',
  cswsh_idle_socket: 'flash_suppliable',
  cswsh_traffic_unplaced: 'integrity',
} as const satisfies Record<
  Exclude<BrowserCswshRejectCode, keyof typeof REFUTED>,
  NonRefutedRejectClass
>

/**
 * `browser_cswsh` oracle reject codes (`kernel/oracles/browser-cswsh.ts`). Codes that fold an unreadable or
 * indeterminate fact into a target-behaviour reading (SameSite policy, refused handshake, no disclosure, unchanged
 * state) never refute; only a credential-free twin socket that also disclosed the canary or also changed the protected
 * state (no principal_b authority exercised) refutes the claim.
 */
export const BROWSER_CSWSH_REJECT_CODES: OracleRejectCodes = {
  registry: 'browser-cswsh',
  kernel: KERNEL,
  host: {
    cswsh_socket_overflow: 'integrity',
    cswsh_socket_count: 'flash_suppliable',
    cswsh_handshake_unsettled: 'flash_suppliable',
    cswsh_socket_unsettled: 'integrity',
    cswsh_missing_evidence: 'flash_suppliable',
  },
  refuted: REFUTED,
}
