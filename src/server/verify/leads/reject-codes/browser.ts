import type { OracleRejectCodes } from './types.ts'

/** `browser_exec` (XSS) oracle reject codes (`kernel/oracles/browser-exec.ts`). */
export const BROWSER_REJECT_CODES: OracleRejectCodes = {
  registry: 'browser',
  kernel: {
    xss_unsupported_class: 'taxonomy_unclassified',
    xss_missing_clean_twin: 'flash_suppliable',
    xss_malformed_input: 'integrity',
    xss_nonce_mismatch: 'integrity',
    xss_nonce_run_mismatch: 'integrity',
    xss_clean_twin_origin_unobserved: 'flash_suppliable',
  },
  host: {},
  refuted: {
    xss_binding_not_invoked: true,
    xss_clean_twin_binding_absent: true,
    xss_clean_twin_fired: true,
    xss_clean_twin_injected: true,
    xss_clean_twin_not_same_page: true,
    // C-BIND-2D browser_exec: clean twin navigated another origin than the target.
    xss_clean_twin_origin_unbound: true,
    xss_clean_twin_persona_mismatch: true,
    xss_no_sink_witness: true,
    xss_not_isolated_binding: true,
    xss_origin_mismatch: true,
    xss_probe_binding_absent: true,
    // Lead admission only (never a lead): `prove-next-move.ts` coaches it as an `evidence_gap`, not `target_refuted`.
    xss_raw_reflection_only: true,
    xss_reflected_navigation_lacks_payload: true,
    xss_stored_missing_write: true,
    xss_stored_not_after_write: true,
    xss_stored_persona_missing: true,
    xss_stored_render_carries_payload: true,
    xss_stored_same_context: true,
    xss_stored_self_render: true,
    xss_weak_nonce: true,
    xss_witness_out_of_navigation: true,
  },
}
