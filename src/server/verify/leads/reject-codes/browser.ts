import type { NonRefutedRejectClass, OracleRejectCodes } from './types.ts'

/**
 * Host custody gaps of `prove-browser-exec-settlement.ts` raised BEFORE the kernel judges the claim: the round named
 * no single probe / attributable executing page / attributable writer, or its counted callbacks lack frame provenance
 * (`inconclusive`: never judged, never refuted); a probe armed with a nonce the host never minted is `integrity`.
 * A clean twin that saw a concurrent (unsettled) armed nonce of the run fire is a quiesce breach (`inconclusive`).
 * The host twin controls fail closed on their own codes: a stored clean twin whose request fingerprint drifts from
 * the probe's (B3), and a reflected probe's inert-mint control that also fired or could not run conclusively (B4).
 */
const HOST = {
  browser_exec_ambiguous_role: 'inconclusive',
  browser_exec_twin_parity_drift: 'inconclusive',
  browser_exec_inert_control_fired: 'inconclusive',
  browser_exec_inert_control_unrun: 'inconclusive',
  browser_exec_missing_probe_navigation: 'inconclusive',
  browser_exec_nonce_not_minted: 'inconclusive',
  browser_exec_nonce_not_host_minted: 'integrity',
  browser_exec_clean_twin_nonce_mismatch: 'inconclusive',
  browser_exec_callback_provenance_missing: 'inconclusive',
  browser_exec_executing_page_unattributed: 'inconclusive',
  browser_exec_write_actor_ambiguous: 'inconclusive',
  browser_exec_twin_quiesce_breach: 'inconclusive',
  // A live page's own script surface (route handler, nonce-carrying URL or typed value) could have delivered the nonce.
  browser_exec_live_witness_self_tainted: 'integrity',
} as const satisfies Record<string, NonRefutedRejectClass>

/** Codes the browser-exec settlement may reject with before the kernel runs (a compile error for anything else). */
export type BrowserExecSettlementRejectCode = keyof typeof HOST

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
    // C55-K5: host custody gaps (callback tuples / twin WireTap document / declared writer privilege never attested).
    xss_executing_context_unattested: 'integrity',
    xss_clean_twin_document_unattested: 'flash_suppliable',
    xss_stored_writer_undeclared: 'flash_suppliable',
  },
  host: HOST,
  refuted: {
    xss_binding_not_invoked: true,
    xss_clean_twin_binding_absent: true,
    xss_clean_twin_fired: true,
    xss_clean_twin_injected: true,
    xss_clean_twin_not_same_page: true,
    // C-BIND-2D browser_exec: clean twin navigated another origin than the target.
    xss_clean_twin_origin_unbound: true,
    xss_clean_twin_persona_mismatch: true,
    // C55-K5: twin document is another page than the one the variant input executed in.
    xss_clean_twin_document_mismatch: true,
    // C55-K5: opaque (`CSP: sandbox` / sandboxed iframe) or foreign executing context; frame of another page.
    xss_executing_context_origin_mismatch: true,
    xss_executing_frame_off_page: true,
    xss_no_sink_witness: true,
    xss_not_isolated_binding: true,
    xss_origin_mismatch: true,
    xss_probe_binding_absent: true,
    // Lead admission only (never a lead): raw reflection with no executing-sink witness.
    xss_raw_reflection_only: true,
    xss_reflected_navigation_lacks_payload: true,
    xss_stored_missing_write: true,
    xss_stored_not_after_write: true,
    xss_stored_persona_missing: true,
    // C55-K5: privileged-role authoring of rendered HTML / SVG / template content is the feature, not XSS.
    xss_stored_privileged_writer: true,
    xss_stored_render_carries_payload: true,
    xss_stored_same_context: true,
    xss_stored_self_render: true,
    xss_weak_nonce: true,
    xss_witness_out_of_navigation: true,
  },
}
