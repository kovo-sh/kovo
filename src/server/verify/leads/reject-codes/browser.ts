import type { NonRefutedRejectClass, OracleRejectCodes } from './types.ts'

/**
 * Host custody gaps of `prove-browser-exec-settlement.ts` raised BEFORE the kernel judges the claim: the round named
 * no single probe / attributable executing page / attributable writer, or its counted callbacks lack frame provenance
 * (`inconclusive`: never judged, never refuted); a probe armed with a nonce the host never minted is `integrity`.
 * A clean twin that saw a concurrent (unsettled) armed nonce of the run fire is a quiesce breach (`inconclusive`).
 * The host twin controls fail closed on their own codes: a stored clean twin whose request fingerprint drifts from
 * the probe's (B3), and a reflected probe's inert-mint control that also fired or could not run conclusively (B4).
 * The causal producer (`prove-causal-browser-exec-producer.ts`) names what it could not arm: no clean twin, a navigation
 * whose WireTap document load the round's sealed ledger never recorded, or a stored round without a recorded write;
 * a judged class outside `xss_stored` / `xss_reflected` / `xss_dom` is never settled (`taxonomy_unclassified`).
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
  // An armed visit was never observed settled (budget closed / settle cycle unreadable): its silent binding proves nothing.
  browser_exec_probe_hydration_unsettled: 'inconclusive',
  browser_exec_twin_hydration_unsettled: 'inconclusive',
  // A live page's own script surface (route handler, nonce-carrying URL or typed value) could have delivered the nonce.
  browser_exec_live_witness_self_tainted: 'integrity',
  browser_exec_unsupported_class: 'taxonomy_unclassified',
  browser_exec_clean_twin_missing: 'flash_suppliable',
  browser_exec_probe_load_unsealed: 'inconclusive',
  browser_exec_twin_load_unsealed: 'inconclusive',
  browser_exec_stored_write_missing: 'inconclusive',
  browser_exec_stored_write_unrecorded: 'inconclusive',
  // DJ-CBR-1a Mode-2 message delivery: an executing cross-site round whose message receipt, single executing frame,
  // request-lossless CDP ledger or host replay twin (run, non-vacuous) the host could not seal is never judged.
  browser_exec_message_unwitnessed: 'inconclusive',
  browser_exec_message_frame_ambiguous: 'inconclusive',
  browser_exec_message_ledger_lossy: 'inconclusive',
  browser_exec_message_twin_unrun: 'inconclusive',
  browser_exec_message_twin_vacuous: 'inconclusive',
} as const satisfies Record<string, NonRefutedRejectClass>

/** Codes the browser-exec settlement may reject with before the kernel runs (a compile error for anything else). */
export type BrowserExecSettlementRejectCode = keyof typeof HOST

/**
 * `browser_exec` (XSS) causal reasons the settlement relays as its machine code (`relayBrowserExecCausal`): the
 * Playwright custody gate (`kernel/causal/adapters/browser-exec-parity.ts`) and the `browser_sink` leaf
 * (`kernel/causal/effects/browser-sink-effect.ts`). Any other kernel refusal relays its causal stage code.
 */
export const BROWSER_REJECT_CODES: OracleRejectCodes = {
  registry: 'browser',
  kernel: {
    sink_custody_malformed: 'integrity',
    witness_nonce_mismatch: 'integrity',
    probe_frame_load_unbound: 'integrity',
    clean_twin_load_unbound: 'integrity',
    clean_twin_unsealed: 'integrity',
    stored_write_unsealed: 'integrity',
    execution_write_mismatch: 'integrity',
    stored_nonce_not_host_minted: 'integrity',
    // C55-K5: host custody gaps (callback tuples / declared writer privilege / viewer persona never attested): a Tier 1 ceiling.
    executing_context_unattested: 'structural_block',
    // The host attestor binding was never installed: a Tier 1 ceiling, never an application refutation.
    probe_binding_absent: 'structural_block',
    clean_twin_binding_absent: 'structural_block',
    // A sealed write / twin load the wire never credits as served (e.g. a PRG `303` write folds to a redirect): the
    // round is unproven: a Tier 1 ceiling, never a refutation of the sink.
    stored_write_unserved: 'structural_block',
    clean_twin_unserved: 'structural_block',
    xss_stored_writer_undeclared: 'flash_suppliable',
    viewer_not_attested_persona: 'flash_suppliable',
    // A callback from another origin than the frame load's (e.g. a Mode-2 canary page invoking the binding itself):
    // the executing origin was never observed, so the lead stays open (never refuted).
    witness_origin_mismatch: 'inconclusive',
    // DJ-CBR-1a `messageGate` / `browser_sink` message custody gaps (host-sealed receipts malformed or unbound).
    message_delivery_malformed: 'integrity',
    message_sender_not_canary: 'integrity',
    message_receipt_unbound: 'integrity',
    message_witness_unbound: 'integrity',
    execution_delivery_mismatch: 'integrity',
    // The twin channel never delivered its inert token: the control is vacuous, never a refutation.
    message_twin_vacuous: 'inconclusive',
  },
  host: HOST,
  refuted: {
    binding_not_invoked: 'target_safe',
    witness_not_isolated_binding: true,
    witness_out_of_navigation: true,
    sink_nonce_weak: true,
    compact_nonce_not_host_minted: true,
    clean_twin_not_independent: true,
    clean_twin_fired: true,
    clean_twin_injected: true,
    clean_twin_load_carries_payload: true,
    // The clean twin rendered another page (origin / operation) than the one the variant input executed in.
    clean_twin_not_same_page: true,
    // C55-K5: opaque (`CSP: sandbox` / sandboxed iframe) or foreign executing context; frame of another page.
    executing_context_origin_mismatch: true,
    executing_frame_off_page: true,
    reflected_navigation_lacks_payload: true,
    reflected_load_lacks_payload: true,
    stored_render_carries_payload: true,
    stored_write_lacks_sink_nonce: true,
    anon_writer_credentialed: true,
    // C55-K5: privileged-role authoring of rendered HTML / SVG / template content is the feature, not XSS.
    xss_stored_privileged_writer: true,
    // 3k3 stored view: twin before write before view, the twin the viewer's own visit, writer != viewer.
    clean_twin_after_sink_write: true,
    frame_precedes_sink_write: true,
    clean_twin_not_viewer: true,
    frame_is_writer_self_render: true,
    // DJ-CBR-1a message delivery: an untrusted / same-site / opaque-receiver message, execution in another frame,
    // a message without the nonce, a nonce on the frame URL / fragment / name / load, or execution before receipt.
    message_untrusted: true,
    message_sender_not_cross_site: true,
    message_receiver_origin_mismatch: true,
    message_receipt_frame_unbound: true,
    message_lacks_sink_nonce: true,
    message_probe_carries_nonce: true,
    message_probe_load_carries_nonce: true,
    message_host_order_broken: true,
  },
}
