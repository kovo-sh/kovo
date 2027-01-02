import type { HeaderContractRejectCode } from '../../../kernel/oracles/header-contract.ts'
import type { NonRefutedRejectClass, OracleRejectCodes } from './types.ts'

const KERNEL = {
  // BH71 header_contract open_redirect: the round transcript is not host evidence holding both arms (never a lead);
  // a control on another object address, or a round holding any exchange besides the two arms, is re-sendable in a
  // fresh round (never evidence the target is safe).
  redirect_transcript_missing_arms: 'script_defect',
  redirect_transcript_unwitnessed: 'script_defect',
  redirect_control_object_mismatch: 'flash_suppliable',
  redirect_round_exchange_outside_arms: 'flash_suppliable',
  redirect_canary_scan_budget_exceeded: 'flash_suppliable',
  redirect_control_before_variant: 'flash_suppliable',
  // OPEN-REDIRECT-CSRF-POST-FP: an unsafe-method variant carrying an anti-forgery header or a session, or one no HTML
  // form can submit (non-POST, non-form body, custom header), is a self-redirect; resendable as a credential-free form POST.
  redirect_unsafe_method_csrf_protected: 'flash_suppliable',
  redirect_unsafe_method_not_form_deliverable: 'flash_suppliable',
  // A GET / HEAD variant that sent a request body is not what a link navigation delivers; resend it bodiless.
  redirect_navigation_body_undeliverable: 'flash_suppliable',
  // A GET arm that sent a header no followed link carries (bearer token, API key, custom header); resend it without.
  redirect_navigation_header_undeliverable: 'flash_suppliable',
  // JUDGE-C-REDIRECT-STORED: a stored-redirect round outside control -> one canary write -> identical GET trigger by a
  // principal sharing no session with the writer is resendable in a fresh round (never evidence the target is safe).
  redirect_stored_trigger_not_navigation: 'flash_suppliable',
  redirect_stored_control_not_trigger_twin: 'flash_suppliable',
  redirect_stored_write_out_of_order: 'flash_suppliable',
  redirect_stored_write_missing_canary: 'flash_suppliable',
  redirect_stored_same_session: 'flash_suppliable',
  // R3-05 review: writer privilege is not host-declared, so an authenticated writer (an admin configuring a
  // site-wide redirect looks the same) never plants the target; resend the write credential-free.
  redirect_stored_writer_undeclared: 'flash_suppliable',
  // Gap 2B W1-K-LiveNav (`kernel/support/redirect-live-nav.ts`): a live two-lease navigation transcript a host-produced
  // response preceded, one leaving a script-activated (click-through) document, arms whose non-entry actions differ,
  // or a userinfo navigation URL proves nothing either way; resend in a fresh round without them.
  redirect_browser_host_intervened: 'flash_suppliable',
  redirect_requires_interstitial_user_activation: 'flash_suppliable',
  redirect_arm_action_mismatch: 'flash_suppliable',
  redirect_browser_nav_userinfo_ambiguous: 'flash_suppliable',
  // Gap 2B Track 5A (`kernel/support/redirect-live-submit-nav.ts`): a post-submit script-page transcript whose
  // navigation Chromium did not report as script-initiated, was refused for anything but its off-grant origin, did
  // not follow a delivered same-origin 2xx submit with no input after it, whose actions name the canary, or whose
  // control did not deliver the same submits proves nothing either way; resend in a fresh round without them.
  redirect_live_submit_canary_in_actions: 'flash_suppliable',
  redirect_live_submit_nav_not_off_grant: 'flash_suppliable',
  redirect_live_submit_nav_not_script_initiated: 'flash_suppliable',
  redirect_live_submit_no_submit_response: 'flash_suppliable',
  redirect_live_submit_input_after_delivery: 'flash_suppliable',
  redirect_live_submit_control_mismatch: 'flash_suppliable',
  // DJ-SSM S2: a live render that never navigated to the canary origin (or a control render that did), an unreadable
  // or non-redirecting variant document is often a redirect that only follows a form submit: resendable as a
  // post-submit script-page round (never evidence the target is safe, never a lead).
  redirect_browser_variant_no_navigation: 'flash_suppliable',
  redirect_browser_control_navigates_to_canary: 'flash_suppliable',
  redirect_browser_nav_not_canary_origin: 'flash_suppliable',
  redirect_browser_nav_document_unreadable: 'flash_suppliable',
  redirect_variant_not_3xx: 'flash_suppliable',
} as const satisfies Record<HeaderContractRejectCode, NonRefutedRejectClass> &
  Record<string, NonRefutedRejectClass>

/** `header_contract` oracle reject codes (`kernel/oracles/header-contract.ts`). */
export const HEADER_CONTRACT_REJECT_CODES: OracleRejectCodes = {
  registry: 'header-contract',
  kernel: KERNEL,
  host: {
    // header_contract settlement (`projector/builders/header-contract.ts`): missing arms or host-minted redirect / CORS
    // canary, or a kernel relay without a machine code; never judged (never a refutation).
    header_contract_rejected: 'inconclusive',
    missing_header_contract_arms: 'inconclusive',
    missing_redirect_canary: 'inconclusive',
    missing_cors_canary_origin: 'inconclusive',
    // A root script page navigated in a round judged on its kovo.http arms: its traffic is outside the kernel's round
    // transcript, so the round proves nothing either way; resendable in a fresh round without script pages.
    redirect_http_arms_side_page: 'flash_suppliable',
    // Script-page arms the host could not pair (`prove-live-nav-arms.ts`: a side page, no benign same-path control page
    // after the canary entry, an entry not sealed whole): resendable in a fresh two-page round.
    redirect_live_script_side_page: 'flash_suppliable',
    redirect_live_script_control_page_missing: 'flash_suppliable',
    redirect_live_script_entry_unsealed: 'flash_suppliable',
  },
  refuted: {},
}
