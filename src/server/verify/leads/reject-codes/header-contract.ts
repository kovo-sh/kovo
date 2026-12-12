import type { OracleRejectCodes } from './types.ts'

/** `header_contract` oracle reject codes (`kernel/oracles/header-contract.ts`). */
export const HEADER_CONTRACT_REJECT_CODES: OracleRejectCodes = {
  registry: 'header-contract',
  kernel: {
    // BH71 header_contract open_redirect: the round transcript is not host evidence holding both arms (never a lead);
    // a control on another object address, or a round holding any exchange besides the two arms, is re-sendable in a
    // fresh round (never evidence the target is safe).
    redirect_transcript_missing_arms: 'integrity',
    redirect_transcript_unwitnessed: 'integrity',
    redirect_control_object_mismatch: 'flash_suppliable',
    redirect_round_exchange_outside_arms: 'flash_suppliable',
    redirect_canary_scan_budget_exceeded: 'flash_suppliable',
    redirect_control_before_variant: 'flash_suppliable',
    // OPEN-REDIRECT-CSRF-POST-FP: an unsafe-method variant carrying an anti-forgery header or a session, or one no HTML
    // form can submit (non-POST, non-form body, custom header), is a self-redirect; resendable as a credential-free form POST.
    redirect_unsafe_method_csrf_protected: 'flash_suppliable',
    redirect_unsafe_method_not_form_deliverable: 'flash_suppliable',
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
  },
  host: {
    // header_contract settlement (`prove-nonauthz-extra-settlement.ts`): missing arms or host-minted redirect / CORS
    // canary, or a kernel relay without a machine code; never judged (never a refutation).
    header_contract_rejected: 'inconclusive',
    missing_header_contract_arms: 'inconclusive',
    missing_redirect_canary: 'inconclusive',
    missing_cors_canary_origin: 'inconclusive',
  },
  refuted: {},
}
