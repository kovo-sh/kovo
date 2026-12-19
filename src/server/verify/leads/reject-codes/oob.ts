import type { OracleRejectCodes } from './types.ts'

/** `oob_custody` oracle reject codes (`kernel/oracles/oob-custody.ts`) plus its host OOB settlement code. */
export const OOB_REJECT_CODES: OracleRejectCodes = {
  registry: 'oob',
  kernel: {
    oob_unsupported_class: 'taxonomy_unclassified',
    oob_missing_inert_control: 'flash_suppliable',
    // Stored create -> trigger flow whose inert control never ran its own trigger: the control's silence is unproven
    // (an evidence gap the agent can supply by running the control's trigger), never a refutation.
    oob_control_trigger_missing: 'flash_suppliable',
    oob_hmac_unverified: 'integrity',
    oob_run_mismatch: 'integrity',
    oob_token_minted_after_send: 'integrity',
    oob_malformed_input: 'integrity',
    oob_readback_unattested: 'integrity',
    oob_imds_unattested: 'integrity',
    oob_internal_unattested: 'integrity',
    // Host could not attest public-external / private-internal disjointness: the blind internal hit stays unproven.
    oob_internal_address_class_unattested: 'integrity',
    // Co-hosted followed 3xx without a refused direct-internal twin: the by-design fetcher shape, an evidence gap only.
    oob_redirect_direct_internal_unrefused: 'integrity',
    // Blind disjoint internal_hit whose carrier a privileged (by-design admin webhook) or unattested writer planted.
    oob_internal_writer_privileged: 'integrity',
    oob_internal_writer_unattested: 'integrity',
    // A kernel-verified callback reached the broker but no K4 boundary tier (readback / IMDS) bound it: outbound
    // reachability is OBSERVED, only the boundary evidence is missing. Never a refutation (the lead stays unpoisoned).
    oob_external_blind_webhook_only: 'integrity',
  },
  host: {
    // OOB settlement: the host drain observed >= 1 broker callback on the round's canaries that the kernel probe carrier
    // never bound (or a kernel-confirmed callback the carrier re-drain lost). Unattributed evidence, never a refutation.
    oob_callback_unattributed: 'integrity',
    // OOB custody settlement relay without a kernel machine code (`prove-host-settlement.ts`): never judged, never refuted.
    oob_custody_rejected: 'inconclusive',
  },
  refuted: {
    oob_control_not_independent: true,
    oob_control_not_structural_twin: true,
    oob_control_token_unverified: true,
    oob_control_window_too_short: true,
    oob_dns_only: true,
    oob_imds_control_overlap: true,
    oob_inert_control_fetched: true,
    oob_internal_control_overlap: true,
    oob_no_hit: true,
    oob_readback_echo_not_isolated: true,
    oob_token_mismatch: true,
  },
}
