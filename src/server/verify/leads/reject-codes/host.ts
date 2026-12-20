import type { OracleRejectCodes, RetryDispositionRegistry } from './types.ts'

/** Host (non-kernel) prove / settlement / safety stage codes shared by every oracle family. */
export const HOST_REJECT_CODES: OracleRejectCodes = {
  registry: 'host',
  kernel: {},
  host: {
    verify_backend_unavailable: 'glue',
    selector_undecodable: 'glue',
    // A terminal prove round settled with no bound host fact log: host wiring, never a kernel refutation.
    fact_log_unbound: 'glue',
    // Prove-host settlement never reached a kernel verdict: the owner setup / canary plumbing broke (a non-2xx setup,
    // an untransmitted or mis-owned canary) or settlement transport failed. Host glue, never a refutation (no poison).
    setup_rejected_non2xx: 'glue',
    victim_canary_handle_not_transmitted: 'glue',
    victim_owner_not_tenant_attributed: 'glue',
    victim_canary_not_owner_sent: 'glue',
    missing_host_victim_canary: 'glue',
    settlement_transport_error: 'glue',
    // The settlement-phase clock (operator timeout, a shorter exclusive barrier hold, a lost hold, or the run's
    // cancellation) ended settlement before any kernel verdict: a budget end, never host glue and never a refutation.
    settlement_phase_ended: 'inconclusive',
    // The host's complete planted-row auto-matrix sweep of an owner readback read no wire leak: nothing reached the
    // kernel (a clean pre-kernel sweep), never a refutation and never a missing-owner-anchor glue failure.
    auto_matrix_no_wire_leak: 'inconclusive',
    // A window-sensitive round's exclusive origin quiesce lease stayed contested past the barrier's wait ceiling: the round
    // never ran (no unleased setup), a host scheduling artifact like throttling — never a refutation.
    quiesce_lease_contested: 'glue',
    body_destructive_mutation: 'safety_blocked_destructive',
    destructive_payload: 'safety_blocked_destructive',
    // C20 W0: transient throttling is a host scheduling artifact, not a kernel refutation (never poisons escrow).
    throttled_429: 'glue',
    throttled_503: 'glue',
    tier3_approval_required: 'safety_blocked_destructive',
    tier3_redirect_approval_required: 'safety_blocked_destructive',
    // Universal `kovo-run --prove`: >= 2 oracle ids confirmed the same transcript (fail closed, never a refutation),
    // or no oracle admits the round (the script marks its probe with kovo.prove / adds a typed witness).
    ambiguous_multi_oracle: 'inconclusive',
    universal_no_candidate: 'flash_suppliable',
  },
  refuted: {},
}

/** C74 M7: retry dispositions of this registry's codes (coaching category only; never gates a prove round). */
export const HOST_RETRY_DISPOSITIONS: RetryDispositionRegistry = {
  registry: 'host',
  codes: {
    // C20 W0: transient throttling: the same script may settle on an unchanged re-run.
    throttled_429: 'transient_glue',
    throttled_503: 'transient_glue',
  },
}
