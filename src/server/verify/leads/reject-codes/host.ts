import type { OracleRejectCodes } from './types.ts'

/** Host (non-kernel) prove / settlement / safety stage codes shared by every oracle family. */
export const HOST_REJECT_CODES: OracleRejectCodes = {
  registry: 'host',
  kernel: {},
  host: {
    verify_backend_unavailable: 'glue',
    selector_undecodable: 'glue',
    // A terminal prove round settled with no bound host fact log: host wiring, never a kernel refutation.
    fact_log_unbound: 'glue',
    // Prove-host settlement never reached a kernel verdict: the victim setup / canary plumbing broke (a non-2xx setup,
    // an untransmitted or mis-owned canary) or settlement transport failed. Host glue, never a refutation (no poison).
    setup_rejected_non2xx: 'glue',
    victim_canary_handle_not_transmitted: 'glue',
    victim_owner_not_tenant_attributed: 'glue',
    victim_canary_not_owner_sent: 'glue',
    formatted_victim_canary_read_only: 'glue',
    missing_host_victim_canary: 'glue',
    settlement_transport_error: 'glue',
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
  },
  refuted: {},
}
