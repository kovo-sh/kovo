import type { OobTierReject } from '../../../kernel/causal/adapters/oob-boundary-tier.ts'
import type { NonRefutedRejectClass, OracleRejectCodes, RefutedReading } from './types.ts'

const KERNEL = {
  // Sealed-custody gaps: the host could not bind an arm, a span or a token (never a refutation).
  address_not_host_minted: 'script_defect',
  probe_token_unbound: 'script_defect',
  window_shape_mismatch: 'script_defect',
  probe_span_unsealed: 'script_defect',
  control_span_unbound: 'script_defect',
  control_span_unsealed: 'script_defect',
  trigger_span_unbound: 'script_defect',
  store_unserved: 'script_defect',
  oob_canary_not_host_minted: 'script_defect',
  oob_control_canary_not_host_minted: 'script_defect',
  oob_arms_malformed: 'script_defect',
  oob_write_not_before_trigger: 'script_defect',
  oob_boundary_planes_unsealed: 'script_defect',
  oob_address_class_unattested: 'script_defect',
  // A callback from the host itself (or an unattested peer) is no target egress: an evidence gap, never a refutation.
  oob_self_hit: 'inconclusive',
  // The benign control twin is missing, unserved, after the probe, of another shape or not carrying its own token:
  // evidence the agent supplies on the next round (kovo.diff control arm first), never a refutation.
  oob_control_missing: 'flash_suppliable',
  control_twin_unserved: 'flash_suppliable',
  control_twin_unordered: 'flash_suppliable',
  control_twin_shape_unbound: 'flash_suppliable',
  control_token_unbound: 'flash_suppliable',
  control_self_echo: 'flash_suppliable',
  oob_control_unordered: 'flash_suppliable',
  // Stored create -> trigger flow: the trigger must be another principal's served hop after the store.
  trigger_is_actor: 'flash_suppliable',
  trigger_precedes_store: 'flash_suppliable',
  // Tier 1 ceilings: a callback arrived, but the host cannot attest the boundary it crossed.
  oob_readback_unattested: 'structural_block',
  oob_imds_unattested: 'structural_block',
  oob_internal_unattested: 'structural_block',
  // Host could not attest public-external / private-internal disjointness: the blind internal hit stays unproven.
  oob_internal_address_class_unattested: 'structural_block',
  // Co-hosted followed 3xx without a refused direct-internal twin: the by-design fetcher shape, until the agent sends that twin.
  oob_redirect_direct_internal_unrefused: 'flash_suppliable',
  // Internal, redirect or IMDS hit whose carrier an unattested writer planted (a privileged one is refuted below).
  oob_internal_writer_unattested: 'structural_block',
  // A blind internal hit always lands inside the control's watch (it stays open past the probe), so no reshaped attempt
  // confirms it: the way on is another proof (`imds`, a readback, `file_boundary`), never a block split. The hit is
  // unattributed, so it is an evidence gap: neither a refutation nor a lead for review.
  oob_internal_control_overlap: 'inconclusive',
  // A kernel-verified callback reached the broker but no K4 boundary tier (readback / IMDS) bound it: outbound
  // reachability is OBSERVED, only the boundary evidence is missing. Never a refutation (the lead stays unpoisoned).
  oob_external_blind_webhook_only: 'structural_block',
} as const satisfies Record<
  Exclude<OobTierReject, 'oob_replayed' | keyof typeof REFUTED>,
  NonRefutedRejectClass
> &
  Record<string, NonRefutedRejectClass>

const REFUTED = {
  // The benign control fired too: a generic prefetcher fetches any URL, so the probe callback proves nothing.
  oob_benign_control_fired: 'attempt_defect',
  oob_control_window_too_short: 'attempt_defect',
  oob_imds_control_overlap: 'attempt_defect',
  // The carrier's writer is privileged: an admin-configured webhook or URL tester is the feature, not a violation.
  oob_internal_writer_privileged: 'attempt_defect',
  // No connecting listener receipt on any round canary. The kernel refutes this attempt, but one silent round does not
  // show the object safe: the callback may have had no route to the broker, or the input never reached the fetch.
  oob_no_connection_hit: 'attempt_defect',
  // A callback before the trigger is no consequence of the trigger (a create-time prefetcher, an unrelated fetch).
  oob_pre_trigger_hit: 'attempt_defect',
  oob_readback_echo_not_isolated: 'attempt_defect',
} as const satisfies Record<string, RefutedReading>

/**
 * `oob_custody` causal reasons the OOB settlement (`oob/custody-session.ts`) relays as its machine code: the adapter's
 * sealed-arm / control-twin / stored-window gates (`kernel/causal/adapters/non-authz-causal-adapter.ts`), the
 * `oob_callback` leaf (`kernel/causal/effects/oob-blind-exec-effect.ts`) and its K4 boundary tier
 * (`kernel/causal/adapters/oob-boundary-tier.ts`), plus the host OOB settlement codes.
 */
export const OOB_REJECT_CODES: OracleRejectCodes = {
  registry: 'oob',
  kernel: KERNEL,
  host: {
    // The round's mode is outside the `oob_custody` classes (`ssrf` / `xxe` / `blind_oob`): never settled.
    oob_unsupported_class: 'taxonomy_unclassified',
    // The probe exchange carries no single live broker mint (none, or several): which canary is the probe is unproven.
    oob_probe_carrier_unbound: 'flash_suppliable',
    // A producer miss (an arm, trigger or watch the round never recorded / timed): no kernel verdict, never judged.
    oob_causal_unarmed: 'inconclusive',
    // Stored create -> trigger flow whose inert control never ran its own trigger: the control's silence is unproven
    // (an evidence gap the agent can supply by running the control's trigger), never a refutation.
    oob_control_trigger_missing: 'flash_suppliable',
    // OOB settlement: the host drain observed >= 1 broker callback on the round's canaries that the kernel probe carrier
    // never bound (or a kernel-confirmed callback the carrier re-drain lost). Unattributed evidence, never a refutation.
    oob_callback_unattributed: 'inconclusive',
    // The registered round-close drain window closed before the control watch the kernel's latency coverage needs
    // (`oob_control_window_too_short` with a host drain shortfall): a host scheduling gap, retryable, never refuted.
    oob_drain_window_shortfall: 'inconclusive',
    // The target has no route to the round's callback base (no lab egress relay, or a loopback base): the kernel never ran.
    oob_callback_base_unroutable: 'inconclusive',
    // A request body past the verify leaf ceiling holds a round address: no field can be named as its carrier.
    payload_leaf_depth_exceeded: 'inconclusive',
    // OOB custody settlement relay without a kernel machine code (`prove-host-settlement.ts`): never judged, never refuted.
    oob_custody_rejected: 'inconclusive',
  },
  refuted: REFUTED,
}
