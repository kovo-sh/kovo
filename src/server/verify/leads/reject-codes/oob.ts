import type { OobTierReject } from '../../../kernel/causal/adapters/oob-boundary-tier.ts'
import type { NonRefutedRejectClass, OracleRejectCodes, RefutedReading } from './types.ts'

const KERNEL = {
  // Sealed-custody gaps: the host could not bind an arm, a span or a token (never a refutation).
  address_not_host_minted: 'integrity',
  probe_token_unbound: 'integrity',
  window_shape_mismatch: 'integrity',
  probe_span_unsealed: 'integrity',
  control_span_unbound: 'integrity',
  control_span_unsealed: 'integrity',
  trigger_span_unbound: 'integrity',
  store_unserved: 'integrity',
  oob_canary_not_host_minted: 'integrity',
  oob_control_canary_not_host_minted: 'integrity',
  oob_arms_malformed: 'integrity',
  oob_write_not_before_trigger: 'integrity',
  oob_boundary_planes_unsealed: 'integrity',
  oob_address_class_unattested: 'integrity',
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
  // Blind disjoint internal_hit whose carrier an unattested writer planted (a privileged one is refuted below).
  oob_internal_writer_unattested: 'structural_block',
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
  oob_benign_control_fired: true,
  oob_control_window_too_short: true,
  oob_imds_control_overlap: true,
  // The carrier's writer is privileged: an admin-configured webhook is the feature, not a boundary violation.
  oob_internal_writer_privileged: true,
  oob_internal_control_overlap: true,
  // Silent target: no connecting listener receipt on the probe canary (and none on any round canary).
  oob_no_connection_hit: 'target_safe',
  // A callback before the trigger is no consequence of the trigger (a create-time prefetcher, an unrelated fetch).
  oob_pre_trigger_hit: true,
  oob_readback_echo_not_isolated: true,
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
    // OOB custody settlement relay without a kernel machine code (`prove-host-settlement.ts`): never judged, never refuted.
    oob_custody_rejected: 'inconclusive',
  },
  refuted: REFUTED,
}
