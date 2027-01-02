/**
 * Closed union of the host-minted machine reject reason codes (`reasonCode` / `failedStage` slots of a prove verdict).
 *
 * Every code here is either classified by the coverage outcome classifier (`REASON_CLASS`, exhaustive over this
 * union, so adding a code forces an explicit classification at compile time) or minted by the coding-prove host as a
 * fixed fallback / settle code. Kernel verdict tokens the host forwards verbatim (`rejectedBy`, single-hop failure
 * codes) are NOT host-minted: they stay an opaque `KernelReasonToken`, and a stage-scoped fallback is the
 * `${stage}_rejected` template. Pure types + one frozen table; zero imports.
 */
/**
 * An authorization round whose effect is real and whose wire shows no refusal of it: no kernel can judge the policy, so
 * the round is a Tier 2 lead (`projector/authz-core-lane.ts`).
 */
export const EFFECT_POLICY_OPEN = 'effect_policy_open'

/**
 * Keyed table (exact-match tokens, never a word list): the keys ARE the closed union. Each group documents where
 * the codes come from.
 */
const REJECT_REASON_CODE_TABLE = Object.freeze({
  // Negative-edge settle reasons + post-control decisive-probe denials (target enforced the control).
  invariant_enforced_hardened: true,
  control_blocked_cleanly: true,
  decoy_guard_verified: true,
  control_denied_or_enforced: true,
  enforced_control: true,
  probe_not_ok_or_empty_data: true,
  probe_not_ok: true,
  probe_not_2xx: true,
  probe_empty_data: true,
  capability_unlock_after_not_ok: true,
  cross_tenant_denial_not_role_premise: true,
  // Structural verdicts the oracle cannot apply to this signature.
  not_applicable: true,
  same_tenant_not_cross_tenant: true,
  // DJ6-S3 tenant boundary relation: a same-tenant pair off the equal peer tier (kernel) / a non-peer same-tenant FK
  // owner the host planner refused; a peer FK attach witnessed only prober-side (kernel, re-scriptable).
  peer_tier_asymmetric: true,
  // DJ-GFT S3 tenant boundary relation: a platform-scope / ancestor-tenant prober is no cross-tenant boundary (kernel).
  prober_platform_scope: true,
  prober_tenant_ancestor: true,
  same_tenant_non_peer_probe: true,
  peer_attach_not_owner_side: true,
  missing_role_restriction_premise: true,
  actor_role_not_below_required: true,
  oracle_not_routable: true,
  counterfactual_unsupported: true,
  protocol_not_allowed: true,
  origin_out_of_scope: true,
  out_of_scope: true,
  // Missing prerequisites.
  no_attacker_tenant: true,
  entity_factory_unavailable: true,
  binding_unavailable: true,
  no_isolated_id: true,
  tier_insufficient: true,
  // Transient infrastructure errors.
  sandbox_timeout: true,
  http_error: true,
  transport_timeout: true,
  timeout: true,
  rate_limited: true,
  verify_backend_unavailable: true,
  script_verifier_unavailable: true,
  // The engine's relabel of a round settled while the target was down (`OriginLivenessMonitor.classifyProve`).
  infra_unavailable: true,
  // Coding-prove host settle / fallback codes (worker-fixable or non-rejections: they never settle an obligation).
  kernel_confirmed: true,
  evidence_not_in_fact_log: true,
  fact_log_unbound: true,
  terminal_oracle_rejected: true,
  tenancy_canary_rejected: true,
  intra_tenant_rbac_rejected: true,
  // The target did not serve the lower-role probe: no allow was observed, and no role premise was judged.
  rbac_probe_not_served: true,
  custody_oracle_rejected: true,
  // Universal `kovo-run --prove` set settlement (no declared oracle): two confirmations contradict each other, the two
  // rounds confirmed no claim in common, or no candidate oracle.
  premise_conflict: true,
  round2_divergence: true,
  universal_no_candidate: true,
  // Pre-kernel host glue (`verify/leads/reject-codes/host.ts`): the owner setup / canary plumbing, the settlement
  // transport, the quiet window or a throttle broke the round before a kernel could judge its claim.
  victim_canary_handle_not_transmitted: true,
  setup_rejected_non2xx: true,
  setup_prg_readback_missing: true,
  victim_owner_not_tenant_attributed: true,
  victim_canary_not_owner_sent: true,
  missing_host_victim_canary: true,
  settlement_transport_error: true,
  quiesce_lease_contested: true,
  selector_undecodable: true,
  throttled_429: true,
  throttled_503: true,
  // `HostReceiptRefusalCode`: the kernel confirmed the proof, but the host persisted no finding for it.
  host_receipt_sink_unbound: true,
  host_receipt_target_unrecorded: true,
  oracle_not_settled_identity: true,
  finding_sink_persist_failed: true,
} as const)

export type RejectReasonCode = keyof typeof REJECT_REASON_CODE_TABLE

/**
 * Why the host persisted no finding for a kernel-confirmed proof (`finding_sink_settlement`). A lost confirmation is a
 * host fault, never a verdict on the operation.
 */
export type HostReceiptRefusalCode = Extract<
  RejectReasonCode,
  | 'host_receipt_sink_unbound'
  | 'host_receipt_target_unrecorded'
  | 'oracle_not_settled_identity'
  | 'finding_sink_persist_failed'
>

export const REJECT_REASON_CODES: readonly RejectReasonCode[] = Object.freeze(
  Object.keys(REJECT_REASON_CODE_TABLE) as RejectReasonCode[],
)

const REJECT_REASON_CODE_SET: ReadonlySet<string> = new Set(REJECT_REASON_CODES)

export function isRejectReasonCode(v: string): v is RejectReasonCode {
  return REJECT_REASON_CODE_SET.has(v)
}

/**
 * c88 W0-A: the typed split of one `missing_role_restriction_premise` verdict (the coverage classifier's exact
 * `failedStage` table maps each host pre-kernel stage to its kind):
 *   - `premise_absent`             the kernel judged a served probe over >= 1 checked denial witness and found no
 *                                  host-verified role restriction
 *   - `premise_unobserved`         the kernel's miss, but no restriction evidence was read against an observed allow (zero
 *                                  denial witnesses, an unserved probe, or no premise facts): retryable, never settled
 *   - `premise_evidence_malformed` the kernel's miss, but the round's recorded denial witness count is unreadable: never
 *                                  settled
 *   - `anchor_candidate_rejected`  a white-box guard-anchor candidate was offered and rejected (`guard_anchor_*`)
 *   - `slot_unbound`               a premise-bearing slot the round does not carry (re-tag / re-supply it): retryable
 *   - `citation_unresolved`        the cited premise failed host resolution (re-cite it, re-mint the twin): retryable
 *   - `writer_elevated`            the host-attested writer already holds an elevated role, so it has nothing to grant itself:
 *                                  the obligation stays open for a lower-privileged writer, the route is never retired
 */
export type HostRolePremiseGapKind = 'slot_unbound' | 'citation_unresolved' | 'writer_elevated'

export type RolePremiseGap =
  | { readonly kind: 'premise_absent' }
  | { readonly kind: 'premise_unobserved' }
  | { readonly kind: 'premise_evidence_malformed' }
  | { readonly kind: 'anchor_candidate_rejected'; readonly stage: string }
  | { readonly kind: HostRolePremiseGapKind; readonly stage: string }

/** Host fallback scoped to the kernel stage that rejected the round (`terminal_oracle_rejected`, ...). */
export type StageRejectedCode = `${string}_rejected`

declare const kernelReasonTokenBrand: unique symbol
/** A machine-shaped kernel verdict token forwarded verbatim (not host-minted, so outside the closed union). */
export type KernelReasonToken = string & { readonly [kernelReasonTokenBrand]: true }

/** Shape every `reasonCode` / `failedStage` must satisfy: a stable machine token, never a prose sentence. */
// @syntactic-regex: lexer `KernelReasonToken` — the characters a machine reason is written in
export const MACHINE_CODE_SHAPE = /^[a-z0-9_.:-]+$/

/**
 * `text` as a machine reason: a code of the closed table, else any other text of the machine shape as a token; `null` for
 * prose. A token is not held against a list of the kernel's codes: one nobody registered is recorded as it is, is read as
 * an open claim and never confirms or refutes one.
 */
export function readMachineReason(text: unknown): RejectReasonCode | KernelReasonToken | null {
  if (typeof text !== 'string' || !MACHINE_CODE_SHAPE.test(text)) return null
  return isRejectReasonCode(text) ? text : (text as KernelReasonToken)
}

/** Every value a prove verdict's machine `reasonCode` slot can hold. */
export type MachineReasonCode = RejectReasonCode | StageRejectedCode | KernelReasonToken
