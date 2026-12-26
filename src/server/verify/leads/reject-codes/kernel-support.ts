import type { NegotiationRejectCode } from '../../../kernel/support/negotiation-binding.ts'
import type { OriginParityRejection } from '../../../kernel/support/origin-and-body-primitives.ts'
import type { NonRefutedRejectClass, OracleRejectCodes } from './types.ts'

/**
 * Reject codes emitted from shared kernel support predicates (`src/server/kernel/support/*.ts`) that the calling oracle
 * surfaces verbatim as its verdict's reject code (OB-W1B: the lattice totality scan covers `kernel/support/`):
 *   - `capability-lattice.ts` (`evaluateSuperiorTargetMutation`, via `intra-tenant-rbac`);
 *   - `scoped-capability-lattice.ts` (`assessScopedCapabilityDominance`): the bare predicate `rejectedBy` literal plus
 *     the `scoped_<code>` form `resource-scoped-rbac` re-emits;
 *   - `origin-and-body-primitives.ts` (`evaluateOriginParity`, via the v8 families / control legitimacy);
 *   - `field-scope-membership.ts` (`evaluateFieldScopeMembership`, via `field-scope-rls`);
 *   - `signed-url-mint.ts` / `signed-url-traversal.ts` (the `signed_url_mint` receipt verifiers);
 *   - `negotiation-binding.ts` (`negotiationPlanesBind`, the arm-pairing proactive negotiation binding).
 *
 * Every code is registered at `inconclusive`: the exact class these codes already resolved to as unregistered codes
 * (zero verdict, lead-admission or retest flips). Never `integrity` / `refuted` by analogy: both suppress every lead on
 * the same operation, so promoting a code needs its own independent negative-control review.
 */
const inconclusive = <const K extends string>(codes: readonly K[]): Record<K, 'inconclusive'> =>
  Object.fromEntries(codes.map(c => [c, 'inconclusive'])) as Record<K, 'inconclusive'>

const CAPABILITY_LATTICE = [
  'missing_principal',
  'self_target_mutation',
  'exchange_not_found',
  'readback_order',
  'mutation_not_effective',
  'readback_principal_mismatch',
  'readback_not_onf_identical',
  'readback_resource_mutated',
  'capability_not_revoked',
  'readback_unstable',
  'target_access_unstable_before',
  'target_access_restored',
  'revocation_not_target_specific',
  'mutation_not_target_bound',
  'epoch_order_unplaced',
  'leaf_walk_budget_exhausted',
  'actor_not_strictly_inferior',
] as const

/** Bare `rejectedBy` literals of the scoped predicate (`missing_principal` is shared with the capability lattice). */
const SCOPED_CAPABILITY_LATTICE = [
  'not_dominated',
  'custody_view_unsealable',
  'custody_claim_unverified',
  'custody_id_conflict',
  'scope_not_custody_attested',
  'scope_cells_oversized',
  'counter_cell_veto',
  'not_dominated_on_scope',
  'dominance_cycle',
] as const

/** What `resource-scoped-rbac` actually emits: `scoped_${rejectedBy}`. */
const SCOPED_EMITTED = (['missing_principal', ...SCOPED_CAPABILITY_LATTICE] as const).map(
  c => `scoped_${c}` as const,
)

const V8_ORIGIN_PARITY = [
  'control_origin_unparseable',
  'control_origin_missing',
  'control_origin_asymmetric',
  'control_origin_mismatch',
] as const

const FIELD_SCOPE_MEMBERSHIP = [
  'membership_claim_malformed',
  'membership_permutation_invalid',
  'membership_response_unobserved',
  'membership_arm_missing',
  'membership_canary_unbound',
  'membership_canary_owned_by_low',
  'membership_actor_unbound',
  'membership_request_not_identical',
  'membership_arms_not_nested',
  'membership_baseline_unstable',
  'membership_reflection_only',
  'membership_decoy_unstable',
  'membership_not_private',
  'membership_no_differential',
  'membership_unlocks_content',
  'membership_anon_control_missing',
  'membership_public_filter',
  'membership_value_reused',
  'membership_canary_visible',
  'membership_intervening_mutation',
  'membership_canary_unobserved',
] as const

const SIGNED_URL_MINT = [
  'redacted_request_plane',
  'signed_url_malformed_request_carrier',
  'signed_url_ambiguous_key',
  'signed_url_origin_mismatch',
  'signed_url_method_mismatch',
  'signed_url_route_mismatch',
  'signed_url_probe_not_2xx',
  'signed_url_missing_or_invalid',
  'signed_url_echoed',
  'signed_url_control_invalid',
  'signed_url_control_not_auth_denied',
  'signed_url_control_authenticated',
  'signed_url_control_body_mismatch',
  'signed_url_control_request_plane_mismatch',
  'signed_url_control_transient_denial',
  'signed_url_control_minted',
  'signed_url_probe_authenticated',
  'signed_url_not_write_capable',
  'signed_url_persona_mismatch',
  'signed_url_control_missing',
  'signed_url_control_echoed',
  'signed_url_identical_request',
  'signed_url_ablation_unusable',
  'signed_url_ablation_escaped',
  'signed_url_no_traversal_input',
  'signed_url_host_or_bucket_non_evidence',
  'signed_url_identical_signature',
  'signed_url_no_prefix_escape',
] as const

/**
 * `negotiationPlanesBind` reasons (an unrecorded header plane, then a raw header-name repeat, then an exact `Accept` /
 * `Accept-Language` match).
 */
const NEGOTIATION_BINDING = [
  'negotiation_unobserved',
  'duplicate_header_key',
  'negotiation_differs',
] as const

const KERNEL = {
  ...inconclusive(CAPABILITY_LATTICE),
  ...inconclusive(SCOPED_CAPABILITY_LATTICE),
  ...inconclusive(SCOPED_EMITTED),
  ...inconclusive(V8_ORIGIN_PARITY),
  ...inconclusive(FIELD_SCOPE_MEMBERSHIP),
  ...inconclusive(SIGNED_URL_MINT),
  ...inconclusive(NEGOTIATION_BINDING),
} as const satisfies Record<OriginParityRejection | NegotiationRejectCode, NonRefutedRejectClass> &
  Record<string, NonRefutedRejectClass>

export const KERNEL_SUPPORT_REJECT_CODES: OracleRejectCodes = {
  registry: 'kernel-support',
  kernel: KERNEL,
  host: {},
  refuted: {},
}
