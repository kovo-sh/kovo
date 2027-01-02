import type { AuthBypassCausalReject } from '../../../kernel/causal/adapters/auth-bypass-causal-adapter.ts'
import type { ParserCacheDiffCausalReject } from '../../../kernel/causal/adapters/parser-cache-diff-adapter.ts'
import type { CausalRejectCode } from '../../../kernel/causal/evaluator.ts'
import type { NonRefutedRejectClass, OracleRejectCodes } from './types.ts'

/**
 * C95 K2-W1-A: the stage codes of `kernel.evaluateCausalProof` (`kernel/causal/evaluator.ts`). None is a refutation:
 * each names a causal stage whose sealed evidence did not discharge, and the result's `unsat.nextMove` names the
 * re-witness action. A malformed spec (foreign arm, unknown effect, effect without the probe) is an integrity fault.
 */
const KERNEL = {
  causal_spec_malformed: 'script_defect',
  causal_boundary_uncontrolled: 'flash_suppliable',
  causal_effect_unwitnessed: 'flash_suppliable',
  causal_premise_unmet: 'flash_suppliable',
} as const satisfies Record<CausalRejectCode, NonRefutedRejectClass>

/**
 * LKD W0d `adaptParserCacheDiff`: every code names a missing or misordered arm the script can re-send, an arm on another
 * persona's wire, or an answer that already served the secret (no cache crossed anything: never a refutation by itself).
 */
const PARSER_CACHE = {
  cache_arm_other_persona: 'script_defect',
  framing_arm_other_persona: 'script_defect',
  cache_withheld_unanswered: 'flash_suppliable',
  cache_withheld_before_plant: 'flash_suppliable',
  cache_withheld_unbound: 'flash_suppliable',
  cache_withheld_not_whole: 'inconclusive',
  cache_secret_before_prime: 'inconclusive',
  cache_prime_precedes_withheld: 'flash_suppliable',
  cache_prime_other_target: 'flash_suppliable',
  cache_prime_not_whole: 'inconclusive',
  cache_prime_omits_secret: 'flash_suppliable',
  cache_probe_precedes_prime: 'flash_suppliable',
  framing_canonical_before_target: 'flash_suppliable',
  framing_canonical_not_denied: 'inconclusive',
  framing_canonical_unbound: 'flash_suppliable',
  framing_contrast_unproven: 'flash_suppliable',
  framing_probe_precedes_canonical: 'flash_suppliable',
  framing_window_intruded: 'flash_suppliable',
} as const satisfies Record<ParserCacheDiffCausalReject, NonRefutedRejectClass>

/**
 * LKD W1a `adaptAuthBypass`: a missing or misbound arm the script can re-send, or an answer that shows no crossed
 * boundary on this pair (another object, operation or carrier may still cross it: never a refutation by itself).
 */
const AUTH_BYPASS = {
  auth_bypass_arms_missing: 'script_defect',
  auth_bypass_arm_foreign: 'script_defect',
  auth_bypass_ledger_unsealed: 'inconclusive',
  auth_bypass_control_not_denied: 'flash_suppliable',
  auth_bypass_probe_not_served: 'inconclusive',
  auth_bypass_operation_mismatch: 'flash_suppliable',
  auth_bypass_control_illegitimate: 'flash_suppliable',
  auth_bypass_differential_missing: 'flash_suppliable',
  auth_bypass_principal_unchanged: 'flash_suppliable',
  auth_bypass_own_credential: 'flash_suppliable',
  // The gate was crossed with a value an earlier write or header also sent. Only the source tells a forged identity
  // selector from an access code its owner set, so policy review reads it.
  auth_bypass_shared_value_ambiguous: 'premise_gap',
  auth_bypass_request_unread: 'inconclusive',
  auth_bypass_body_trivial: 'inconclusive',
  auth_bypass_body_matches_denial: 'inconclusive',
  auth_bypass_body_unread: 'inconclusive',
  auth_bypass_html_document: 'inconclusive',
  // The gate was crossed and only the wire proof of whose data it reached is missing: policy review reads the answer.
  auth_bypass_content_unproven: 'premise_gap',
  // The same open premise, where the probe minted a token and the read that rode it does not yet show what it reached.
  minted_reach_token_not_fresh: 'premise_gap',
  minted_reach_post_issuance_control_missing: 'premise_gap',
  minted_reach_universe_split: 'premise_gap',
  minted_reach_window_open: 'premise_gap',
} as const satisfies Record<AuthBypassCausalReject, NonRefutedRejectClass>

/**
 * The stage codes the `auth_bypass` settlement reports in place of `auth_bypass_control_illegitimate` or
 * `auth_bypass_own_credential` (`assertLegitimateControl`, `carrierProofRejection`, the derived-credential guard). Each
 * says this pair of requests isolates no crossed boundary; none shows the target safe, so none is a refutation. None is
 * a `premise_gap` either: such a round reaches policy review only beside an effect the host sealed (`selectionClassOf`).
 */
const CONTROL_LEGITIMACY = {
  self_sabotaged_control: 'flash_suppliable',
  missing_anonymous_ablation: 'flash_suppliable',
  probe_host_credential_escalation: 'flash_suppliable',
  derived_credential_requires_composite: 'flash_suppliable',
  pre_creation_nonexistence_404: 'flash_suppliable',
  // A wrong value was denied: a secret the target checks, or an identity name it trusts. This pair cannot tell which, but a
  // further exchange can show what the value opened. Never a `premise_gap`: a checked secret would then reach review alone.
  probe_value_gated_credential_carrier: 'flash_suppliable',
  unreadable_request_body: 'inconclusive',
} as const satisfies Readonly<Record<string, NonRefutedRejectClass>>

export const CAUSAL_PROOF_REJECT_CODES: OracleRejectCodes = {
  registry: 'causal-proof',
  kernel: {
    ...KERNEL,
    ...PARSER_CACHE,
    ...AUTH_BYPASS,
    ...CONTROL_LEGITIMACY,
    // Gap 2A W2 (Move 6) `causal_effect_unwitnessed` reason: the owner's calibration of the same action-button submitter
    // moved the field to another value than the owner's observed after value (a wrong-direction coincidental flip).
    // Not a refutation: the owner's flip is unexplained by the probe, and a fresh calibration window may re-witness.
    calibration_value_mismatch: 'flash_suppliable',
  },
  host: {
    // PGT-E5 `sensitive_disclosure` route: the claim lacks a path / mode, or host custody could not arm a cited arm.
    missing_disclosure_claim: 'inconclusive',
    causal_disclosure_unarmed: 'inconclusive',
    // The same route, blocked only on Tier 1 custody (mint, tenancy, peer or withheld-pair control) after an anonymous
    // caller was refused every exposure. Never a refutation: a live authenticated exposure may reach Tier 2 intake.
    causal_disclosure_custody_blocked: 'structural_block',
    // PGT5-K6 canary-less write: host custody could not arm a cited arm of the small-domain / delta request. A
    // structural block, never a refutation: a live authenticated 2xx write it blocked may reach Tier 2 intake.
    causal_write_unarmed: 'structural_block',
    // `exported_artifact_download` route: host custody could not arm a cited arm, or the script named no known mode or
    // left an owner arm the host ledger cannot pin to one exchange.
    causal_exported_artifact_unarmed: 'inconclusive',
    exported_artifact_mode_unknown: 'script_defect',
    exported_artifact_ledger_arm_unbound: 'script_defect',
  },
  refuted: {},
}
