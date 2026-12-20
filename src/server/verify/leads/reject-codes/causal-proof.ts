import type { CausalRejectCode } from '../../../kernel/causal/evaluator.ts'
import type { NonRefutedRejectClass, OracleRejectCodes } from './types.ts'

/**
 * C95 K2-W1-A: the stage codes of `kernel.evaluateCausalProof` (`kernel/causal/evaluator.ts`). None is a refutation:
 * each names a causal stage whose sealed evidence did not discharge, and the result's `unsat.nextMove` names the
 * re-witness action. A malformed spec (foreign arm, unknown effect, effect without the probe) is an integrity fault.
 */
const KERNEL = {
  causal_spec_malformed: 'integrity',
  causal_boundary_uncontrolled: 'flash_suppliable',
  causal_effect_unwitnessed: 'flash_suppliable',
  causal_premise_unmet: 'flash_suppliable',
} as const satisfies Record<CausalRejectCode, NonRefutedRejectClass>

export const CAUSAL_PROOF_REJECT_CODES: OracleRejectCodes = {
  registry: 'causal-proof',
  kernel: {
    ...KERNEL,
    // Gap 2A W2 (Move 6) `causal_effect_unwitnessed` reason: the owner's calibration of the same action-button submitter
    // moved the field to another value than the owner's observed after value (a wrong-direction coincidental flip).
    // Not a refutation: the owner's flip is unexplained by the probe, and a fresh calibration window may re-witness.
    calibration_value_mismatch: 'flash_suppliable',
  },
  host: {
    // PGT-E5 `sensitive_disclosure` route: the claim lacks a path / mode, or host custody could not arm a cited arm.
    missing_disclosure_claim: 'inconclusive',
    causal_disclosure_unarmed: 'inconclusive',
    // PGT5-K6 canary-less write: host custody could not arm a cited arm of the small-domain / delta request. A
    // structural block, never a refutation: a live authenticated 2xx write it blocked may reach Tier 2 intake.
    causal_write_unarmed: 'structural_block',
  },
  refuted: {},
}
