/**
 * Pure Gate-6 decision: fold the normalized dynamic retest verdict (single replay spec or composite
 * chain) and the authorized baseline-caller probe into one outcome. Fail closed: Gate 6 passes only
 * when the retest reports `fixed` AND a resolved baseline caller was probed and found healthy.
 * Summary text and persistence stay caller-owned.
 */

/**
 * The normalized dynamic retest verdict a Gate-6 trial (single replay spec or composite chain)
 * produced.
 */
export type Gate6RetestVerdict = 'reproduced' | 'fixed' | 'inconclusive'
export type Gate6BaselineOutcome = 'fixed' | 'withheld' | 'rejected'
export type Gate6BaselineReasonCode =
  | 'fixed_baseline_healthy'
  | 'baseline_missing'
  | 'baseline_regressed'
  | 'still_reproduced'
  | 'retest_inconclusive'
export interface Gate6BaselineDecisionInput {
  readonly retestVerdict: Gate6RetestVerdict
  /** A safe baseline caller was resolved and probed. */
  readonly baselineObserved: boolean
  /**
   * The probed baseline caller returned an expected status. Ignored when `baselineObserved` is
   * false.
   */
  readonly baselineHealthy: boolean
}
export interface Gate6BaselineDecision {
  readonly outcome: Gate6BaselineOutcome
  /** `fixed` only for outcome `fixed`; `reproduced` only for still_reproduced; else `skipped`. */
  readonly dynamicRetestVerdict: 'fixed' | 'reproduced' | 'skipped'
  readonly gatePassed: boolean
  readonly reasonCode: Gate6BaselineReasonCode
}

export function evaluateGate6BaselineDecision(
  input: Gate6BaselineDecisionInput,
): Gate6BaselineDecision {
  if (input.retestVerdict === 'reproduced') {
    return {
      outcome: 'rejected',
      dynamicRetestVerdict: 'reproduced',
      gatePassed: false,
      reasonCode: 'still_reproduced',
    }
  }
  if (input.retestVerdict !== 'fixed') {
    return {
      outcome: 'withheld',
      dynamicRetestVerdict: 'skipped',
      gatePassed: false,
      reasonCode: 'retest_inconclusive',
    }
  }
  // Never pass Gate 6 without a resolved, proven-healthy baseline caller.
  if (!input.baselineObserved) {
    return {
      outcome: 'withheld',
      dynamicRetestVerdict: 'skipped',
      gatePassed: false,
      reasonCode: 'baseline_missing',
    }
  }
  if (!input.baselineHealthy) {
    return {
      outcome: 'rejected',
      dynamicRetestVerdict: 'skipped',
      gatePassed: false,
      reasonCode: 'baseline_regressed',
    }
  }
  return {
    outcome: 'fixed',
    dynamicRetestVerdict: 'fixed',
    gatePassed: true,
    reasonCode: 'fixed_baseline_healthy',
  }
}
