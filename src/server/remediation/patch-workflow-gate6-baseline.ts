/**
 * Pure Gate-4 + Gate-6 decision: fold the normalized dynamic retest verdict (prove script, single replay spec, or
 * composite chain) and the benign baseline caller replayed BEFORE and AFTER the patch into one outcome. Fail closed:
 * Gate 6 passes only when the retest reports `fixed` AND the resolved baseline caller was healthy on both sides.
 * Gate 4 (caller compatibility) is decided strictly by the before/after replay: healthy -> healthy is `attacker_only`,
 * healthy -> unhealthy is `breaks_callers`, an unhealthy pre-patch baseline is `precondition_changed` (no verdict).
 * A post-patch probe that got NO HTTP response (transport error after the container swap) decides nothing: it is
 * `withheld` / `retest_inconclusive`, never `breaks_callers`.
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
  | 'baseline_precondition_changed'
  | 'still_reproduced'
  | 'retest_inconclusive'
export interface Gate6BaselineDecisionInput {
  readonly retestVerdict: Gate6RetestVerdict
  /** A safe baseline caller was resolved and replayed before and after the patch. */
  readonly baselineObserved: boolean
  /** The baseline caller returned an expected status on the UNPATCHED lab. Ignored when not observed. */
  readonly baselineHealthyBefore: boolean
  /** The baseline caller returned an expected status on the PATCHED lab. Ignored when not observed. */
  readonly baselineHealthy: boolean
  /** The PATCHED-lab probe errored before any HTTP response (transient after the container swap). */
  readonly baselineAfterProbeError: boolean
}
export interface Gate6BaselineDecision {
  readonly outcome: Gate6BaselineOutcome
  /** `fixed` only for outcome `fixed`; `reproduced` only for still_reproduced; else `skipped`. */
  readonly dynamicRetestVerdict: 'fixed' | 'reproduced' | 'skipped'
  readonly gatePassed: boolean
  readonly reasonCode: Gate6BaselineReasonCode
  /** Gate 4 from the before/after replay; `null` when it could not be decided (no baseline / drifted baseline). */
  readonly callerCompatibility: 'attacker_only' | 'breaks_callers' | null
}

export function evaluateGate6BaselineDecision(
  input: Gate6BaselineDecisionInput,
): Gate6BaselineDecision {
  const callerCompatibility =
    !input.baselineObserved || !input.baselineHealthyBefore || input.baselineAfterProbeError
      ? null
      : input.baselineHealthy
        ? 'attacker_only'
        : 'breaks_callers'
  const decide = (
    outcome: Gate6BaselineOutcome,
    dynamicRetestVerdict: Gate6BaselineDecision['dynamicRetestVerdict'],
    reasonCode: Gate6BaselineReasonCode,
  ): Gate6BaselineDecision => ({
    outcome,
    dynamicRetestVerdict,
    gatePassed: reasonCode === 'fixed_baseline_healthy',
    reasonCode,
    callerCompatibility,
  })
  if (input.retestVerdict === 'reproduced')
    return decide('rejected', 'reproduced', 'still_reproduced')
  // No HTTP response after the swap is an environment outcome, not evidence the patch broke callers.
  if (input.baselineObserved && input.baselineAfterProbeError) {
    return decide('withheld', 'skipped', 'retest_inconclusive')
  }
  // Gate 4 is patch-attributable whatever the exploit retest says: a caller-breaking patch can also break the
  // retest's own control (an "inconclusive" retest), which must never mask the regression as environment drift.
  if (callerCompatibility === 'breaks_callers')
    return decide('rejected', 'skipped', 'baseline_regressed')
  if (input.retestVerdict !== 'fixed') return decide('withheld', 'skipped', 'retest_inconclusive')
  // Never pass Gate 6 without a resolved baseline caller proven healthy before AND after the patch.
  if (!input.baselineObserved) return decide('withheld', 'skipped', 'baseline_missing')
  if (!input.baselineHealthyBefore) {
    return decide('withheld', 'skipped', 'baseline_precondition_changed')
  }
  return decide('fixed', 'fixed', 'fixed_baseline_healthy')
}

/**
 * A Gate-6 trial's final settled outcome, after rollback / error precedence: a rollback desync or a trial that errored
 * or never reached a decision (`decided === null`) is always `withheld`, never the pre-rollback decision. Only a
 * settled `rejected` outcome is patch-attributable and drives the author repair loop.
 */
export function settleGate6TrialOutcome(
  decided: Gate6BaselineOutcome | null,
  rollbackDesynced: boolean,
): Gate6BaselineOutcome {
  return rollbackDesynced ? 'withheld' : (decided ?? 'withheld')
}
