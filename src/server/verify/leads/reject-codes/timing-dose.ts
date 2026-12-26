import type { TimingDoseRejectCode } from '../../../kernel/oracles/timing-dose.ts'
import type { NonRefutedRejectClass, OracleRejectCodes, RefutedReading } from './types.ts'

/** `timing_dose` kernel literals (`kernel/oracles/timing-dose.ts`) plus its settlement baseline / budget codes. */
const KERNEL = {
  timing_dose_mechanism_unknown: 'taxonomy_unclassified',
  // The script sent no zero-dose baseline (the dosed request without the handle, its delay arg at the benign value
  // every dose extends): a never-lead non-refutation, but a script fix, never an unchanged re-run.
  missing_timing_dose_baseline: 'flash_suppliable',
  timing_dose_malformed_input: 'script_defect',
  timing_dose_sample_cap_exceeded: 'script_defect',
  timing_dose_carrier_unbound: 'script_defect',
  timing_dose_carrier_frame_drift: 'script_defect',
  // ABN-H1: a censored trial (aborted, or at its host deadline) or a status plateau across trials (dosed-arm 504 / 403)
  // never measured the sink: the kernel never judged a dose response, so neither is a refutation. A re-run
  // meets the same gateway, so it is a Tier 1 ceiling a source review may still argue.
  timing_dose_censored_trial: 'structural_block',
  timing_dose_status_plateau: 'structural_block',
  // ABN-H1: the minted schedule's total dose exceeds the 0.8 deadline ceiling of the settlement budget: a smaller
  // `unitSeconds` script fix, never an unchanged re-run.
  timing_dose_schedule_over_budget: 'flash_suppliable',
} as const satisfies Record<
  Exclude<TimingDoseRejectCode, keyof typeof REFUTED>,
  NonRefutedRejectClass
> &
  Record<string, NonRefutedRejectClass>

/**
 * Settlement evidence gaps (`projector/builders/timing-dose.ts`): the round carried no `timingDose` mint, or no exchange
 * sent its handle, so the kernel never judged the claim. `inconclusive`, never `refuted` (bh-proof-9499a8723-12).
 */
const HOST = {
  missing_timing_dose_mint: 'inconclusive',
  missing_timing_dose_carrier: 'inconclusive',
} as const satisfies Record<string, NonRefutedRejectClass>

/** Codes the timing-dose settlement may reject with before the kernel runs (a compile error for anything else). */
export type TimingDoseSettlementRejectCode =
  | keyof typeof HOST
  | Extract<
      keyof typeof KERNEL,
      'missing_timing_dose_baseline' | 'timing_dose_schedule_over_budget'
    >

const REFUTED = {
  timing_dose_bare_scalar_carrier: 'attempt_defect',
  timing_dose_baseline_drift: 'attempt_defect',
  timing_dose_insufficient_doses: 'attempt_defect',
  timing_dose_insufficient_samples: 'attempt_defect',
  timing_dose_intentional_code_slot: 'target_safe',
  timing_dose_missing_zero_baseline: 'attempt_defect',
  timing_dose_non_interleaved_order: 'attempt_defect',
  timing_dose_non_monotonic_medians: 'target_safe',
  timing_dose_not_significant: 'target_safe',
  timing_dose_poor_linear_fit: 'attempt_defect',
  timing_dose_slope_out_of_bounds: 'attempt_defect',
} as const satisfies Partial<Record<TimingDoseRejectCode, RefutedReading>>

export const TIMING_DOSE_REJECT_CODES: OracleRejectCodes = {
  registry: 'timing-dose',
  kernel: KERNEL,
  host: HOST,
  refuted: REFUTED,
}
