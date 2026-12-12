import type { NonRefutedRejectClass, OracleRejectCodes } from './types.ts'

/** `timing_dose` kernel literals (`kernel/oracles/timing-dose.ts`) plus its settlement baseline code. */
const KERNEL = {
  timing_dose_mechanism_unknown: 'taxonomy_unclassified',
  // The script sent no zero-dose baseline (the dosed request without the handle, its delay arg at the benign value
  // every dose extends): a never-lead non-refutation, but a script fix, never an unchanged re-run (prove-next-move).
  missing_timing_dose_baseline: 'flash_suppliable',
  timing_dose_malformed_input: 'integrity',
  timing_dose_sample_cap_exceeded: 'integrity',
  timing_dose_carrier_unbound: 'integrity',
  timing_dose_carrier_frame_drift: 'integrity',
} as const satisfies Record<string, NonRefutedRejectClass>

/**
 * Settlement evidence gaps (`prove-timing-dose-settlement.ts`): the round carried no `timingDose` mint, or no exchange
 * sent its handle, so the kernel never judged the claim. `inconclusive`, never `refuted` (bh-proof-9499a8723-12).
 */
const HOST = {
  missing_timing_dose_mint: 'inconclusive',
  missing_timing_dose_carrier: 'inconclusive',
} as const satisfies Record<string, NonRefutedRejectClass>

/** Codes the timing-dose settlement may reject with before the kernel runs (a compile error for anything else). */
export type TimingDoseSettlementRejectCode =
  | keyof typeof HOST
  | Extract<keyof typeof KERNEL, 'missing_timing_dose_baseline'>

export const TIMING_DOSE_REJECT_CODES: OracleRejectCodes = {
  registry: 'timing-dose',
  kernel: KERNEL,
  host: HOST,
  refuted: {
    timing_dose_bare_scalar_carrier: true,
    timing_dose_baseline_drift: true,
    timing_dose_insufficient_doses: true,
    timing_dose_insufficient_samples: true,
    timing_dose_intentional_code_slot: true,
    timing_dose_missing_zero_baseline: true,
    timing_dose_non_interleaved_order: true,
    timing_dose_non_monotonic_medians: true,
    timing_dose_not_significant: true,
    timing_dose_poor_linear_fit: true,
    timing_dose_slope_out_of_bounds: true,
  },
}
