/**
 * Host time budget of a `timing_dose` settlement (`layer: verify`, ABN-H1): pure arithmetic over the mint's dose
 * schedule, the settlement phase's remaining budget and the host-timed zero-dose trials. Never a verdict input beyond
 * the per-trial deadlines the kernel judges censoring against.
 *
 * - Deadline ceiling: the schedule's total requested dose may occupy at most `TIMING_DOSE_DEADLINE_CEILING_RATIO` of
 *   the settlement budget (the one registered budget, `run-safety-budgets.ts`). The remaining budget is split evenly
 *   as every trial's headroom over its own dose, so the per-trial deadlines sum to the budget and a linear sink's
 *   baseline latency completes before the host censors the trial.
 * - Unit floor (coaching only, never a gate): the smallest dose unit at which a linear sink of the kernel's minimum
 *   slope separates the unit-dose arm completely from the zero-dose arm, given the observed zero-dose spread. Complete
 *   separation gives the exact one-sided Mann-Whitney test its minimum p (`1 / C(2n, n)`, ~0.0011 at n = 6 < 0.01),
 *   rounded up to the mechanism's dose quantum: `0.05 s` for fractional `pg_sleep`, `1 s` for integer-second
 *   `WAITFOR DELAY` / `SLEEP`.
 */
import { TIMING_DOSE_MIN_SLOPE } from '../../kernel/oracles/timing-dose.ts'
import { TIMING_DOSE_DEADLINE_CEILING_RATIO } from '../../run-safety-budgets.ts'

/** A dose schedule's per-trial host deadlines, or its refusal over the deadline ceiling (no trial is sent). */
export type TimingDoseSchedulePlan =
  | { readonly kind: 'within_ceiling'; readonly trialDeadlinesMs: readonly number[] }
  | { readonly kind: 'over_ceiling'; readonly scheduleDoseMs: number; readonly ceilingMs: number }

/** Plan `schedule` (dose seconds per trial, send order) inside `budgetMs` of remaining settlement phase. */
export function timingDoseSchedulePlan(
  schedule: readonly number[],
  budgetMs: number,
): TimingDoseSchedulePlan {
  const doseMs = schedule.map(s => s * 1000)
  const scheduleDoseMs = doseMs.reduce((a, b) => a + b, 0)
  const ceilingMs = budgetMs * TIMING_DOSE_DEADLINE_CEILING_RATIO
  // Fail closed: an empty schedule or a non-finite / exhausted budget never plans (NaN compares false).
  if (doseMs.length === 0 || !(scheduleDoseMs <= ceilingMs) || !(budgetMs > 0))
    return { kind: 'over_ceiling', scheduleDoseMs, ceilingMs }
  const headroomMs = (budgetMs - scheduleDoseMs) / doseMs.length
  return { kind: 'within_ceiling', trialDeadlinesMs: doseMs.map(d => d + headroomMs) }
}

/** Dose-literal quantum (seconds) of the SQL sleep mechanisms whose delay granularity the host rounds the floor to. */
const DOSE_QUANTUM_SECONDS: Readonly<Record<string, number>> = Object.freeze({
  pg_sleep: 0.05,
  mysql_sleep: 1,
  mssql_waitfor_delay: 1,
})

/** The Mann-Whitney separability unit floor of a mechanism, or why none is derived. */
export type TimingDoseUnitFloor =
  | { readonly kind: 'floor'; readonly unitSeconds: number; readonly zeroDoseSpreadMs: number }
  | { readonly kind: 'unquantized_mechanism' }
  | { readonly kind: 'no_zero_dose_spread' }

/** Separability unit floor from the host-timed zero-dose latencies (>= 2 needed), quantized per mechanism. */
export function timingDoseUnitFloor(
  mechanism: string,
  zeroDoseLatenciesMs: readonly number[],
): TimingDoseUnitFloor {
  const quantum = Object.hasOwn(DOSE_QUANTUM_SECONDS, mechanism)
    ? DOSE_QUANTUM_SECONDS[mechanism]!
    : null
  if (quantum === null) return { kind: 'unquantized_mechanism' }
  if (zeroDoseLatenciesMs.length < 2) return { kind: 'no_zero_dose_spread' }
  const zeroDoseSpreadMs = Math.max(...zeroDoseLatenciesMs) - Math.min(...zeroDoseLatenciesMs)
  const separable = zeroDoseSpreadMs / (1000 * TIMING_DOSE_MIN_SLOPE)
  // Strictly above the spread (`floor + 1` quanta): an exactly-equal unit only ties the extreme samples.
  const quanta = Math.floor(separable / quantum) + 1
  return { kind: 'floor', unitSeconds: Number((quanta * quantum).toFixed(3)), zeroDoseSpreadMs }
}
