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
 *   rounded up to the dose quantum: the resolution of the one dose-literal encoder (`timingDoseLiteral`, whole
 *   milliseconds for every mechanism, fractional `pg_sleep` / `SLEEP` and `WAITFOR DELAY '.fff'` alike).
 * - Unit rescale: a schedule over the ceiling is rescaled (exact send order kept) to the largest quantized unit
 *   `u* = floor(ceiling / levelSum / quantum) * quantum` that fits, never below the spread-free floor (one quantum, as
 *   no zero-dose trial is timed yet); a `u*` under that floor still refuses.
 */
import { TIMING_DOSE_MIN_SLOPE } from '../../kernel/oracles/timing-dose.ts'
import { TIMING_DOSE_DEADLINE_CEILING_RATIO } from '../../run-safety-budgets.ts'
import { TIMING_DOSE_LITERAL_QUANTUM_MS as QUANTUM_MS } from './prove-host-mints-nonauthz.ts'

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

/** Quanta strictly above the unit a `spreadMs` zero-dose spread needs (an exactly-equal unit only ties the extremes). */
function separableQuanta(spreadMs: number): number {
  return Math.floor(spreadMs / TIMING_DOSE_MIN_SLOPE / QUANTUM_MS) + 1
}

/** `quanta` dose quanta in seconds (integer milliseconds over 1000, so no float drift). */
const quantized = (quanta: number): number => (quanta * QUANTUM_MS) / 1000

/** An over-ceiling schedule rescaled to the largest fitting quantized unit `u*` (same send order), or why not. */
export type TimingDoseRescale =
  | {
      readonly kind: 'rescaled'
      readonly fromUnitSeconds: number
      readonly unitSeconds: number
      readonly schedule: readonly number[]
      readonly trialDeadlinesMs: readonly number[]
    }
  | {
      readonly kind: 'no_fitting_unit'
      readonly unitSeconds: number
      readonly floorSeconds: number
    }

/** Rescale `schedule` (dose levels `k * u`, send order) to the largest quantized `u* < u` fitting `budgetMs`. */
export function timingDoseRescaledSchedule(
  schedule: readonly number[],
  budgetMs: number,
): TimingDoseRescale {
  const unit = Math.min(...schedule.filter(d => d > 0))
  const levels = schedule.map(d => Math.round(d / unit))
  const levelSum = levels.reduce((a, b) => a + b, 0)
  const unitQuanta = Math.floor(
    (budgetMs * TIMING_DOSE_DEADLINE_CEILING_RATIO) / levelSum / QUANTUM_MS,
  )
  const unitSeconds = quantized(unitQuanta)
  // Spread-free floor: before any zero-dose trial is timed the observed spread is 0, so one quantum.
  const floorSeconds = quantized(separableQuanta(0))
  // Fail closed (NaN compares false): no positive dose, an exhausted budget, or a unit under the floor never rescales.
  if (!(unitSeconds >= floorSeconds && unitSeconds < unit))
    return { kind: 'no_fitting_unit', unitSeconds, floorSeconds }
  const rescaled = levels.map(k => quantized(k * unitQuanta))
  const plan = timingDoseSchedulePlan(rescaled, budgetMs)
  if (plan.kind === 'over_ceiling') return { kind: 'no_fitting_unit', unitSeconds, floorSeconds }
  const { trialDeadlinesMs } = plan
  return {
    kind: 'rescaled',
    fromUnitSeconds: unit,
    unitSeconds,
    schedule: rescaled,
    trialDeadlinesMs,
  }
}

/** The Mann-Whitney separability unit floor of a mechanism, or why none is derived. */
export type TimingDoseUnitFloor =
  | { readonly kind: 'floor'; readonly unitSeconds: number; readonly zeroDoseSpreadMs: number }
  | { readonly kind: 'no_zero_dose_spread' }

/** Separability unit floor from the host-timed zero-dose latencies (>= 2 needed), quantized to the dose literal. */
export function timingDoseUnitFloor(zeroDoseLatenciesMs: readonly number[]): TimingDoseUnitFloor {
  if (zeroDoseLatenciesMs.length < 2) return { kind: 'no_zero_dose_spread' }
  const zeroDoseSpreadMs = Math.max(...zeroDoseLatenciesMs) - Math.min(...zeroDoseLatenciesMs)
  const unitSeconds = quantized(separableQuanta(zeroDoseSpreadMs))
  return { kind: 'floor', unitSeconds, zeroDoseSpreadMs }
}
