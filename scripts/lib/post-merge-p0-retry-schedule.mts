/**
 * Unowned post-merge P0 retry schedule (P0-UNOWNED-RETRY). Derived from the ledger alone, so every reader (the
 * standing consumer's timer, `dispatchOne`'s reclaim gate, `--status`) agrees without a second state file:
 *
 *   failures  consecutive `p0_dispatch_error` (a start that never owned it), `p0_attempt_fault` (an attempt that
 *             never wrote a worker RESULT: pool unavailable, timeout, OOM) and `p0_attempt_failed` (an attempt whose
 *             dispatcher exited non-zero after its RESULT: gate / merge failed, committed or not) rows since the P0's
 *             latest `p0_dispatched` of an attempt that neither faulted nor failed (such an attempt's own start row
 *             never resets the streak, so a failed dispatch is never `attempt=1 next_in=0s` again). One start counts
 *             once: a dispatcher that exits before its worker starts leaves both the supervisor's `p0_attempt_fault`
 *             and the starter's `p0_dispatch_error`
 *   anchor    ts of the latest owner row (`p0_claimed` / `p0_dispatched` / `p0_dispatch_error` / `p0_attempt_fault` /
 *             `p0_attempt_failed` / `p0_stalled`)
 *   repeat    the streak's last two rows are `p0_attempt_failed` with the same non-null failure signature (same
 *             failing files, same first assertion line): automatic retry stops (`repeated`). The supervisor that
 *             ledgered the second one logs POST_MERGE_P0_UNOWNED once and ledgers `p0_needs_owner` (post-merge-p0-widen).
 *   delay     `p0UnownedRetryPeriodMs * 2^max(0, failures - 1)`, capped at `p0RetryBackoffCapMs` (3, 6, 12 ... 30 min)
 *   due       no owner row yet, or `now >= anchor + delay`
 *   exhausted `failures >= p0RetryMaxFailures`: the streak walked every doubling step up to the cap and failed once at
 *             the cap too. The bound derives from the two registered budgets alone (no new number); the timer logs
 *             POST_MERGE_P0_UNOWNED and stops retrying, and `dispatchOne` refuses a spent reclaim, until a
 *             `p0_dispatched` row (a start that owned it) resets the streak.
 *
 * A P0 past MAX_RECLAIMS is not parked while its streak is in bounds: it is re-dispatched whenever due
 * (post-merge-p0-dispatch.mts `dispatchOne`).
 *
 * Kernel-lane infra stall (`isKernelLaneInfraStall`): a stalled P0 whose dispatcher verdict is the kernel post-review
 * lane's `KERNEL_LANE_INFRA_FAULT_TOKEN` line (no review verdict after the lane's one retry: killed checker, unplaced,
 * worktree off the job branch) says nothing about the fix. `dispatchOne` paces its continuation by this schedule but
 * never counts it as an attempt: the reclaim it takes is not a spent reclaim and no failure joins the streak.
 */
import { resolveMergeGateHangBudget } from '../../src/server/core/budgets/run-safety-budgets-merge-gate.ts'
import { type LedgerRecord } from './post-merge-review-ledger.mts'

/**
 * The dispatcher-log token kernel-async-post-review.mts prints when the lane ended without a review verdict. It has the
 * `*FAILED` shape post-merge-p0-stall.mts `readP0Stall` picks, so a stalled P0's verdict names it.
 */
export const KERNEL_LANE_INFRA_FAULT_TOKEN = 'KERNEL_POST_REVIEW_INFRA_FAILED'
const LANE_INFRA_LINE = `[kovo-dispatch] ${KERNEL_LANE_INFRA_FAULT_TOKEN} `
/** A stall verdict (`readP0Stall`) whose last failure line is the lane's infra fault: paced, never a counted attempt. */
export const isKernelLaneInfraStall = (verdict: string): boolean =>
  verdict.includes(LANE_INFRA_LINE)

export interface P0RetryBudgets {
  periodMs: number
  capMs: number
}
/** The registered operator budgets (env may only lower them). */
export const p0RetryBudgets = (
  env: Readonly<Record<string, string | undefined>>,
): P0RetryBudgets => ({
  periodMs: resolveMergeGateHangBudget('p0UnownedRetryPeriodMs', env),
  capMs: resolveMergeGateHangBudget('p0RetryBackoffCapMs', env),
})

/** One P0's place in the retry schedule; `attempt` = the next start attempt's 1-based index in the failure streak. */
export type P0RetrySchedule =
  | { kind: 'due'; attempt: number }
  | { kind: 'backoff'; attempt: number; nextInMs: number }
  | { kind: 'exhausted'; attempt: number; maxFailures: number }
  /** Two consecutive attempts failed with the same `signature`: never retried automatically. */
  | { kind: 'repeated'; attempt: number; signature: string }

interface Streak {
  failures: number
  anchorMs: number | null
  /** Signature of the streak's latest row when it is a `p0_attempt_failed` (else null). */
  lastSignature: string | null
  /** The signature two consecutive `p0_attempt_failed` rows share (module doc `repeat`), else null. */
  repeat: string | null
  /** The latest row is a supervisor's fault: a `p0_dispatch_error` right after it reports the same start. */
  faultCounted: boolean
}

const NO_STREAK: Streak = {
  failures: 0,
  anchorMs: null,
  lastSignature: null,
  repeat: null,
  faultCounted: false,
}

const attemptKey = (id: string, pid: number): string => `${id}:${pid}`

/** Per P0 id: consecutive start failures / infra faults / failed attempts since its latest clean dispatch, the latest
 * owner row's time, and a repeated failure signature. */
export function p0RetryStreaks(records: readonly LedgerRecord[]): Map<string, Streak> {
  const out = new Map<string, Streak>()
  // A faulted / failed attempt's `p0_dispatched` may land before or after its outcome row (fast exit): judged by pid.
  const faulted = new Set(
    records.flatMap(r =>
      r.kind === 'p0_attempt_fault' || r.kind === 'p0_attempt_failed'
        ? [attemptKey(r.id, r.pid)]
        : [],
    ),
  )
  for (const r of records) {
    if (
      r.kind !== 'p0_claimed' &&
      r.kind !== 'p0_dispatched' &&
      r.kind !== 'p0_dispatch_error' &&
      r.kind !== 'p0_attempt_fault' &&
      r.kind !== 'p0_attempt_failed' &&
      r.kind !== 'p0_stalled'
    )
      continue
    const prev = out.get(r.id) ?? NO_STREAK
    const at = Date.parse(r.ts)
    const anchorMs = Number.isFinite(at) ? at : prev.anchorMs
    if (r.kind === 'p0_dispatched' && !faulted.has(attemptKey(r.id, r.pid))) {
      out.set(r.id, { ...NO_STREAK, anchorMs })
      continue
    }
    if (r.kind === 'p0_attempt_failed') {
      const sig = r.signature
      const repeat = sig !== null && sig === prev.lastSignature ? sig : null
      const failures = prev.failures + 1
      out.set(r.id, { failures, anchorMs, lastSignature: sig, repeat, faultCounted: false })
      continue
    }
    // A start failure or infra fault between two failed attempts breaks their run (no signature to compare).
    const failed = r.kind === 'p0_dispatch_error' || r.kind === 'p0_attempt_fault'
    const sameStart = r.kind === 'p0_dispatch_error' && prev.faultCounted
    out.set(
      r.id,
      failed
        ? {
            ...NO_STREAK,
            failures: prev.failures + (sameStart ? 0 : 1),
            anchorMs,
            faultCounted: r.kind === 'p0_attempt_fault',
          }
        : { ...prev, anchorMs, faultCounted: false },
    )
  }
  return out
}

/** Backoff after `failures` consecutive start failures: period, period, 2*period, 4*period ... capped. */
/** Doubling steps from the period up to the cap (the exponent at which the backoff saturates). */
const capSteps = (b: P0RetryBudgets): number =>
  Math.ceil(Math.log2(Math.max(1, b.capMs / b.periodMs)))

export function p0RetryDelayMs(failures: number, b: P0RetryBudgets): number {
  const steps = Math.max(0, failures - 1)
  // 2^steps past the cap's exponent only overflows: clamp the exponent first (the cap bounds it anyway).
  return Math.min(b.periodMs * 2 ** Math.min(steps, capSteps(b)), b.capMs)
}

/**
 * Retry-streak bound: the failure count after the backoff walked period, 2*period ... up to the cap and one attempt
 * at the cap failed as well (defaults: 3, 6, 12, 24, 30 min, then exhausted at 6 failures).
 */
export const p0RetryMaxFailures = (b: P0RetryBudgets): number => capSteps(b) + 2

export function p0RetrySchedule(
  streak: Streak | undefined,
  nowMs: number,
  b: P0RetryBudgets,
): P0RetrySchedule {
  const failures = streak?.failures ?? 0
  const attempt = failures + 1
  const maxFailures = p0RetryMaxFailures(b)
  if (streak?.repeat) return { kind: 'repeated', attempt, signature: streak.repeat }
  if (failures >= maxFailures) return { kind: 'exhausted', attempt, maxFailures }
  if (!streak || streak.anchorMs === null) return { kind: 'due', attempt }
  const nextInMs = streak.anchorMs + p0RetryDelayMs(failures, b) - nowMs
  return nextInMs <= 0 ? { kind: 'due', attempt } : { kind: 'backoff', attempt, nextInMs }
}

/** The `P0_RETRY id=… attempt=n next_in=…s` line (`--status`, the timer, and `dispatchOne`'s backoff refusal). */
export function p0RetryLine(id: string, s: P0RetrySchedule): string {
  if (s.kind === 'exhausted')
    return `P0_RETRY id=${id} attempt=${s.attempt} next_in=never exhausted=${s.maxFailures}`
  if (s.kind === 'repeated')
    return `P0_RETRY id=${id} attempt=${s.attempt} next_in=never repeat_signature=${s.signature}`
  const nextIn = s.kind === 'due' ? 0 : Math.ceil(s.nextInMs / 1000)
  return `P0_RETRY id=${id} attempt=${s.attempt} next_in=${nextIn}s`
}
