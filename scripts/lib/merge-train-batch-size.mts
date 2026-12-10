/**
 * Pass-rate-sized merge-train batches (pure helpers for scripts/lib/merge-train-queue.mjs `dequeueReadyBatch`).
 *
 * A batch of N independent tickets gates green only when every member passes, so with a first-try pass rate p
 * the all-pass chance is p^N. The consumer claims the largest N with p^N >= 1/2:
 * N = max(1, floor(ln 0.5 / ln p)), and N = queue depth when p = 1 or the window holds no samples. 1/2 is the
 * decision threshold for "speculating on the whole batch beats splitting it", not a throughput cap.
 *
 * p is measured from the queue file itself: tickets SETTLED inside the rolling window on their FIRST claim
 * (`attempts === 1`) with a gate verdict. MERGED / PASS count as passes, GATE_FAILED / FAIL as failures; every
 * other status (MAIN_RED, conflicts, kernel-review blocks, NOOP, re-queues) is not a gate verdict on the ticket
 * and is not sampled.
 */
import { MERGE_STATUS } from './merge-status.mts'

/** Rolling window the first-try pass rate is measured over. */
export const PASS_RATE_WINDOW_MS = 60 * 60 * 1000
/** Decision threshold: the largest batch whose all-pass chance is at least this. */
export const ALL_PASS_THRESHOLD = 0.5

const PASS: readonly string[] = [MERGE_STATUS.MERGED, MERGE_STATUS.PASS]
const FAIL: readonly string[] = [MERGE_STATUS.GATE_FAILED, MERGE_STATUS.FAIL]

/** Queue-entry fields the estimator reads (merge-train-queue.mjs entries carry all of them once settled). */
export interface SettledTicket {
  readonly state?: unknown
  readonly status?: unknown
  readonly attempts?: unknown
  readonly updatedAt?: unknown
}

export interface PassRate {
  /** null when the window holds no first-try gate verdict. */
  readonly p: number | null
  readonly samples: number
}

/** First-try pass rate over tickets settled in (nowMs - windowMs, nowMs]. */
export function firstTryPassRate(
  entries: readonly SettledTicket[],
  nowMs: number,
  windowMs: number = PASS_RATE_WINDOW_MS,
): PassRate {
  let pass = 0
  let fail = 0
  for (const e of entries) {
    if (e.attempts !== 1 || (e.state !== 'landed' && e.state !== 'failed')) continue
    const at = Date.parse(String(e.updatedAt))
    if (!Number.isFinite(at) || at > nowMs || nowMs - at > windowMs) continue
    if (PASS.includes(String(e.status))) pass += 1
    else if (FAIL.includes(String(e.status))) fail += 1
  }
  const samples = pass + fail
  return { p: samples ? pass / samples : null, samples }
}

/** Largest N with p^N >= ALL_PASS_THRESHOLD (>= 1); the whole queue depth when p is 1 or unknown. */
export function batchSizeForPassRate(p: number | null, depth: number): number {
  if (p === null || p >= 1) return Math.max(1, depth)
  if (p <= 0) return 1
  return Math.max(1, Math.floor(Math.log(ALL_PASS_THRESHOLD) / Math.log(p)))
}

export interface BatchSize extends PassRate {
  readonly n: number
}

/** Batch size for a claim over `depth` queued tickets, from the rolling-window history in `entries`. */
export function sizeReadyBatch(
  entries: readonly SettledTicket[],
  depth: number,
  nowMs: number,
): BatchSize {
  const rate = firstTryPassRate(entries, nowMs)
  return { ...rate, n: batchSizeForPassRate(rate.p, depth) }
}

/** `BATCH_SIZE n=<N> p=<p> window=<samples>` (p=none when the window holds no samples). */
export function formatBatchSizeLine(s: BatchSize): string {
  const p = s.p === null ? 'none' : String(Math.round(s.p * 1000) / 1000)
  return `BATCH_SIZE n=${s.n} p=${p} window=${s.samples}`
}
