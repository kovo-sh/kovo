/**
 * Pass-rate-sized merge-train batches (pure helpers for scripts/lib/merge-train-queue.mjs `dequeueReadyBatch`).
 *
 * A batch of N independent tickets gates green only when every member passes, so with a first-try pass rate p
 * the all-pass chance is p^N. The pass-rate bound is the largest N with p^N >= 1/2:
 * N = max(1, floor(ln 0.5 / ln p)), and no bound when p = 1 or the window holds no samples. 1/2 is the
 * decision threshold for "speculating on the whole batch beats splitting it", not a throughput cap.
 *
 * The normal-lane claim is min(adaptive N, pass-rate bound). Adaptive N lives on the queue file (`batchSize`):
 * 8 when unrecorded, doubled after a batch whose combined gate passed first try, halved (>= 1) after a batch that
 * needed solo fan-out / bisect, always clamped to [1, ceiling]. The ceiling tracks solo fan-out capacity: a failed
 * batch of N costs about ceil(N / soloSlots) solo rounds, so ceiling = SOLO_ROUNDS_BUDGET x soloSlots (soloSlots
 * from the same eligible merge-gate pool probe solo fan-out uses; the 2-slot `soloFanoutSlots(null)` default when
 * the probe is unavailable). It never falls back to the whole queue depth, so a consumer restart
 * over a deep backlog (or dead-claimant reclaim) claims at most N oldest tickets.
 *
 * p is measured from the queue file itself: tickets SETTLED inside the rolling window on their FIRST claim
 * (`attempts === 1`) with a gate verdict. MERGED / PASS count as passes, GATE_FAILED / FAIL as failures; every
 * other status (MAIN_RED, conflicts, kernel-review blocks, NOOP, re-queues) is not a gate verdict on the ticket
 * and is not sampled.
 */
import { MERGE_STATUS } from './merge-status.mts'
import { entryPriority } from './merge-train-priority.mts'
import { soloFanoutSlots } from './merge-batch-solo-fanout.mts'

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

/** Largest N with p^N >= ALL_PASS_THRESHOLD (>= 1); null (no extra bound) when p is 1 or unknown. */
export function batchSizeForPassRate(p: number | null): number | null {
  if (p === null || p >= 1) return null
  if (p <= 0) return 1
  return Math.max(1, Math.floor(Math.log(ALL_PASS_THRESHOLD) / Math.log(p)))
}

/** Adaptive normal-lane start size N (`q.batchSize` when unrecorded). */
export const ADAPTIVE_START = 8
/** Decision threshold: a failed batch should drain in at most this many solo fan-out rounds. */
export const SOLO_ROUNDS_BUDGET = 2

export interface AdaptiveCeiling {
  readonly ceiling: number
  readonly slots: number
}

/** Ceiling = SOLO_ROUNDS_BUDGET x solo slots; `soloSlots` null (probe unavailable) -> the default fan-out slots. */
export function adaptiveCeiling(soloSlots: number | null): AdaptiveCeiling {
  if (soloSlots !== null && !(Number.isInteger(soloSlots) && soloSlots >= 1)) {
    throw new Error(`merge-train: illegal soloSlots '${String(soloSlots)}'`)
  }
  const slots = soloSlots ?? soloFanoutSlots(null).length
  return { slots, ceiling: SOLO_ROUNDS_BUDGET * slots }
}

/**
 * N recorded on the queue file, clamped to `ceiling`; ADAPTIVE_START (clamped) when none was recorded. A
 * non-integer or < 1 value is a hard error.
 */
export function queueAdaptiveSize(q: { readonly batchSize?: unknown }, ceiling: number): number {
  const n = q.batchSize
  if (n === undefined || n === null) return Math.min(ADAPTIVE_START, ceiling)
  if (Number.isInteger(n) && (n as number) >= 1) return Math.min(n as number, ceiling)
  throw new Error(`merge-train queue has an illegal batchSize '${String(n)}'`)
}

/** Ceiling recorded at claim time (`q.batchCeiling`); the probe-unavailable default when none was recorded. */
function recordedCeiling(q: { readonly batchCeiling?: unknown }): number {
  const c = q.batchCeiling
  if (c === undefined || c === null) return adaptiveCeiling(null).ceiling
  if (Number.isInteger(c) && (c as number) >= 1) return c as number
  throw new Error(`merge-train queue has an illegal batchCeiling '${String(c)}'`)
}

/**
 * Outcome of one claimed batch from its merge-batch rows. `passed_first_try`: something MERGED, no gate failed,
 * and every MERGED row landed the same tip (one combined gate). `split`: a gate failed or the landings spread
 * over several tips (solo fan-out / bisect). `none`: no gate verdict (conflicts, red main, dry-run, re-queues).
 * Residual: a red combined gate whose members all pass solo and land as ONE rolling group reads as a pass.
 */
export type BatchOutcome = 'passed_first_try' | 'split' | 'none'
export function batchOutcome(
  rows: readonly { readonly status?: unknown; readonly sha?: unknown }[],
): BatchOutcome {
  if (rows.some(r => FAIL.includes(String(r.status)))) return 'split'
  const tips = new Set(rows.filter(r => r.status === MERGE_STATUS.MERGED).map(r => String(r.sha)))
  if (tips.size > 1) return 'split'
  return tips.size === 1 ? 'passed_first_try' : 'none'
}

/** N after a batch: doubled (<= ceiling) on a first-try pass, halved (>= 1) on a split, else unchanged (<= ceiling). */
export function nextAdaptiveSize(n: number, outcome: BatchOutcome, ceiling: number): number {
  if (outcome === 'passed_first_try') return Math.min(2 * n, ceiling)
  if (outcome === 'split') return Math.max(1, Math.min(Math.floor(n / 2), ceiling))
  return Math.min(n, ceiling)
}

/**
 * Settle-path hook (merge-train-queue.mjs `applyBatchResults`, inside `withQueue`): fold a sized-lane (non-critical) batch's
 * outcome into `q.batchSize`, clamped to the ceiling recorded at claim time (`q.batchCeiling`). Critical
 * single-ticket batches never resize the normal lane. Returns the log line.
 */
export function recordBatchOutcome(
  q: { batchSize?: unknown; readonly batchCeiling?: unknown },
  claimed: readonly { readonly branch: string; readonly priority?: unknown }[],
  rows: readonly { readonly branch?: unknown; readonly status?: unknown; readonly sha?: unknown }[],
): string | null {
  if (!claimed.some(c => entryPriority(c) !== 'critical')) return null
  const mine = new Set(claimed.map(c => c.branch))
  const outcome = batchOutcome(rows.filter(r => mine.has(String(r.branch))))
  const ceiling = recordedCeiling(q)
  const from = queueAdaptiveSize(q, ceiling)
  q.batchSize = nextAdaptiveSize(from, outcome, ceiling)
  return `BATCH_ADAPT outcome=${outcome} adaptive=${from}->${q.batchSize as number}`
}

export interface BatchSize extends PassRate, AdaptiveCeiling {
  /** Claim bound: min(adaptive, passRate). */
  readonly n: number
  /** Adaptive N, already clamped to `ceiling`. */
  readonly adaptive: number
  readonly passRate: number | null
}

/**
 * Normal-lane claim bound from the queue's adaptive N (clamped to the solo-capacity ceiling for `soloSlots`) and
 * the rolling-window pass-rate size over `q.entries`. Records the ceiling on the queue (`q.batchCeiling`) so the
 * settle path clamps doubling to the same capacity.
 */
export function sizeReadyBatch(
  q: { readonly entries: readonly SettledTicket[]; batchSize?: unknown; batchCeiling?: unknown },
  soloSlots: number | null,
  nowMs: number,
): BatchSize {
  const cap = adaptiveCeiling(soloSlots)
  const adaptive = queueAdaptiveSize(q, cap.ceiling)
  q.batchCeiling = cap.ceiling
  const rate = firstTryPassRate(q.entries, nowMs)
  const passRate = batchSizeForPassRate(rate.p)
  return { ...rate, ...cap, adaptive, passRate, n: Math.min(adaptive, passRate ?? adaptive) }
}

/** `BATCH_SIZE n=<claimed> adaptive=<N> passRate=<size|none> queued=<depth> ceiling=<c> slots=<s>`. */
export function formatBatchSizeLine(s: BatchSize, claimed: number, queued: number): string {
  const head = `BATCH_SIZE n=${claimed} adaptive=${s.adaptive} passRate=${s.passRate ?? 'none'}`
  return `${head} queued=${queued} ceiling=${s.ceiling} slots=${s.slots}`
}

/**
 * Bounded reclaim: in-flight tickets whose claimant is dead go back to `queued` keeping their original
 * `enqueuedAt` (claimed oldest first under the same N, never bypassing it). Returns one
 * `RECLAIMED n=<k> from_pid=<p>` line per dead claimant.
 */
export function reclaimDeadClaims(
  entries: { state?: unknown; claimedBy?: unknown; updatedAt?: unknown; attempts?: unknown }[],
  alive: (pid: unknown) => boolean,
  at: string,
): string[] {
  const byPid = new Map<string, number>()
  for (const e of entries) {
    if (e.state !== 'in_flight' || alive(e.claimedBy)) continue
    byPid.set(String(e.claimedBy), (byPid.get(String(e.claimedBy)) ?? 0) + 1)
    // The dead claim never produced a verdict: refund its attempt, or reclaims (operator kills, consumer crashes)
    // drain the MAX_ATTEMPTS re-queue budget (2026-12-10: "budget exhausted after 13 attempt(s)" with a cap of 3).
    const attempts = typeof e.attempts === 'number' ? Math.max(0, e.attempts - 1) : 0
    Object.assign(e, { state: 'queued', claimedBy: null, updatedAt: at, attempts })
  }
  return [...byPid].map(([pid, k]) => `RECLAIMED n=${k} from_pid=${pid}`)
}
