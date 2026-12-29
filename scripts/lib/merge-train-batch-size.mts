/**
 * Pass-rate-sized merge-train batches (pure helpers for scripts/lib/merge-train-queue.mjs `dequeueReadyBatch`).
 *
 * Ejection-aware pass-rate bound (`batchSizeForPassRate`): a red batch does not cost a full solo fan-out. merge-batch
 * ejects the red gate's owner and re-gates the rest together once; only when that re-gate is red too (two or more
 * red members) do the remaining N - 1 members fan out solo. With a first-try pass rate p the expected gate runs of a
 * batch of N >= 2 are
 *   G(N) = 1 + (1 - p^N) + P(>= 2 red) x (N - 1),   P(>= 2 red) = 1 - p^N - N (1 - p) p^(N - 1),
 * (G(1) = 1: a red solo just fails), about 1.4 / 2.1 / 3.5 at N = 2 / 4 / 6 for p = 0.8. The bound is the N that
 * maximises expected landed branches per gate run, N p / G(N) (smallest N on a tie), searched up to the adaptive
 * ceiling: p = 0.8 -> 4, p = 0.9 -> 6, p <= 0.3 -> 1. No bound when p = 1 or the window holds no samples.
 *
 * The claim is min(adaptive N, pass-rate bound), clamped into the operator band (`batchBand`) when one is set.
 * Adaptive N lives on the queue file (`batchSize`): 8 when unrecorded, doubled after a batch whose combined gate
 * passed first try, halved (>= 1) after a batch that needed solo fan-out / bisect (kept when one owner ejection
 * resolved a single red member: cause `ejected`), always clamped to [1, ceiling]. The ceiling tracks solo fan-out
 * capacity: a failed batch of N costs about ceil(N / soloSlots) solo rounds, so ceiling = SOLO_ROUNDS_BUDGET x
 * soloSlots, soloSlots from the CONFIGURED gate pool (`ceilingSoloSlots`: a busy-but-online node still counts); the
 * momentary solo fan-out probe only when the configured probe is unavailable or fails, and the 2-slot
 * `soloFanoutSlots(null)` default when that one is unavailable too. It never falls back to the whole queue depth, so
 * a consumer restart over a deep backlog (or dead-claimant reclaim) claims at most N oldest tickets.
 *
 * p is measured per pass-rate lane (`critical` by each ticket's OWN priority, else `kernel` vs non-kernel `rest` by its
 * enqueue-time `nonKernel` class; GATE-KERNEL-LANE a) from the queue file
 * itself: tickets SETTLED inside the rolling window on their FIRST claim (`attempts === 1`) with a gate verdict.
 * MERGED / PASS count as passes, GATE_FAILED / FAIL as failures; every other status (MAIN_RED, conflicts,
 * kernel-review blocks, NOOP, re-queues) is not a gate verdict on the ticket and is not sampled. A repaired
 * re-enqueue (new head) keeps its earlier head's gate-failure `failure` record through landing, so it samples as a
 * failure whatever its own verdict (residual: the record has no timestamp; the repaired head's settle time is
 * the one windowed). The claimed lane's bound uses that lane's p; an empty lane window adds no bound.
 *
 * An `unverified` ticket (its pre-enqueue check reached no verdict, pre-enqueue-deferral.mts) is not grouped:
 * `isolateUnverified` claims it alone when it leads, else leaves it queued. The exception is a check that never ran for
 * want of a node (`checkNeverRan`): ONE such ticket may share a batch, as a rider that leaves first if the gate is red
 * (15 of 16 landed without a gate failure while a full pool made each gate alone, 2026-12-29). It never holds the train: while it gates,
 * a speculative batch or a critical ticket stacks on its candidate like on any head (merge-train-speculative.mts),
 * discarded if it fails. A ticket whose
 * check re-runs in the background (`recheck_pending`, merge-train-unverified-recheck.mts) is never claimed while its
 * owner lives (`recheckPendingHold`): verified tickets behind it batch; its re-check's outcome decides what it becomes.
 *
 * A ticket re-armed after two gate failures in a row (`gateFailureStanding`: GATE_FAILED / FAIL verdicts with no flake
 * between them; a conflict or an infra retry is no verdict) is isolated exactly like an unverified
 * one, so a branch that keeps failing the same tests never ejects riders on every repair; a speculative batch still
 * stacks on it. After ONE failure it groups like a fresh ticket: in a day 41 of 43 repaired branches passed their next
 * gate (fresh ones: 589 of 632), while waiting to lead the queue alone cost them up to 84 minutes (2026-12-26). Critical tickets are exempt (a red-main / P0 fix keeps its lane's behavior),
 * except that one whose last gate reached no verdict leads without riders until a gate decides (`leadSoloReason`).
 */
import type { BootIdentity } from './boot-safe-lock.mts'
import { assertNever, runFaultRow, settleRow } from './merge-infra-verdict.mts'
import { checkNeverRan, isUnverifiedTicket, recheckPendingFact } from './pre-enqueue-deferral.mts'
import { claimEndedByStop } from './merge-train-claim-stop.mts'
import { inCriticalScope } from './merge-train-critical-scope.mts'
import {
  settleRequeue,
  type RequeueCauseKind,
  type RequeueRow,
  type SettleRequeueKind,
} from './merge-train-first-enqueue.mts'
import { MERGE_STATUS } from './merge-status.mts'
import { sameLaneAndDocker } from './merge-train-lane-hint.mts'
import {
  entryPriority,
  isKernelTicket,
  isPiggybackLead,
  type LaneSelection,
  type QueuedTicket,
} from './merge-train-priority.mts'
import { soloFanoutSlots, type LocalGate } from './merge-batch-solo-fanout.mts'

/** Rolling window the first-try pass rate is measured over. */
export const PASS_RATE_WINDOW_MS = 60 * 60 * 1000

const PASS: readonly string[] = [MERGE_STATUS.MERGED, MERGE_STATUS.PASS]
const FAIL: readonly string[] = [MERGE_STATUS.GATE_FAILED, MERGE_STATUS.FAIL]

/** Queue-entry fields the estimator reads (merge-train-queue.mjs entries carry all of them once settled). */
export interface SettledTicket {
  readonly sha: unknown
  readonly priority: unknown
  readonly state: unknown
  readonly status: unknown
  readonly attempts: unknown
  readonly updatedAt: unknown
  /** Shepherd record of the latest rejecting verdict (merge-train-settlement.mts `failureRecord`), or null. */
  readonly failure: unknown
  /** Enqueue-time fast-lane class (merge-train-queue-store.mts `enqueueBranch`); absent (legacy) = kernel. */
  readonly nonKernel?: unknown
}

/**
 * Pass-rate lanes: critical tickets (P0 fix-forwards) fail far more often than the rest, and non-critical kernel
 * tickets more often than non-kernel ones, so each samples, sizes and adapts on its own (GATE-KERNEL-LANE a).
 */
export type PassRateLane = 'critical' | 'kernel' | 'rest'
/** Lanes with their own adaptive N on the queue file; a critical claim reads the `rest` N and never records one. */
export type AdaptiveLane = Exclude<PassRateLane, 'critical'>
export function passRateLane(t: {
  readonly priority?: unknown
  readonly nonKernel?: unknown
}): PassRateLane {
  if (entryPriority(t) === 'critical') return 'critical'
  return isKernelTicket(t) ? 'kernel' : 'rest'
}

/** Queue-file key of `lane`'s adaptive N: `batchSize` stays the `rest` lane's (queues written before the kernel lane). */
function adaptiveKey(lane: AdaptiveLane): 'batchSize' | 'kernelBatchSize' {
  switch (lane) {
    case 'rest':
      return 'batchSize'
    case 'kernel':
      return 'kernelBatchSize'
    default:
      return assertNever(lane)
  }
}

/** The adaptive lane a claim of `lane` reads N from: its own, or the `rest` N for a critical claim. */
function readLane(lane: PassRateLane): AdaptiveLane {
  switch (lane) {
    case 'critical':
    case 'rest':
      return 'rest'
    case 'kernel':
      return 'kernel'
    default:
      return assertNever(lane)
  }
}

type AdaptiveSizes = { readonly batchSize?: unknown; readonly kernelBatchSize?: unknown }

export interface PassRate {
  readonly lane: PassRateLane
  /** null when the lane's window holds no first-try gate verdict. */
  readonly p: number | null
  readonly samples: number
}

/** A gate-failure `failure` record (GATE_FAILED / FAIL) stamped with the head it failed on, else null. */
function gateFailure(failure: unknown): { readonly sha: string; readonly status: string } | null {
  if (typeof failure !== 'object' || failure === null) return null
  const { sha, status } = failure as { readonly sha?: unknown; readonly status?: unknown }
  return typeof sha === 'string' && FAIL.includes(String(status))
    ? { sha, status: String(status) }
    : null
}

/**
 * Every head sha the queue saw fail, whatever branch carries it now (P0-FIX-ORDER a: such a head no longer leads as an
 * overdue P0 fix): the head a re-queue replaced in state `failed` (`requeues`, which a same-head re-arm appends to), and
 * the head of a ticket's recorded gate failure (a failed head re-enqueued under another branch name).
 */
export function failedHeads(
  entries: readonly { readonly requeues?: unknown; readonly failure?: unknown }[],
): ReadonlySet<string> {
  return new Set(
    entries.flatMap(e => {
      const rows = Array.isArray(e.requeues) ? (e.requeues as readonly RequeueRow[]) : []
      const gate = gateFailure(e.failure)
      return [
        ...rows.filter(r => r.prevState === 'failed').map(r => r.prevSha),
        ...(gate ? [gate.sha] : []),
      ]
    }),
  )
}

/**
 * `failure` a ticket keeps when it is re-enqueued on a new head (merge-train-queue-store.mts `enqueueBranch`) or lands
 * (`applyBatchResults`) at `sha`: an unlanded branch's gate failure on an EARLIER head (the repair's first try);
 * null otherwise (a landed branch re-used for new work starts clean, other rejecting verdicts are not carried).
 */
export function earlierGateFailure(
  cur: { readonly state: unknown; readonly failure: unknown } | undefined,
  sha: string,
): unknown {
  if (!cur || cur.state === 'landed') return null
  const g = gateFailure(cur.failure)
  return g && g.sha !== sha ? cur.failure : null
}

/** `lane`'s first-try pass rate over tickets settled in (nowMs - windowMs, nowMs]. */
export function firstTryPassRate(
  entries: readonly SettledTicket[],
  nowMs: number,
  lane: PassRateLane,
  windowMs: number = PASS_RATE_WINDOW_MS,
): PassRate {
  let pass = 0
  let fail = 0
  for (const e of entries) {
    if (e.state !== 'landed' && e.state !== 'failed') continue
    if (passRateLane(e) !== lane) continue
    const at = Date.parse(String(e.updatedAt))
    if (!Number.isFinite(at) || at > nowMs || nowMs - at > windowMs) continue
    const repaired = gateFailure(e.failure)
    if (repaired && repaired.sha !== e.sha) fail += 1 // repaired re-enqueue: its first try failed
    else if (e.attempts !== 1) continue
    else if (PASS.includes(String(e.status))) pass += 1
    else if (FAIL.includes(String(e.status))) fail += 1
  }
  const samples = pass + fail
  return { lane, p: samples ? pass / samples : null, samples }
}

/** The measured share of recent batches whose own gates blamed no member. */
export interface BatchPassRate {
  /** null when the window holds no batch with a gate verdict. */
  readonly p: number | null
  readonly samples: number
}

/**
 * How often a whole batch passes: the batches claimed in (nowMs - windowMs, nowMs], one per claim stamp, red when any
 * member failed its gate. Measured, never `p ** n` of the tickets' rate: failures cluster in a batch, so over three days
 * batches of 4 to 8 passed 78% of the time where the product said 70%, and it kept the next batch waiting.
 */
export function batchPassRate(
  entries: readonly (SettledTicket & {
    readonly claimedAt?: unknown
    readonly joinedBatch?: unknown
    readonly requeues?: unknown
  })[],
  nowMs: number,
  windowMs: number = PASS_RATE_WINDOW_MS,
): BatchPassRate {
  const red = new Map<string, boolean>()
  const note = (claimedAt: unknown, status: unknown) => {
    const at = Date.parse(String(claimedAt))
    if (!Number.isFinite(at) || at > nowMs || nowMs - at > windowMs) return
    const batch = String(claimedAt)
    if (FAIL.includes(String(status))) red.set(batch, true)
    else if (PASS.includes(String(status)) && !red.has(batch)) red.set(batch, false)
  }
  for (const e of entries) {
    // A ticket that joined a red batch's retest (`joinedBatch`: that batch's claim stamp) is no batch of its own.
    if (e.state === 'landed' || e.state === 'failed') note(e.joinedBatch ?? e.claimedAt, e.status)
    // An earlier claim of a re-queued ticket: its row keeps that claim's stamp and verdict.
    for (const r of Array.isArray(e.requeues) ? (e.requeues as Partial<RequeueRow>[]) : [])
      note(r.prevClaimedAt, r.prevStatus)
  }
  const samples = red.size
  const passed = [...red.values()].filter(isRed => !isRed).length
  return { p: samples ? passed / samples : null, samples }
}

/** Expected gate runs G(n) of a batch of n at first-try pass rate p (eject the red owner, re-gate the rest once). */
function ejectionGateRuns(n: number, p: number): number {
  if (n === 1) return 1
  const allPass = p ** n
  const twoRed = 1 - allPass - n * (1 - p) * p ** (n - 1)
  return 1 + (1 - allPass) + Math.max(0, twoRed) * (n - 1)
}

/**
 * The n in [1, ceiling] maximising expected landed branches per gate run, n p / G(n) (smallest n on a tie); null
 * (no extra bound) when p is 1 or unknown.
 */
export function batchSizeForPassRate(p: number | null, ceiling: number): number | null {
  if (p === null || p >= 1) return null
  if (!(Number.isInteger(ceiling) && ceiling >= 1)) {
    throw new Error(`merge-train: illegal batch ceiling '${String(ceiling)}'`)
  }
  let best = 1
  let bestRate = Math.max(0, p)
  for (let n = 2; n <= ceiling; n += 1) {
    const rate = (n * p) / ejectionGateRuns(n, p)
    if (rate > bestRate + 1e-12) [best, bestRate] = [n, rate]
  }
  return best
}

/** Adaptive start size N of each adaptive lane (when its queue-file key is unrecorded). */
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
 * `lane`'s N recorded on the queue file, clamped to `ceiling`; ADAPTIVE_START (clamped) when none was recorded. A
 * non-integer or < 1 value is a hard error.
 */
export function queueAdaptiveSize(q: AdaptiveSizes, ceiling: number, lane: AdaptiveLane): number {
  const key = adaptiveKey(lane)
  const n = q[key]
  if (n === undefined || n === null) return Math.min(ADAPTIVE_START, ceiling)
  if (Number.isInteger(n) && (n as number) >= 1) return Math.min(n as number, ceiling)
  throw new Error(`merge-train queue has an illegal ${key} '${String(n)}'`)
}

/** Ceiling recorded at claim time (`q.batchCeiling`); the probe-unavailable default when none was recorded. */
function recordedCeiling(q: { readonly batchCeiling?: unknown }): number {
  const c = q.batchCeiling
  if (c === undefined || c === null) return adaptiveCeiling(null).ceiling
  if (Number.isInteger(c) && (c as number) >= 1) return c as number
  throw new Error(`merge-train queue has an illegal batchCeiling '${String(c)}'`)
}

/**
 * Why a batch split (BATCH_ADAPT `cause=`), from its merge-batch rows:
 *   ejected     exactly one member's gate failed and every other member landed on one tip: the owner ejection
 *               resolved the red batch in one re-gate (keeps N; residual: one rolling solo group reads alike);
 *   single_red  exactly one member's gate failed and the rest did not land together (fan-out / bisect / left);
 *   gate        two or more members' gates failed;
 *   flake       no member's gate failed and every member landed, over several tips: the red combined gate was
 *               reproduced by no member (solo passers landing in rolling groups);
 *   rolling     no member's gate failed, the landings spread over several tips and some member did not land
 *               (a landing-side split: kernel-review block, dropped / base-moved ticket, landing fault bisect).
 */
export type BatchSplitCause = 'ejected' | 'gate' | 'rolling' | 'single_red' | 'flake'

/**
 * Outcome of one claimed batch from its merge-batch rows. `passed_first_try`: something MERGED, no gate failed,
 * and every MERGED row landed the same tip (one combined gate). `split`: a gate failed or the landings spread
 * over several tips (solo fan-out / bisect), with its `cause`. `none`: no gate verdict (conflicts, red main,
 * dry-run, re-queues). A classified infra fault (merge-batch `outcome: 'infra_fault'` rows: MERGE_INFRA_FAULT,
 * unreachable gate host, landing fault) without a real gate failure is `none` too: host contention never halves N.
 * Residual: a red combined gate whose members all pass solo and land as ONE rolling group reads as a pass.
 */
export type BatchOutcome =
  | { readonly kind: 'passed_first_try' }
  | { readonly kind: 'split'; readonly cause: BatchSplitCause }
  | { readonly kind: 'none' }
export function batchOutcome(
  rows: readonly {
    readonly status?: unknown
    readonly sha?: unknown
    readonly outcome?: unknown
  }[],
): BatchOutcome {
  const red = rows.filter(r => FAIL.includes(String(r.status))).length // one row per member
  const merged = rows.filter(r => r.status === MERGE_STATUS.MERGED)
  const tips = new Set(merged.map(r => String(r.sha)))
  if (red > 1) return { kind: 'split', cause: 'gate' }
  if (red === 1) {
    const resolved = merged.length > 0 && merged.length === rows.length - 1 && tips.size === 1
    return { kind: 'split', cause: resolved ? 'ejected' : 'single_red' }
  }
  if (rows.some(r => r.outcome === 'infra_fault')) return { kind: 'none' }
  if (tips.size > 1)
    return { kind: 'split', cause: merged.length === rows.length ? 'flake' : 'rolling' }
  return tips.size === 1 ? { kind: 'passed_first_try' } : { kind: 'none' }
}

/** Whether a split halves N: every cause but `ejected` (one owner ejection + one re-gate resolved the red batch). */
function splitHalves(cause: BatchSplitCause): boolean {
  switch (cause) {
    case 'ejected':
      return false
    case 'gate':
    case 'rolling':
    case 'single_red':
    case 'flake':
      return true
    default:
      return assertNever(cause)
  }
}

/**
 * N after a batch: doubled (<= ceiling) on a first-try pass, halved (>= 1) on a split ejection did not resolve, else
 * unchanged (<= ceiling).
 */
export function nextAdaptiveSize(n: number, outcome: BatchOutcome, ceiling: number): number {
  switch (outcome.kind) {
    case 'passed_first_try':
      return Math.min(2 * n, ceiling)
    case 'split':
      if (!splitHalves(outcome.cause)) return Math.min(n, ceiling)
      return Math.max(1, Math.min(Math.floor(n / 2), ceiling))
    case 'none':
      return Math.min(n, ceiling)
    default:
      return assertNever(outcome)
  }
}

export const BATCH_ADAPT_TAG = 'BATCH_ADAPT'

/** The BATCH_ADAPT line: `cause=` names why a split batch split (absent on a pass / no verdict). */
function formatBatchAdaptLine(
  o: BatchOutcome,
  from: number,
  to: number,
  lane: AdaptiveLane,
): string {
  const cause = o.kind === 'split' ? ` cause=${o.cause}` : ''
  return `${BATCH_ADAPT_TAG} outcome=${o.kind} adaptive=${from}->${to} lane=${lane}${cause}`
}

/**
 * Adaptive lane a settled claim folds into: null for an all-critical batch (it never resizes a lane), `rest` for a
 * P0 batch with piggybacked riders (pre-kernel-lane behaviour), else the class of the homogeneous claim
 * (merge-train-priority.mts `composeClaim`): `kernel` when it holds a kernel ticket.
 */
function settleLane(
  claimed: readonly { readonly priority?: unknown; readonly nonKernel?: unknown }[],
): AdaptiveLane | null {
  const lanes = claimed.map(passRateLane)
  if (!lanes.some(l => l !== 'critical')) return null
  if (lanes.includes('critical')) return 'rest'
  return lanes.includes('kernel') ? 'kernel' : 'rest'
}

/**
 * Settle-path hook (merge-train-settlement.mts `applyBatchResults`, inside `withQueue`): fold a sized-lane (non-critical)
 * batch's outcome into its own lane's N (`settleLane`: a failed kernel batch lowers only `q.kernelBatchSize`), clamped
 * to the ceiling recorded at claim time (`q.batchCeiling`). Critical single-ticket batches never resize a lane.
 * Returns the log line.
 */
export function recordBatchOutcome(
  q: { batchSize?: unknown; kernelBatchSize?: unknown; readonly batchCeiling?: unknown },
  claimed: readonly {
    readonly branch: string
    readonly priority?: unknown
    readonly nonKernel?: unknown
  }[],
  rows: readonly {
    readonly branch?: unknown
    readonly status?: unknown
    readonly sha?: unknown
    readonly outcome?: unknown
  }[],
): string | null {
  const lane = settleLane(claimed)
  if (lane === null) return null
  const mine = new Set(claimed.map(c => c.branch))
  const outcome = batchOutcome(rows.filter(r => mine.has(String(r.branch))))
  const ceiling = recordedCeiling(q)
  const from = queueAdaptiveSize(q, ceiling, lane)
  const to = nextAdaptiveSize(from, outcome, ceiling)
  q[adaptiveKey(lane)] = to
  return formatBatchAdaptLine(outcome, from, to, lane)
}

/**
 * Operator batch band (`q.batchBand`, set by the `batch-band` CLI verb): every claim holds between `min` and `max`
 * tickets (fewer only when fewer are queued), overriding the pass-rate bound; the solo-capacity ceiling still wins.
 */
export interface BatchBand {
  readonly min: number
  readonly max: number
}

/** A band from raw `min` / `max` values: integers with 1 <= min <= max, else a hard error (no silent fallback). */
export function parseBatchBand(min: unknown, max: unknown): BatchBand {
  if (
    Number.isInteger(min) &&
    Number.isInteger(max) &&
    (min as number) >= 1 &&
    (min as number) <= (max as number)
  ) {
    return { min: min as number, max: max as number }
  }
  throw new Error(
    `merge-train queue has an illegal batchBand min='${String(min)}' max='${String(max)}'`,
  )
}

/** The band recorded on the queue file; null when absent (pre-band behaviour). A malformed value throws. */
export function queueBatchBand(q: { readonly batchBand?: unknown }): BatchBand | null {
  const b = q.batchBand
  if (b === undefined || b === null) return null
  if (typeof b !== 'object')
    throw new Error(`merge-train queue has an illegal batchBand '${String(b)}'`)
  const { min, max } = b as { readonly min?: unknown; readonly max?: unknown }
  return parseBatchBand(min, max)
}

/** n = clamp(bound, band.min, min(band.max, ceiling)); the ceiling wins over band.min. No band: bound unchanged. */
export function applyBatchBand(bound: number, band: BatchBand | null, ceiling: number): number {
  if (band === null) return bound
  return Math.min(Math.max(bound, band.min), band.max, ceiling)
}

/**
 * `batch-band --min <a> --max <b>` | `batch-band --clear` (merge-train-queue.mjs CLI): records / removes
 * `q.batchBand` through `update` (the queue lock) and returns the `BATCH_BAND min=<a> max=<b>` | `BATCH_BAND cleared`
 * line; null for a malformed invocation (usage).
 */
export function batchBandCli(
  o: { readonly clear?: unknown; readonly min?: unknown; readonly max?: unknown },
  update: (mutate: (q: { batchBand?: unknown }) => void) => void,
): string | null {
  if (o.clear === true) {
    if (o.min !== undefined || o.max !== undefined) return null
    update(q => {
      delete q.batchBand
    })
    return 'BATCH_BAND cleared'
  }
  if (typeof o.min !== 'string' || typeof o.max !== 'string') return null
  const num = (v: string) => (v !== '' && String(Number(v)) === v ? Number(v) : v)
  const band = parseBatchBand(num(o.min), num(o.max))
  update(q => {
    q.batchBand = { min: band.min, max: band.max }
  })
  return `BATCH_BAND min=${band.min} max=${band.max}`
}

/** The configured gate-pool probe fields the ceiling reads (pool-gate-capacity.mts `probeConfiguredGatePoolCapacity`). */
export interface ConfiguredGateSlots {
  readonly configuredSoloSlots: number
}

export const BATCH_CEILING_FALLBACK_TAG = 'BATCH_CEILING_FALLBACK'

/**
 * Solo slots the adaptive ceiling is sized from (merge-batch.mjs `runQueuedBatch`): the configured gate pool's
 * `configuredSoloSlots` (a busy-but-online node still counts), so momentary CPU saturation never caps N at 2. A
 * `configured` probe that is unavailable (null: injected / local gates), throws, or counts no gate slot keeps today's
 * momentary solo fan-out slots (`soloFanoutSlots` over the `soloHosts` picker), logging one
 * `BATCH_CEILING_FALLBACK reason=<..> slots=<n>` line.
 */
export async function ceilingSoloSlots(io: {
  readonly configured: (() => Promise<ConfiguredGateSlots>) | null
  readonly soloHosts: () => Promise<readonly string[] | null>
  readonly localGate: LocalGate
  readonly log: (line: string) => void
}): Promise<number> {
  let reason: string
  if (io.configured === null) reason = 'probe_unavailable'
  else {
    try {
      const slots = (await io.configured()).configuredSoloSlots
      if (Number.isInteger(slots) && slots >= 1) return slots
      reason = `no_configured_gate_slots configured=${String(slots)}`
    } catch (err) {
      const detail = String((err as Error)?.message ?? err).replace(/\s+/g, ' ')
      reason = `probe_failed detail=${JSON.stringify(detail)}`
    }
  }
  const slots = soloFanoutSlots(await io.soloHosts(), io.localGate).length
  io.log(`${BATCH_CEILING_FALLBACK_TAG} reason=${reason} slots=${slots}`)
  return slots
}

export interface BatchSize extends PassRate, AdaptiveCeiling {
  /** Operator band the claim bound was clamped into; null when none is set. */
  readonly band: BatchBand | null
  /** Claim bound: min(adaptive, passRate), clamped into the band (ceiling wins). */
  readonly n: number
  /** Adaptive N, already clamped to `ceiling`. */
  readonly adaptive: number
  readonly passRate: number | null
}

/**
 * Claim bound for a batch of pass-rate `lane` (merge-train-priority.mts `composeClaim`) from that lane's adaptive N
 * (clamped to the solo-capacity ceiling for `soloSlots`) and its rolling-window size over `q.entries`. A sized-lane
 * (non-critical) claim records the ceiling on the queue (`q.batchCeiling`) so the settle path clamps doubling to the
 * same capacity.
 */
export function sizeReadyBatch(
  q: AdaptiveSizes & {
    readonly entries: readonly SettledTicket[]
    batchCeiling?: unknown
    readonly batchBand?: unknown
  },
  soloSlots: number | null,
  nowMs: number,
  lane: PassRateLane,
): BatchSize {
  const cap = adaptiveCeiling(soloSlots)
  const adaptive = queueAdaptiveSize(q, cap.ceiling, readLane(lane))
  // Only the sized lanes settle into their N (recordBatchOutcome), so only they record the settle-time ceiling:
  // a critical claimant's own probe (often 1 slot) must not clamp the sized lanes' doubling to its ceiling.
  if (lane !== 'critical') q.batchCeiling = cap.ceiling
  const rate = firstTryPassRate(q.entries, nowMs, lane)
  const passRate = batchSizeForPassRate(rate.p, cap.ceiling)
  const band = queueBatchBand(q)
  const n = applyBatchBand(Math.min(adaptive, passRate ?? adaptive), band, cap.ceiling)
  return { ...rate, ...cap, adaptive, passRate, band, n }
}

/**
 * The batch the smart coalesce window (merge-train-coalesce.mts) fills toward: the non-critical claim bound from the
 * queue's adaptive N under the ceiling recorded at the last claim, that lane's pass-rate bound, and the band. Pure:
 * never records anything on `q` (only the claim does).
 */
export function coalesceTargetSize(
  q: { readonly entries: readonly SettledTicket[]; readonly batchSize?: unknown } & {
    readonly batchCeiling?: unknown
    readonly batchBand?: unknown
  },
  nowMs: number,
): number {
  const ceiling = recordedCeiling(q)
  const adaptive = queueAdaptiveSize(q, ceiling, 'rest')
  const passRate = batchSizeForPassRate(firstTryPassRate(q.entries, nowMs, 'rest').p, ceiling)
  return applyBatchBand(Math.min(adaptive, passRate ?? adaptive), queueBatchBand(q), ceiling)
}

/**
 * `BATCH_SIZE lane=<lane> p=<p|none> samples=<k> n=<claimed> adaptive=<N> passRate=<size|none> queued=<depth>
 * ceiling=<c> slots=<s> band=<min>-<max>|none` (every lane, critical included).
 */
export function formatBatchSizeLine(s: BatchSize, claimed: number, queued: number): string {
  const rate = `lane=${s.lane} p=${s.p === null ? 'none' : s.p.toFixed(2)} samples=${s.samples}`
  const head = `BATCH_SIZE ${rate} n=${claimed} adaptive=${s.adaptive} passRate=${s.passRate ?? 'none'}`
  const band = s.band === null ? 'none' : `${s.band.min}-${s.band.max}`
  return `${head} queued=${queued} ceiling=${s.ceiling} slots=${s.slots} band=${band}`
}

/**
 * Bounded reclaim: in-flight tickets whose claimant is dead go back to `queued` keeping their original
 * `enqueuedAt` (claimed oldest first under the same N, never skipping past it). A dead claim is a `crash` infra fault on
 * the claimed head, settled through the fault-kind table (merge-infra-verdict settleRow): its attempt is refunded
 * and it is charged to `infraFaults`, so a head that keeps killing its consumer ends `failed` after RETRY_BUDGET
 * reclaims instead of being re-claimed forever. A claim its claimant marked `claimStop` before dying (an external stop:
 * the consumer's own restart, an operator stop; merge-train-claim-stop.mts) gated nothing on the head: an environment
 * fault (runFaultRow `callerStopping`), re-queued with its attempt refunded and never charged. Returns one
 * `RECLAIMED n=<k> from_pid=<p> cause=stop|crash` line per dead claimant and cause, and one `RECLAIM_EXHAUSTED` line
 * per ticket the budget ended (its failure main unknown: `failedMainSha: null`).
 */
export function reclaimDeadClaims(
  entries: {
    branch?: unknown
    sha?: unknown
    state?: unknown
    claimedBy?: unknown
    updatedAt?: unknown
    attempts?: unknown
    infraFaults?: unknown
    claimStop?: unknown
    failedMainSha?: unknown
  }[],
  alive: (pid: unknown) => boolean,
  at: string,
): string[] {
  const byPid = new Map<string, number>()
  const exhausted: string[] = []
  for (const e of entries) {
    if (e.state !== 'in_flight' || alive(e.claimedBy)) continue
    const stopped = claimEndedByStop(e)
    const from = `from_pid=${String(e.claimedBy)} cause=${stopped ? 'stop' : 'crash'}`
    byPid.set(from, (byPid.get(from) ?? 0) + 1)
    delete e.claimStop
    // The dead claim never produced a verdict: refund its attempt, or reclaims (operator kills, consumer crashes)
    // drain the MAX_ATTEMPTS re-queue budget (2026-12-10: "budget exhausted after 13 attempt(s)" with a cap of 3).
    const attempts = typeof e.attempts === 'number' ? Math.max(0, e.attempts - 1) : 0
    const charged = typeof e.infraFaults === 'number' ? e.infraFaults : 0
    const infra = settleRow(runFaultRow('crash', String(e.sha ?? ''), stopped), charged)
    switch (infra.kind) {
      case 'verdict':
      case 'infra_retry':
        settleRequeue(e, 'reclaimed', null, at) // the re-queue stamp every latest-enqueue reader counts from
        Object.assign(e, { state: 'queued', claimedBy: null, updatedAt: at, attempts })
        if (infra.kind === 'infra_retry') e.infraFaults = infra.infraFaults
        break
      case 'infra_exhausted': {
        const reason = `infra retry budget exhausted after ${infra.infraFaults} dead claim(s) on this head`
        const status = MERGE_STATUS.UNRESOLVED
        // No main is observed here: `failedMainSha: null` (unknown) makes merge-train-queue-store.mts enqueueBranch anchor it to
        // the first same-head enqueue's main, so only a main move re-arms the budget (never the next discovery tick).
        Object.assign(e, {
          state: 'failed',
          status,
          reason,
          claimedBy: null,
          updatedAt: at,
          attempts,
          failedMainSha: null,
        })
        e.infraFaults = infra.infraFaults
        exhausted.push(
          `RECLAIM_EXHAUSTED branch=${String(e.branch)} infra_faults=${infra.infraFaults}`,
        )
        break
      }
      default:
        assertNever(infra)
    }
  }
  return [...[...byPid].map(([from, k]) => `RECLAIMED n=${k} ${from}`), ...exhausted]
}

/**
 * Is `e` a queued `unverified` ticket a re-check pass picks up (merge-train-unverified-recheck.mts)? An EMERGENCY
 * critical one is not: the emergency lane claims it alone at once (parking it behind a re-check delays a red-main fix).
 */
export function awaitsRecheck(e: {
  readonly state?: unknown
  readonly preEnqueue?: unknown
  readonly priority?: unknown
  readonly laneAdmission?: unknown
}): boolean {
  return e.state === 'queued' && isUnverifiedTicket(e) && !inCriticalScope(e, 'emergency')
}

/** Settle-time re-queue causes (merge-train-first-enqueue.mts `SettleRequeueKind`): the same head goes back to
 *  `queued` with no new enqueue, so they never end (or start) a re-arm after a gate failure. */
const SETTLE_REQUEUE_CAUSES: readonly string[] = [
  'retry',
  'neutral',
  'infra_retry',
  'released',
  'reclaimed',
] satisfies readonly SettleRequeueKind[]

/**
 * Whether a ticket was re-armed after two gate failures in a row (closed: `kind` is exhaustive), with the latest one.
 * Read off its typed `requeues` rows (merge-train-first-enqueue.mts `carryFirstEnqueue`), newest first: a row that
 * replaced a `failed` ticket with a gate failure (GATE_FAILED / FAIL) counts; a `flake` re-arm (the head's one
 * cross-host flake retry) ends the scan as `clean`; any other row (a settle-time re-queue, a conflict, a `new_head` push
 * over a still queued / in-flight ticket) carries no gate verdict and is read past.
 * A pass lands the ticket, and a landed ticket's next enqueue starts with no rows, so the standing clears only once
 * the branch passes a gate.
 */
type GateFailureStanding =
  | { readonly kind: 'clean' }
  | {
      readonly kind: 'rearmed_after_failure'
      readonly failedSha: string
      readonly failedStatus: string
    }
const CLEAN_STANDING: GateFailureStanding = Object.freeze({ kind: 'clean' })

function gateFailureStanding(t: { readonly requeues?: unknown }): GateFailureStanding {
  const rows = Array.isArray(t.requeues) ? (t.requeues as readonly unknown[]) : []
  let latest: Extract<GateFailureStanding, { readonly kind: 'rearmed_after_failure' }> | null = null
  for (let i = rows.length - 1; i >= 0; i--) {
    const row = rows[i] as Partial<Record<keyof RequeueRow, unknown>> | null
    const cause = (row?.cause as { readonly kind?: unknown } | null | undefined)?.kind
    if (cause === ('flake' satisfies RequeueCauseKind)) return CLEAN_STANDING
    if (typeof cause !== 'string' || SETTLE_REQUEUE_CAUSES.includes(cause)) continue
    if (row?.prevState !== 'failed' || !FAIL.includes(String(row.prevStatus))) continue // no gate verdict
    if (latest !== null) return latest
    latest = {
      kind: 'rearmed_after_failure',
      failedSha: String(row?.prevSha ?? ''),
      failedStatus: String(row?.prevStatus),
    }
  }
  return CLEAN_STANDING
}

/**
 * Did the current head's last settled gate end without a verdict (its newest re-queue, speculative releases and dead
 * claims skipped, is an `infra_retry`)? A shared fault marks every member of its batch, so only a critical lead, the
 * one ticket that heads batch after batch, is isolated for it (`leadSoloReason`).
 */
function lastGateHadNoVerdict(t: { readonly requeues?: unknown }): boolean {
  const rows = Array.isArray(t.requeues) ? (t.requeues as readonly unknown[]) : []
  const causes = rows.map(r => (r as { cause?: { kind?: unknown } | null } | null)?.cause?.kind)
  const last = causes.findLast(k => k !== 'released' && k !== 'reclaimed')
  return last === ('infra_retry' satisfies SettleRequeueKind)
}

/** Why a claim isolates a ticket (closed). */
type SoloReason =
  | { readonly kind: 'pre_enqueue_no_verdict' }
  | { readonly kind: 'second_never_checked' }
  | { readonly kind: 'critical_gate_no_verdict' }
  | Extract<GateFailureStanding, { readonly kind: 'rearmed_after_failure' }>

/**
 * Why a claim isolates `t` wherever it stands (null: it groups): its pre-enqueue check ran to no verdict, or it was
 * re-armed after a failure. One ticket whose check never ran groups (`isolateUnverified` leaves a second one queued).
 */
function soloReason(t: {
  readonly preEnqueue?: unknown
  readonly requeues?: unknown
  readonly priority?: unknown
}): SoloReason | null {
  if (isUnverifiedTicket(t) && !checkNeverRan(t)) return { kind: 'pre_enqueue_no_verdict' }
  if (entryPriority(t) === 'critical') return null
  const g = gateFailureStanding(t)
  return g.kind === 'rearmed_after_failure' ? g : null
}

/**
 * Why the claim's lead `t` gates alone: `soloReason`, or it is a critical ticket whose last gate reached no verdict
 * (FIRST-P90-1225-10 a). Lead only: behind another critical lead such a ticket still groups, because leaving it queued
 * would let the batch's normal riders gate ahead of it.
 */
function leadSoloReason(t: Parameters<typeof soloReason>[0]): SoloReason | null {
  const why = soloReason(t)
  if (why !== null || entryPriority(t) !== 'critical' || !lastGateHadNoVerdict(t)) return why
  return { kind: 'critical_gate_no_verdict' }
}

function soloDetail(r: SoloReason): string {
  switch (r.kind) {
    case 'pre_enqueue_no_verdict':
      return 'reason=pre_enqueue_no_verdict (pre-enqueue check reached no verdict)'
    case 'second_never_checked':
      return 'reason=second_never_checked (one ticket no node checked per batch)'
    case 'critical_gate_no_verdict':
      return 'reason=critical_gate_no_verdict (its last gate reached no verdict)'
    case 'rearmed_after_failure':
      return (
        `reason=rearmed_after_failure failed=${r.failedSha.slice(0, 12)} status=${r.failedStatus} ` +
        '(re-armed after two gate failures in a row)'
      )
    default:
      return assertNever(r)
  }
}

/**
 * May waiting ticket `e` join the retest of a red batch's `kept` members (merge-batch-top-up.mts)? Only one that a
 * claim would have grouped with them: their kernel class, gate lane and Docker side, not critical, nothing that gates
 * alone.
 */
export function mayJoinRetest(
  e: Parameters<typeof soloReason>[0] & JoinClassified,
  kept: readonly JoinClassified[],
): boolean {
  return (
    entryPriority(e) !== 'critical' &&
    soloReason(e) === null &&
    !isUnverifiedTicket(e) &&
    kept.every(k => isKernelTicket(k) === isKernelTicket(e)) &&
    sameLaneAndDocker([...kept, e]).includes(e)
  )
}
type JoinClassified = {
  readonly nonKernel?: unknown
  readonly gateLane?: unknown
  readonly needsDocker?: unknown
}

/**
 * The claimable tickets (claim order) a claim may group: an isolated lead alone, else every groupable one. Isolated:
 * an unverified ticket (but the first whose check never ran), or one re-armed after two gate failures in a row (`gateFailureStanding`), so a
 * repeatedly red branch never ejects riders from its batch again; as lead only, a critical one whose last gate reached
 * no verdict (`leadSoloReason`). A critical ticket left queued keeps every non-critical one queued with it: none gates
 * ahead of it.
 */
export function isolateUnverified<
  T extends {
    readonly branch: string
    readonly preEnqueue?: unknown
    readonly requeues?: unknown
    readonly priority?: unknown
  },
>(tickets: readonly T[]): { readonly tickets: readonly T[]; readonly line: string | null } {
  const lead = tickets[0]
  const why = lead ? leadSoloReason(lead) : null
  if (lead && why !== null)
    return {
      tickets: [lead],
      line:
        tickets.length > 1
          ? `CLAIM_SOLO_UNVERIFIED branch=${lead.branch} ${soloDetail(why)}`
          : null,
    }
  const shared = tickets.find(t => checkNeverRan(t) && soloReason(t) === null)
  const reasons = tickets.map(t => {
    const why: SoloReason | null = soloReason(t)
    const second = why === null && t !== shared && checkNeverRan(t)
    return { t, why: second ? ({ kind: 'second_never_checked' } as const) : why }
  })
  const left = reasons.filter(r => r.why !== null)
  const criticalLeft = left.some(r => entryPriority(r.t) === 'critical')
  const grouped = reasons.filter(r => r.why === null).map(r => r.t)
  return {
    tickets: criticalLeft ? grouped.filter(t => entryPriority(t) === 'critical') : grouped,
    line: left.length
      ? `CLAIM_UNVERIFIED_LEFT_QUEUED branches=${left.map(r => r.t.branch).join(',')} ` +
        `reasons=${left.map(r => r.why?.kind).join(',')} (gates solo when it leads)` +
        (criticalLeft ? ' riders=held (a critical ticket is left queued)' : '')
      : null,
  }
}

/**
 * The claimed tickets that lead ahead of the riders merge-batch ejects first on a red gate (`isPiggybackLead`). The
 * one ticket no node checked never leads a non-P0 batch: it is the likeliest culprit, so the checked ones re-gate
 * without it. A P0 batch's leads are its `critical` tickets (never flagged here).
 */
export function batchLeads<T extends QueuedTicket & { readonly preEnqueue?: unknown }>(
  ready: readonly T[],
  sel: LaneSelection<T>,
): ReadonlySet<T> {
  const leads = ready.filter(e => isPiggybackLead(sel, e))
  const rider = ready.find(e => checkNeverRan(e))
  if (rider === undefined || ready.some(e => entryPriority(e) === 'critical')) return new Set(leads)
  const others = (leads.length > 0 ? leads : ready).filter(e => e !== rider)
  return new Set(others)
}

/**
 * The queued tickets a claim leaves queued while their pre-enqueue re-check runs (`recheck_pending` owned by a live
 * pid whose recorded boot identity still matches: a PID reused after a crash is a dead owner). A pending fact whose owner died is reverted to `unverified` (it gates solo when it leads, as before the
 * re-check started), with one `PRE_ENQUEUE_RECHECK still_unverified` line each. Mutates `entries` (under the lock).
 */
export function recheckPendingHold<
  T extends {
    readonly branch: string
    readonly sha?: unknown
    readonly state?: unknown
    preEnqueue?: unknown
  },
>(
  entries: readonly T[],
  alive: (pid: unknown, owner: BootIdentity | null) => boolean,
): { readonly pending: ReadonlySet<string>; readonly lines: readonly string[] } {
  const pending = new Set<string>()
  const lines: string[] = []
  for (const e of entries) {
    const fact = e.state === 'queued' ? recheckPendingFact(e) : null
    if (fact === null) continue
    if (alive(fact.pid, fact.owner)) {
      pending.add(e.branch)
      continue
    }
    e.preEnqueue = { kind: 'unverified', diagnostic: fact.diagnostic }
    lines.push(
      `PRE_ENQUEUE_RECHECK still_unverified branch=${e.branch} sha=${String(e.sha).slice(0, 12)} ` +
        `(re-check owner pid=${fact.pid} gone since=${fact.since})`,
    )
  }
  return { pending, lines }
}
