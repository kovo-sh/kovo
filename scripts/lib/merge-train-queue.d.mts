/** Type surface for `merge-train-queue.mjs` consumed by typed callers (merge-train-land.mts, merge-queue-consumer.mts). */
import type { TicketLanding } from './merge-batch-ticket-landing.mts'
import type { MainRedFact } from './merge-batch-main-red.mts'
import type { OperatorHold } from './merge-train-operator.mts'
import type { ClaimRole, TicketPriority } from './merge-train-priority.mts'
import type { RequeueRow } from './merge-train-first-enqueue.mts'
import type { CriticalScope } from './merge-train-critical-scope.mts'
import type { CoalesceOpts, CoalesceResult } from './merge-train-coalesce.mts'
import type { DeclaredNodeTicket } from './merge-train-remerge-facts.mts'
import type { SameShaHolder } from './merge-train-reslice.mts'
export interface MergeTrainOutcome {
  readonly exit: number
  readonly status: string
  readonly line: string
  readonly logPath?: string
  /** merge-batch's structured red-main fact beside a non-red verdict (set only when the batch emitted one). */
  readonly mainRed?: MainRedFact
  readonly summary?: string
}
export interface MergeTrain {
  enqueue(
    branch: string,
    opts: {
      readonly stream: string
      readonly preflightVerified: boolean
      readonly priority?: TicketPriority
      /** Value-stream drum id a `high` ticket feeds (merge-train-drum.mts); null = none requested. */
      readonly drum: string | null
      /** Stored on the ticket; the consumer lands with it (never the waiter's env). */
      readonly landing: TicketLanding
      /** Declared re-slice lineage (merge-train-reslice.mts): this branch supersedes slices of that stream. */
      readonly resliceOf?: string | null
    },
  ): Promise<MergeTrainOutcome>
  /**
   * Re-enqueue at the branch's CURRENT tip (a stale pinned SHA is dropped) and wait for that ticket. `node`: the
   * owning DAG node's declared ticket facts (null = no DAG node declares the branch; a ticket-less remerge refuses).
   */
  remerge(branch: string, node: DeclaredNodeTicket | null): Promise<MergeTrainOutcome>
  /** `remerge` of an unchanged failed head as its one flake re-arm (kernel-branch-flake-retry.mts): main need not move. */
  flakeRetry(branch: string, node: DeclaredNodeTicket | null): Promise<MergeTrainOutcome>
}
export declare function createDagMergeTrain(opts: {
  readonly repo: string
  readonly env: Record<string, string | undefined>
  readonly say: (line: string) => void
  readonly lockTimeoutMs: number
  readonly lockPollMs: number
}): MergeTrain
/** main-red.lock CI diagnosis: one implementation, re-exported by merge-train-queue.mjs. */
export { parseRedLock, redLockFields } from './merge-train-red-lock.mts'
/** One merge-train ticket (fields the export radar reads; the queue carries more). */
export interface MergeTrainTicket {
  readonly branch: string
  readonly sha: string
  readonly state: 'queued' | 'in_flight' | 'landed' | 'failed' | 'superseded'
  readonly priority?: string | null
  readonly attempts?: number
  readonly status?: string | null
  readonly enqueuedAt?: string | null
  readonly updatedAt?: string | null
  /** The claimant pid and claim time of an `in_flight` ticket (null once settled). */
  readonly claimedBy?: number | null
  readonly claimedAt?: string | null
  /** The latest settlement's note, and the latest rejecting verdict kept across later settlements. */
  readonly reason?: string | null
  readonly failure?: { readonly status: string; readonly summary?: string | null } | null
  readonly requeues?: readonly RequeueRow[]
  /** The post-merge P0 ids the head's commits close (merge-train-claimed-p0s.mts); absent on older tickets. */
  readonly claimedP0s?: readonly string[]
}
export declare function queuePath(env?: Record<string, string | undefined>): string
/** Exclusive `flock` on `lockPath` (released on `release()` / process death); null while another holder has it. */
export declare function acquireQueueLock(
  lockPath: string,
  waitSeconds?: number,
): { readonly lease: { lockPath: string; pid: number; nonce: string }; release(): void } | null
export declare function readQueue(file?: string): {
  readonly schema: string
  readonly entries: readonly MergeTrainTicket[]
  /** Operator holds (merge-train-operator.mts). */
  readonly holds?: readonly OperatorHold[]
}
export declare function markLanded(
  branch: string,
  sha: string,
  opts?: { readonly file?: string; readonly landedSha?: string },
): boolean
/** Settle a live ticket `failed` (`queuedOnly`: only while still `queued`, never under a consumer's claim). */
export declare function markFailed(
  branch: string,
  sha: string,
  opts: {
    readonly file?: string
    readonly status?: string
    readonly reason?: string
    readonly mainSha?: string
    readonly queuedOnly?: boolean
  },
): boolean
/** `err.code` of a `withQueue` throw while the queue flock stays busy past its wait (a transient: retry). */
export declare const QUEUE_LOCK_BUSY: string
/** Upsert one ticket under the queue flock (throws `QUEUE_LOCK_BUSY` when the flock stays busy). */
export declare function enqueueBranch(
  ticket: { readonly branch: string; readonly sha: string } & Readonly<Record<string, unknown>>,
  opts?: {
    readonly file?: string
    readonly env?: Record<string, string | undefined>
  },
): MergeTrainTicket & {
  /** Did this call admit (or re-arm) the ticket? */
  readonly enqueued: boolean
  readonly refused?: string
  readonly sameSha?: SameShaHolder
}
/** Operator hold (merge-train-operator.mts `applyHold`) under the queue flock; returns the new hold. */
export declare function setHold(
  branch: string,
  untilLanded: string | null,
  reason: string,
  file?: string,
): OperatorHold | null
/** Operator drop (merge-train-operator.mts `applyDrop`) under the queue flock; returns the dropped ticket count. */
export declare function dropBranch(branch: string, reason: string, file?: string): number
/** Queued tickets plus in-flight tickets whose claimant pid is dead. */
export declare function claimableCount(file?: string): number
export declare function claimableTickets(file?: string): readonly { readonly sha: string }[]
/** Is a `critical` ticket of `scope` (merge-train-critical-scope.mts) claimable now? */
export declare function criticalClaimable(file: string | undefined, scope: CriticalScope): boolean
/** Claim ready tickets oldest first (`criticalOnly`: only `critical` tickets of that scope; `max`: at most that many). */
export declare function dequeueReadyBatch(opts?: {
  readonly file?: string
  readonly max?: number
  readonly criticalOnly?: false | CriticalScope
  /** Head claim (default) or a speculative candidate stacked on a head of a pass-rate lane. */
  readonly role?: ClaimRole
  /** A red batch's kept claims these tickets re-gate with (merge-batch-top-up.mts); they count against the size. */
  readonly joins?: readonly MergeTrainTicket[]
}): MergeTrainTicket[]
/** Settle claimed tickets from merge-batch verdict rows in one locked write (shared verdict classifier). */
export declare function applyBatchResults(
  claimed: readonly { readonly branch: string; readonly sha: string }[],
  results: readonly { readonly branch: string; readonly status: string }[],
  opts: { readonly file?: string; readonly mainSha: string },
): {
  readonly landed: string[]
  readonly requeued: string[]
  readonly failed: string[]
  readonly stale: string[]
}
/** Put claims back unsettled (no verdict: the claimant was stopped before one). */
export declare function releaseClaims(
  claimed: readonly { readonly branch: string; readonly sha: string }[],
  opts?: { readonly file?: string },
): boolean
/** Put back one claim only while the queue (under its flock) still names that exact claimant pid and claim time. */
export declare function releaseOwnedClaim(
  claim: {
    readonly branch: string
    readonly sha: string
    readonly claimedBy: number
    readonly claimedAt: string
  },
  opts?: { readonly file?: string },
): 'released' | 'not_owned'
export {
  COALESCE_WINDOW_MS,
  FEEDER_LEASE_KINDS,
  coalesceWindowMs,
  countFeederLeases,
} from './merge-train-coalesce.mts'
/** What drainRollingTrain hands its coalesce step: the fast-lane wait beside its red lock. */
export type CoalesceYield = Pick<CoalesceOpts, 'fastLaneWait'>
/** coalesceSingleTicket (merge-train-coalesce.mts) over this queue file's claimable tickets and target batch. */
export declare function coalesceSingleTicket(
  opts: { readonly file?: string } & Omit<CoalesceOpts, 'claimable' | 'targetBatchSize' | 'log'>,
): Promise<CoalesceResult>
/** `--push`/`--no-push` wins; else push unless KOVO_MERGE_NO_PUSH=1 or the repo has no `origin` remote. */
export declare function trainPush(opts: {
  readonly repo: string
  readonly push: boolean | null
}): boolean
/** One consume cycle's outcome (`error` set when the merge-batch child produced no valid summary). */
export interface ConsumeCycleResult {
  readonly code: number
  readonly error?: string
  readonly dequeued?: number
  readonly [k: string]: unknown
}
export interface DrainResult {
  readonly status: string
  readonly error?: string
  readonly cycles: readonly unknown[]
}
export declare function drainRollingTrain<O>(
  opts: O,
  deps: {
    readonly file: string
    readonly lockPath: string
    readonly redLock: string
    readonly stopped: () => boolean
    /** Called with the fast-lane reader the coalesce wait must poll (merge-train-coalesce.mts `fast_lane_wait`). */
    readonly coalesce: (y: CoalesceYield) => Promise<CoalesceResult>
    readonly runCycle: (opts: O) => Promise<ConsumeCycleResult>
    /** Orphan-repair sweep before each cycle (`cycle_start`) and right after a cycle settled a ticket failed. */
    readonly sweepOrphans: (point: 'cycle_start' | 'after_failure') => Promise<void>
  },
): Promise<DrainResult>
