/** Type surface for `merge-train-queue.mjs` consumed by typed callers (merge-queue-consumer.mts, merge-train-red-fix-forward.mts). */
import type { ClaimRole } from './merge-train-priority.mts'
import type { CriticalScope } from './merge-train-critical-scope.mts'
import type { CoalesceOpts, CoalesceResult } from './merge-train-coalesce.mts'
import type { MergeTrainTicket } from './merge-train-queue-store.mts'
/** main-red.lock CI diagnosis: one implementation, re-exported by merge-train-queue.mjs. */
export { parseRedLock, redLockFields } from './merge-train-red-lock.mts'
/** Queued tickets plus in-flight tickets whose claimant pid is dead. */
export declare function claimableCount(file?: string): number
export declare function claimableTickets(file?: string): readonly { readonly sha: string }[]
/** Is a `critical` ticket of `scope` (merge-train-critical-scope.mts) claimable now? */
export declare function criticalClaimable(file: string | undefined, scope: CriticalScope): boolean
/** Would one head claim made now take every claimable ticket (that `admit` admits)? A read: nothing is claimed. */
export declare function fitsNextBatch(opts?: {
  readonly file?: string
  readonly max?: number
  readonly soloSlots?: number | null
}): boolean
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
