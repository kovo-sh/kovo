/** Type surface for `merge-train-queue.mjs` consumed by typed callers (merge-train-land.mts, merge-queue-consumer.mts). */
import type { TicketLanding } from './merge-batch-ticket-landing.mts'
export interface MergeTrainOutcome {
  readonly exit: number
  readonly status: string
  readonly line: string
  readonly logPath?: string
  readonly summary?: string
}
export interface MergeTrain {
  enqueue(
    branch: string,
    opts: {
      readonly stream: string
      readonly preflightVerified: boolean
      readonly priority?: 'critical' | 'normal'
      /** Stored on the ticket; the consumer lands with it (never the waiter's env). */
      readonly landing: TicketLanding
    },
  ): Promise<MergeTrainOutcome>
  /** Re-enqueue at the branch's CURRENT tip (a stale pinned SHA is dropped) and wait for that ticket. */
  remerge(branch: string): Promise<MergeTrainOutcome>
}
export declare function createDagMergeTrain(opts: {
  readonly repo: string
  readonly env: Record<string, string | undefined>
  readonly say: (line: string) => void
  readonly lockTimeoutMs: number
  readonly lockPollMs: number
}): MergeTrain
/** `key=value` failed_jobs= / failed_tests= lines appended to `main-red.lock`. */
export declare function redLockFields(diag: {
  readonly failedJobs: readonly string[]
  readonly failedTests: readonly string[]
  readonly error: string
}): string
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
}
export declare function queuePath(env?: Record<string, string | undefined>): string
export declare function readQueue(file?: string): {
  readonly schema: string
  readonly entries: readonly MergeTrainTicket[]
}
export declare function markLanded(
  branch: string,
  sha: string,
  opts?: { readonly file?: string; readonly landedSha?: string },
): boolean
/** Queued tickets plus in-flight tickets whose claimant pid is dead. */
export declare function claimableCount(file?: string): number
/** KOVO_MERGE_COALESCE_MS, else 15s (0 under `node --test` unless set). */
export declare function coalesceWindowMs(env?: Record<string, string | undefined>): number
export declare function coalesceSingleTicket(opts: {
  readonly file: string
  readonly windowMs: number
  readonly stopped: () => boolean
}): Promise<unknown>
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
    readonly coalesce: () => Promise<unknown>
    readonly runCycle: (opts: O) => Promise<ConsumeCycleResult>
  },
): Promise<DrainResult>
/** `main-red.lock` parsed into its `key=value` fields plus the structured failed_jobs / failed_tests lists. */
export declare function parseRedLock(text: string): {
  readonly [k: string]: unknown
  readonly locked_at?: string
  readonly base?: string
  readonly sha?: string
  readonly source?: string
  readonly reason?: string
  readonly failedJobs: readonly string[]
  readonly failedTests: readonly string[]
}
