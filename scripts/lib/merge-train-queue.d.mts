/** Type surface for `merge-train-queue.mjs` consumed by typed callers (merge-train-land.mts). */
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
    opts: { readonly stream: string; readonly preflightVerified: boolean },
  ): Promise<MergeTrainOutcome>
  resume(branch: string): Promise<MergeTrainOutcome> | null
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
  readonly state: 'queued' | 'in_flight' | 'landed' | 'failed'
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
