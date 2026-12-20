/**
 * `--sync-kernel-review` opt-in guard (ENCODE-ASYNC-R305-DEFAULT a + b). AGENTS.md R3-05 defaults kernel jobs to the
 * async post-merge review (`--kernel-review` alone: "Post-review: pending <id>", then post-land-orchestrator runs the
 * fresh-session Opus review). The synchronous pre-merge reviewer turn stalls multi-hop waves, so asking for it (CLI
 * `--sync-kernel-review` or DAG `"syncKernelReview": true`) needs an explicit justification: `--sync-kernel-review-reason
 * <text>` / `"syncKernelReviewReason": "<text>"` (trimmed, >= SYNC_KERNEL_REVIEW_REASON_MIN_CHARS). A job's own reason
 * wins; else the CLI reason covers it. Missing / too short: parseDispatchArgs throws a usage error carrying
 * `code: SYNC_KERNEL_REVIEW_REQUIRES_REASON` (exit 2 at `--validate`, live dispatch and `--append` alike: the one
 * caller is `validateDispatchJobs` in kovo-dispatch-job-validate.mts).
 */

export const SYNC_KERNEL_REVIEW_REQUIRES_REASON = 'SYNC_KERNEL_REVIEW_REQUIRES_REASON'
export const SYNC_KERNEL_REVIEW_REASON_FLAG = '--sync-kernel-review-reason'
export const SYNC_KERNEL_REVIEW_REASON_KEY = 'syncKernelReviewReason'
export const SYNC_KERNEL_REVIEW_REASON_MIN_CHARS = 8

interface SyncKernelReviewJob {
  readonly stream: string
  readonly syncKernelReview?: boolean
  readonly syncKernelReviewReason?: string
}

interface SyncKernelReviewOpts {
  readonly syncKernelReview?: boolean
  readonly syncKernelReviewReason?: string
  readonly jobs?: readonly SyncKernelReviewJob[]
}

/** A job-level `"syncKernelReviewReason"` value: a string (length is judged in the guard), else a usage problem. */
export function syncKernelReviewReasonTypeProblem(value: unknown): string | null {
  return value === undefined || typeof value === 'string'
    ? null
    : `${SYNC_KERNEL_REVIEW_REASON_KEY} must be a string`
}

const reasonOk = (reason: string | undefined): boolean =>
  typeof reason === 'string' && reason.trim().length >= SYNC_KERNEL_REVIEW_REASON_MIN_CHARS

/**
 * Every sync-review request in `opts` (CLI flag + per-job DAG keys) must carry a reason. Returns the usage-error
 * message, or null. `opts.syncKernelReviewReason` is the CLI reason; jobs carry their own normalized reason.
 */
export function syncKernelReviewReasonProblem(opts: SyncKernelReviewOpts): string | null {
  const cliReason = opts.syncKernelReviewReason
  if (opts.syncKernelReview === true && !reasonOk(cliReason)) {
    return (
      `${SYNC_KERNEL_REVIEW_REQUIRES_REASON}: --sync-kernel-review needs ${SYNC_KERNEL_REVIEW_REASON_FLAG} <text> ` +
      `(>= ${SYNC_KERNEL_REVIEW_REASON_MIN_CHARS} chars)`
    )
  }
  for (const job of opts.jobs ?? []) {
    if (job.syncKernelReview !== true || reasonOk(job.syncKernelReviewReason ?? cliReason)) continue
    return (
      `${SYNC_KERNEL_REVIEW_REQUIRES_REASON}: job ${job.stream} sets "syncKernelReview": true without ` +
      `"${SYNC_KERNEL_REVIEW_REASON_KEY}" (>= ${SYNC_KERNEL_REVIEW_REASON_MIN_CHARS} chars)`
    )
  }
  return null
}

/** One audit line per job that takes the sync R3-05 lane (the reason is recorded in the dispatch log). */
export function syncKernelReviewOptInLines(opts: SyncKernelReviewOpts): string[] {
  return (opts.jobs ?? [])
    .filter(job => job.syncKernelReview ?? opts.syncKernelReview === true)
    .map(
      job =>
        `[kovo-dispatch] SYNC_KERNEL_REVIEW_OPT_IN stream=${job.stream} ` +
        `reason=${JSON.stringify((job.syncKernelReviewReason ?? opts.syncKernelReviewReason ?? '').trim())}`,
    )
}
