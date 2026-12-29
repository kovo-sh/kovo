/**
 * Line-1 marker of dispatch-worker.mjs `formatDispatchSummary` (`[dispatch-worker] DONE status=... exit=...`): one
 * typed source of truth for the producer and the perf digest's worker-run outcome matcher (perf-telemetry-layers.mts).
 */
export const DISPATCH_DONE_MARKER = '[dispatch-worker] DONE'
/**
 * Start of the one line that carries a kernel reviewer's verdict and its findings, scripts included
 * (kovo-dispatch-review-commit.mts `reviewVerdictFromStdout`). The summary never cuts it.
 */
export const REVIEW_VERDICT_MARKER = 'KERNEL_REVIEW_VERDICT'
