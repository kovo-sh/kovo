/**
 * Progress-aware sliding worker deadline ceilings (KILL-RETRIES-AND-TRAIN-CHURN c), re-exported by the
 * `src/server/run-safety-budgets.ts` facade. The consumer is run-batch's wall-clock job deadline
 * (`scripts/lib/worker-progress-deadline.mts`), which imports this leaf directly.
 * - `extendStepMs`: one sliding extension past the operator's `--timeout-sec` (50m -> 75m).
 * - `absoluteCapMs`: no job is ever extended past this wall clock (90m), however many commits it lands.
 * - `progressWindowMs`: the worker's HEAD must have moved within this window of its latest PROGRESS heartbeat (and its
 *   log must have grown within it) for an extension; a later extension also needs a commit count above the last one.
 * A job with 0 commits, no heartbeat evidence, or a stale HEAD is killed at its operator deadline exactly as before.
 */
export const WORKER_PROGRESS_DEADLINE_BUDGETS = Object.freeze({
  extendStepMs: 25 * 60_000,
  absoluteCapMs: 90 * 60_000,
  progressWindowMs: 20 * 60_000,
})
