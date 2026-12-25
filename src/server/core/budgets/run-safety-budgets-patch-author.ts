/**
 * Tool-equipped Patch Author repair loop (`RETIRE-PATCH-REVIEWER: a`) physical ceilings.
 *
 * The loop has no turn / round count: it ends when the patch passes, the author gives up, the author repeats its last
 * reply or a diff it already made (structural no-progress), the run's LLM USD budget or abort signal fires, or this wall-clock
 * ceiling expires (counter `remediation.patch_author.wall_clock_exhausted`). Tool output past the inline byte budget
 * keeps its head, is marked `truncated` in the tool result, and bumps `remediation.patch_author.tool_output_truncated`.
 *
 * The Gate-6 rollback (inverse-diff rebuild, then snapshot restore + identity rebuild) shares one wall-clock ceiling
 * sized above a full lab rebuild (image build + health wait), independent of the trial's possibly-aborted signal. On
 * expiry the rollback is a desync: the proposal is withheld (`rollback_desync`) and the lab target is stopped.
 */

/** Wall-clock ceiling for one patch workflow's author turns + tool calls + gate re-runs (DoS guard). */
const PATCH_AUTHOR_LOOP_WALL_CLOCK_MS = 30 * 60_000
/** Inline bytes of one `read` / `rg` / `exec` tool result returned to the author. */
const PATCH_AUTHOR_TOOL_OUTPUT_BYTES = 64 * 1024
/** Wall-clock ceiling for one Gate-6 rollback's lab rebuild attempts (DoS guard; never the forward trial signal). */
const PATCH_GATE6_ROLLBACK_WALL_CLOCK_MS = 10 * 60_000

export const PATCH_AUTHOR_BUDGETS = Object.freeze({
  loopWallClockMs: PATCH_AUTHOR_LOOP_WALL_CLOCK_MS,
  toolOutputBytes: PATCH_AUTHOR_TOOL_OUTPUT_BYTES,
  gate6RollbackWallClockMs: PATCH_GATE6_ROLLBACK_WALL_CLOCK_MS,
})
