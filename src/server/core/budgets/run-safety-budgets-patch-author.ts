/**
 * Tool-equipped Patch Author repair loop (`RETIRE-PATCH-REVIEWER: a`) physical ceilings.
 *
 * The loop has no turn / round count: it ends when the patch passes, the author gives up, the author repeats a request
 * or diff it already made (structural no-progress), the run's LLM USD budget or abort signal fires, or this wall-clock
 * ceiling expires (counter `remediation.patch_author.wall_clock_exhausted`). Tool output past the inline byte budget
 * keeps its head, is marked `truncated` in the tool result, and bumps `remediation.patch_author.tool_output_truncated`.
 */

/** Wall-clock ceiling for one patch workflow's author turns + tool calls + gate re-runs (DoS guard). */
const PATCH_AUTHOR_LOOP_WALL_CLOCK_MS = 30 * 60_000
/** Inline bytes of one `read` / `rg` / `exec` tool result returned to the author. */
const PATCH_AUTHOR_TOOL_OUTPUT_BYTES = 64 * 1024

export const PATCH_AUTHOR_BUDGETS = Object.freeze({
  loopWallClockMs: PATCH_AUTHOR_LOOP_WALL_CLOCK_MS,
  toolOutputBytes: PATCH_AUTHOR_TOOL_OUTPUT_BYTES,
})
