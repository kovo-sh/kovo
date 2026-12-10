/**
 * Coding-swarm facts & leads board: per-entry text ceiling (bytes). Board entries are a terse bulletin appended
 * to every sibling worker's history (full evidence stays in the poster's spill files). Never silent: each cut is counted
 * (`coding_swarm_minimal.board.text_truncated` + omitted bytes) and the entry carries an explicit omitted-bytes marker.
 */
export const SWARM_BOARD_ENTRY_TEXT_MAX_BYTES = 2_048

/**
 * C52 E4: the swarm's physical unwind flush grace (ms) — the one bounded window an unwinding swarm gives in-flight
 * host-side flush work to settle once the stop is decided (a sticky workspace's scratch permission flush on release;
 * the Wave-1 bounded `SwarmWorkerPool.drain()` / `raceCellStop` grace), so teardown never hangs on a wedged container
 * and no caller invents its own ad-hoc timeout. Never silent: a flush that misses the grace is counted by its caller
 * (`coding_swarm.workspace.scratch_chmod_failed`).
 */
// kovo-cap: physical:SWARM_DRAIN_FLUSH_GRACE (unwind flush window; a missed flush is counted, teardown proceeds)
export const SWARM_DRAIN_FLUSH_GRACE_MS = 15_000

/**
 * Witness replay Plane-1 captured readback fallback: newest captured read templates scored when the logged trace offers
 * no same-family readback. Never silent: a clip emits `verify.witness_replay.captured_readback_candidates_truncated`.
 * Captured frames are only request templates — the replayer re-executes the winner live in each isolated round.
 */
export const WITNESS_CAPTURED_READBACK_MAX_CANDIDATES = 128

/**
 * C27 W1: agentic runs launch the swarm at `T=0` and stream the `$0` pre-swarm Autorize stage CONCURRENTLY
 * (`startAsyncPreSwarmStream`). Its sweep/replay slot stop trips once it has spent this fraction of the run window
 * that remained at launch; kernel confirmation of already-found anomalies honours only the run stop. Never silent: the
 * trip emits `pre_swarm.wallclock_ceiling_reached` (ceiling, window, elapsed) and the stage reports
 * `PRE_SWARM_WALLCLOCK_CEILING_STOP_REASON` as its `stopReason`. `--no-llm` (sole driver) never applies it.
 */
export const PRE_SWARM_MAX_WALLCLOCK_FRACTION = 0.2
export const PRE_SWARM_WALLCLOCK_CEILING_STOP_REASON = 'pre_swarm_wallclock_ceiling'

export interface PreSwarmWallclockCeiling {
  /** Wall-clock ms the concurrent pre-swarm sweep/replay may spend (`Infinity` for an unbounded run window). */
  readonly ceilingMs: number
  /** Run window (ms to the run deadline) the ceiling was scaled from. */
  readonly windowMs: number
}

/** Concurrent pre-swarm wall-clock ceiling scaled to the remaining run window (see above). Pure. */
export function resolvePreSwarmWallclockCeiling(windowMs: number): PreSwarmWallclockCeiling {
  if (!Number.isFinite(windowMs)) return { ceilingMs: Number.POSITIVE_INFINITY, windowMs }
  const window = Math.max(0, Math.floor(windowMs))
  return { ceilingMs: Math.floor(window * PRE_SWARM_MAX_WALLCLOCK_FRACTION), windowMs: window }
}

/**
 * C32 W1: hard Plane-1 pre-swarm deadlines, enforced by a real child `AbortSignal` (never only a polled slot stop), so
 * a tarpit / slow origin can never hold the concurrent stage (sweep, replay AND kernel confirmation) past
 * `stageMaxMs`. On a trip the stage reports `PRE_SWARM_STAGE_DEADLINE_STOP_REASON`; a clean settle emits
 * `pre_swarm.stage_settled_within_ceiling`.
 */
export const PRE_SWARM_STAGE_DEADLINES = Object.freeze({
  stageMaxMs: 120_000, // kovo-cap: physical:PRE_SWARM_STAGE_HARD_DEADLINE (stopReason pre_swarm_stage_deadline)
} as const)
export const PRE_SWARM_STAGE_DEADLINE_STOP_REASON = 'pre_swarm_stage_deadline'

export interface PreSwarmStageDeadlines {
  /** Hard stage deadline (ms from stage start; `Infinity` = only the run signal bounds it). */
  readonly stageMs: number
}

/**
 * Stage deadline from the stage's wall-clock ceiling: the concurrent (agentic) stage is clamped to
 * `stageMaxMs`; the `--no-llm` sole-driver stage keeps its run window (`ceilingMs` = ms to the run deadline). Pure.
 */
export function resolvePreSwarmStageDeadlines(
  ceilingMs: number,
  concurrent: boolean,
): PreSwarmStageDeadlines {
  const base = Number.isFinite(ceilingMs)
    ? Math.max(0, Math.floor(ceilingMs))
    : Number.POSITIVE_INFINITY
  const stageMs = concurrent ? Math.min(base, PRE_SWARM_STAGE_DEADLINES.stageMaxMs) : base
  return { stageMs }
}
