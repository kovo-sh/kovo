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
