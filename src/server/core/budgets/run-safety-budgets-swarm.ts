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
 * C87 W0-S3: physical ceiling (ms) of one `wait_for_workers` block with no swarm event. The wait wakes on the first of
 * this ceiling, the run's remaining wall clock, and the caller's `waitSec`, never a fraction of the remaining time
 * (`remainingMs = 500` arms ONE 500 ms timer). Never silent: a ceiling wake reports `wokeOn: ['heartbeat']` with the
 * live per-worker facts.
 */
export const SWARM_WAIT_HEARTBEAT_MAX_MS = 30_000

/**
 * Consecutive provider empty-response glitches (0 tool calls, 0 text, 0 thinking) re-asked before a worker settles as
 * `empty_response`; any non-empty turn (a tool call, prose, or thinking) resets the streak. Never silent: each re-ask
 * is counted (`coding_swarm_minimal.llm.empty_response_retry`) and the exhausted worker reports `empty_response`.
 */
// kovo-cap: physical:EMPTY_TURN_GLITCH_BOUND (provider glitch streak; a non-empty turn resets it)
export const SWARM_EMPTY_RESPONSE_RETRIES = 2

/**
 * Fresh checkpointed sessions one Root run may open after its `SWARM_EMPTY_RESPONSE_RETRIES` are spent, so a provider
 * glitch never ends the scan and a dead provider never spin-loops it. Counted
 * (`coding_swarm_minimal.checkpoint_reset.root_empty_response`); past it the Root settles as `empty_response`.
 */
// kovo-cap: physical:EMPTY_TURN_GLITCH_BOUND (provider glitch recovery; a sub-worker never resets)
export const SWARM_ROOT_EMPTY_RESPONSE_RESETS = 2
