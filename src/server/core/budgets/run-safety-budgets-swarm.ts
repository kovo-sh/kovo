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

/**
 * Operations one Root footer segment names beside its exact total (`unproved_cross_persona_2xx`,
 * `unproved_single_persona_2xx`, `unproved_redirect_only`, `unsent_mutating_ops`, the `served_2xx` leads of `open_leads`):
 * the footer is resent every turn. Never silent: the rest read `+N more`, and
 * `route-coverage.json` holds every operation row (`finish-facts.json` every lead).
 */
// kovo-cap: render:lane=root_host_facts (a sample of a complete on-disk list)
export const ROOT_FOOTER_SAMPLE_OPS = 10
