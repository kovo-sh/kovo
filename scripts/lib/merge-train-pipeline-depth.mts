/**
 * The merge train's pipeline depth, named where readers outside the consumer can import it without loading the
 * speculative pass (merge-train-speculative.mts, "D=2 pipeline"): one consumer (the consumer flock) holds at most the
 * head batch and ONE speculative candidate stacked on it. A third batch is claimed only once one of the two settles
 * (`continueHead` after the head pass, or the next head's own speculation). The emergency critical lane
 * (merge-train-critical-lane.mts) is the one exception: it claims a lone critical ticket beside a running head
 * whatever the speculation holds.
 *
 * Every live claim group in the queue (the `in_flight` tickets one `dequeueReadyBatch` call stamped with the same
 * claimant and `claimedAt`) is one of these batches; `TRAIN_PIPELINE_DEPTH` live groups mean a queued (non-emergency)
 * ticket cannot be claimed until one settles (pool-gate-reserve-demand.mts).
 */
export const TRAIN_PIPELINE_DEPTH = 2
