/**
 * Recovery re-dispatch of the async R3-05 kernel post-review (kernel-post-merge-review.mts `dispatchKernelPostReviews`).
 *
 * A dispatch pass defers every id but one probe (`deferred_auth_outage`) from the reviewer-health snapshot it read
 * under the dispatch lock. The probe child that recovers the reviewer writes the healthy health file FIRST and only
 * then runs its recovery drain (`drainAfterRecovery`); a drain that finds the lock held gets `busy` and never retries.
 * So the holder re-reads the health AFTER releasing the lock: a drain that saw `busy` wrote its recovery before that
 * release, so this re-read sees it and the holder re-runs the pass for the ids it deferred. No retry loop: a re-run
 * under an open outage defers nothing new it would re-run, and a still-open outage returns the pass as is.
 */
import type { KernelPostReviewOutcome } from './kernel-post-merge-review.mts'

export async function rerunDeferredAfterRecovery(
  pass: readonly KernelPostReviewOutcome[],
  io: {
    /** The reviewer health read now (after the lock was released). */
    readonly outageNow: () => boolean
    /** One more full dispatch pass. */
    readonly rerun: () => Promise<KernelPostReviewOutcome[]>
    readonly say: (line: string) => void
  },
): Promise<KernelPostReviewOutcome[]> {
  const deferred = new Set(pass.flatMap(d => (d.kind === 'deferred_auth_outage' ? [d.id] : [])))
  if (deferred.size === 0 || io.outageNow()) return [...pass]
  io.say(
    `[kernel-post-merge-review] R305_POST_MERGE_RECOVERED_REDISPATCH deferred=${[...deferred].join(',')}`,
  )
  const rerun = await io.rerun()
  // The re-run's outcome replaces each deferral; id-less outcomes (busy, preflight fault) are kept as they are.
  const kept = pass.filter(d => d.kind !== 'deferred_auth_outage')
  return [...kept, ...rerun.filter(d => !('id' in d) || d.id === null || deferred.has(d.id))]
}
