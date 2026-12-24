/**
 * Auto-matrix admission of a swarm session's own explore round (`kovo-run`): the run seam consults it before EACH
 * two-round proof of the round's pending rows. It is the Turn-0 floor's `gate.open()` admission read through the run
 * stop gate's ONE predicate (`RunStopGate.admits()`: refused from the first trip on — `turn_budget` included — or on a
 * spent USD budget / passed deadline), plus this session's own abort (the Root's `stop_worker`). A pure read: it never
 * trips the gate and never reserves an LLM turn (`admitTurn` does both).
 */
import type { ExploreAutoMatrixAdmission } from '../../core/ports/explore-auto-matrix.ts'
import type { MinimalWorkerOptions } from './worker-loop.ts'

/** Admits a row's proof while this session is live and the run stop gate admits new work (re-read per row). */
export function workerExploreAdmission(
  o: Pick<MinimalWorkerOptions, 'signal' | 'admitsWork'>,
): Extract<ExploreAutoMatrixAdmission, { readonly kind: 'gated' }> {
  return { kind: 'gated', admit: () => !o.signal.aborted && o.admitsWork() }
}
