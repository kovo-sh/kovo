/**
 * Auto-matrix admission of a swarm session's own explore round (`kovo-run`): the run seam consults it before EACH
 * two-round proof of the round's pending rows, as the Turn-0 floor's `gate.open()` does. A pure read of the session's
 * live stop facts: it never trips the run stop gate and never reserves an LLM turn (`admitTurn` does both).
 */
import type { ExploreAutoMatrixAdmission } from '../../core/ports/explore-auto-matrix.ts'
import type { MinimalWorkerOptions } from './worker-loop.ts'

/** The session facts the admission reads: abort signal, live operator deadline and USD budget. */
type WorkerStopFacts = Pick<MinimalWorkerOptions, 'signal' | 'deadlineMs' | 'budgetUsd'> & {
  readonly rt: {
    readonly hostRuntime: Pick<MinimalWorkerOptions['rt']['hostRuntime'], 'wallNow'>
    readonly telemetry: Pick<MinimalWorkerOptions['rt']['telemetry'], 'spendUsd'>
  }
}

/** Admits a row's proof while the session is live, before its deadline and under its budget (re-read per row). */
export function workerExploreAdmission(
  o: WorkerStopFacts,
): Extract<ExploreAutoMatrixAdmission, { readonly kind: 'gated' }> {
  const admit = (): boolean => {
    if (o.signal.aborted) return false
    if (o.budgetUsd !== undefined && o.rt.telemetry.spendUsd() >= o.budgetUsd) return false
    const deadline = o.deadlineMs?.() ?? null // `null`: the operator set no deadline
    return deadline === null || o.rt.hostRuntime.wallNow() < deadline
  }
  return { kind: 'gated', admit }
}
