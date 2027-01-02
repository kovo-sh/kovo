/**
 * The counters a run session ends with. Its engine reports them for the last time when its loop ends, before the close settles
 * the leads and the policy review reads its cases, so what the close counts on `RunGraph.trace` is in no `engineCounters` by
 * then. The close writes them once more with that trace beside them, under the checkpoint event every reader of
 * `engineCounters` already takes: each count is still made in one place, and this is a reading of it.
 */
import type { SeamTrace } from '../core/ports/run-graph.ts'
import { COUNTERS_CHECKPOINT_EVENT } from '../engine/coding-swarm/seam-counters-checkpoint.ts'
import { runEventsOfKinds } from '../storage/repos/run-coverage-reads.ts'
import {
  COUNTER_EVENTS,
  countersIn,
  SESSION_CLOSE_TRIGGER,
  type Counters,
} from './run-sensor-health-summary.ts'

type CounterStore = Parameters<typeof runEventsOfKinds>[0]

/** The engine counters this session last reported (`{}`: none since the run's previous session closed). */
function lastEngineCounters(db: CounterStore, runId: string): Counters {
  for (const { detail } of runEventsOfKinds(db, runId, COUNTER_EVENTS).toReversed()) {
    if (detail.trigger === SESSION_CLOSE_TRIGGER) return {}
    const counters = countersIn(detail)
    if (counters !== null) return counters
  }
  return {}
}

/** Write the session's closing counters; call it once the review has settled. A name both sides count keeps the engine's total. */
export function recordClosingCounters(
  storage: {
    readonly db: CounterStore
    event(runId: string, kind: string, message: string, detail: Record<string, unknown>): unknown
  },
  runId: string,
  trace: Pick<SeamTrace, 'snapshot'>,
): void {
  const engineCounters = { ...trace.snapshot(), ...lastEngineCounters(storage.db, runId) }
  storage.event(runId, COUNTERS_CHECKPOINT_EVENT, 'Run counters at the session close.', {
    trigger: SESSION_CLOSE_TRIGGER,
    engineCounters,
  })
}
