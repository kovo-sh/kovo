/** What the run's records and its saved report say about the engine's ONE stop reason (`SwarmStopReason`). */
import { assertNever } from '../../../shared/run-status.ts'
import type { SwarmStopReason } from './types.ts'

export interface RunEnd {
  /** The recorded reason; the report is partial unless it is `completed`. */
  readonly reason:
    | 'completed'
    | 'budget_exhausted'
    | 'timed_out'
    | 'aborted'
    | 'not_reported'
    | Exclude<SwarmStopReason, 'finished' | 'usd_budget' | 'deadline' | 'upstream_aborted'>
  /** What the report tells the user; `null`: nothing to add, or another event already says it. */
  readonly message: string | null
}

/** What the report of a run says that the server's own stop cut off; a resumed run takes it back (`recordedGapsOf`). */
export const CUT_OFF_BY_SERVER_STOP =
  'The scan was cut off when the Kovo server stopped. What it had not reached by then is untested.'

const early = (reason: RunEnd['reason'], why: string): RunEnd => ({
  reason,
  message: `The scan ended early: ${why}. What it had not reached by then is untested.`,
})

/** `null`: the engine reported no stop reason, so nothing says that it finished. */
export function runEndOf(stop: SwarmStopReason | null): RunEnd {
  switch (stop) {
    case 'finished':
      return { reason: 'completed', message: null }
    case 'usd_budget':
      return { reason: 'budget_exhausted', message: null } // `MAIN_PART_STOPPED_AT_BUDGET_EVENT` names the amounts
    case 'upstream_aborted':
      return { reason: 'aborted', message: null } // a pause or a stop has its own event, and a resumed run goes on
    case 'deadline':
      return early('timed_out', 'its time ran out')
    case 'turn_budget':
      return early(stop, 'it reached its limit of model turns')
    case 'root_empty_response':
      return early(stop, 'the model kept answering with nothing')
    case 'origin_liveness_lost':
      return early(stop, 'the target stopped answering')
    case 'worker_failed':
    case 'root_failed':
    case 'engine_error':
      return early(stop, 'the scan engine failed')
    case null:
      return early('not_reported', 'the scan engine did not say why it stopped')
    default:
      return assertNever(stop)
  }
}
