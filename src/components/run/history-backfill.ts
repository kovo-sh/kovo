/**
 * Outcome contract for the historical SSE backfill (`hydrateHistoricalEvents` in `data.tsx`).
 *
 * The backfill used to swallow every abort silently, so a slow server (idle timeout) or a failed
 * request looked identical to a clean, complete history.
 * It now reports how it ended, and `historyBackfillNotice` turns timeouts and failures into operator copy.
 * A long run that loads only its newest events is no error: Activity says so in a quiet line with its "Load older" button.
 */
export type HistoryBackfillStatus = 'complete' | 'timeout' | 'failed' | 'cancelled'

export interface HistoryBackfillOutcome {
  status: HistoryBackfillStatus
  /** Cursor the backfill was asked to reach (snapshot cursor at page load). */
  targetCursor: number
  /** Highest event id observed on the stream (0 when none arrived). */
  reachedId: number
  /** Historical events handed to `onBatch`. */
  delivered: number
  /** Historical events dropped client-side by the `maxEvents` window bound. */
  truncated: number
}

/** Operator-facing copy for a backfill that timed out or failed; `null` when nothing needs saying. */
export function historyBackfillNotice(outcome: HistoryBackfillOutcome): string | null {
  if (outcome.status === 'timeout') {
    return outcome.reachedId > 0
      ? `Event history stopped at #${outcome.reachedId} of #${outcome.targetCursor}: the server went quiet before the rest arrived.`
      : `Event history timed out before any of the ${outcome.targetCursor} earlier events arrived.`
  }
  if (outcome.status === 'failed') {
    return 'Event history could not be loaded; only live events from now on are shown.'
  }
  return null
}
