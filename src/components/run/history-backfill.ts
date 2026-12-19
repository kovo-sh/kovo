/**
 * Outcome contract for the historical SSE backfill (`hydrateHistoricalEvents` in `data.tsx`).
 *
 * The backfill used to swallow every abort silently, so a slow server (idle timeout), a failed
 * request, or a client-side window truncation looked identical to a clean, complete history.
 * It now reports how it ended, and `historyBackfillNotice` turns non-clean endings into operator copy.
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

/** Operator-facing copy for a backfill that did not end cleanly; `null` when nothing needs saying. */
export function historyBackfillNotice(outcome: HistoryBackfillOutcome): string | null {
  const parts: string[] = []
  if (outcome.status === 'timeout') {
    parts.push(
      outcome.reachedId > 0
        ? `Event history stopped at #${outcome.reachedId} of #${outcome.targetCursor}: the server went quiet before the rest arrived.`
        : `Event history timed out before any of the ${outcome.targetCursor} earlier events arrived.`,
    )
  } else if (outcome.status === 'failed') {
    parts.push('Event history could not be loaded; only live events from now on are shown.')
  }
  if (outcome.truncated > 0 && outcome.status !== 'cancelled') {
    parts.push(
      `${outcome.truncated} older events were skipped to keep the view responsive; load older events to see them.`,
    )
  }
  return parts.length ? parts.join(' ') : null
}
