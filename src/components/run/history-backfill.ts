/**
 * Loads the event history that existed when the run page opened, newest page first.
 *
 * The live stream resumes at the snapshot cursor, so the loaded history must always touch that cursor: each page ends
 * right before the one already loaded. Wherever the backfill stops, the loaded events have no hole, and "Load older"
 * continues from the oldest of them.
 */
import type { RunEvent } from './model.ts'
import { quarantineRunEvents } from './data-quarantine.ts'
import type { QuarantineSample } from './data-quarantine.ts'

/** Events per request, as in "Load older": small enough to arrive in time over a slow connection. */
const HISTORY_PAGE_EVENTS = 200
/** How long the page waits for one request before it shows what it has. */
const HISTORY_PAGE_WAIT_MS = 2500

export type HistoryBackfillStatus = 'complete' | 'timeout' | 'failed' | 'cancelled'

export interface HistoryBackfillOutcome {
  /** `complete`: the newest `maxEvents` events, or the whole history, are loaded. */
  status: HistoryBackfillStatus
  /** Snapshot cursor the history was loaded back from. */
  targetCursor: number
  /** Oldest event id the backfill got back to (0 when none arrived). */
  reachedId: number
}

export interface HistoryPage {
  /** Ascending by id. */
  events: readonly unknown[]
  hasMore: boolean
  oldestId: number | null
}

/** Hand the newest `maxEvents` events with `id <= targetCursor` to `onBatch`, from the newest page to the oldest. */
export async function hydrateHistoricalEvents(
  targetCursor: number,
  opts: {
    signal: AbortSignal
    maxEvents: number
    /** Must reject once `signal` aborts. */
    readPage: (
      page: { beforeId: number; limit: number },
      signal: AbortSignal,
    ) => Promise<HistoryPage>
    onBatch: (batch: RunEvent[]) => void
    /** Malformed historical events, kept out of the batch. */
    onQuarantine: (samples: QuarantineSample[]) => void
  },
): Promise<HistoryBackfillOutcome> {
  let reachedId = 0
  let remaining = opts.maxEvents
  const outcome = (status: HistoryBackfillStatus): HistoryBackfillOutcome => ({
    status,
    targetCursor,
    reachedId,
  })
  while (remaining > 0) {
    if (opts.signal.aborted) return outcome('cancelled')
    const wait = AbortSignal.timeout(HISTORY_PAGE_WAIT_MS)
    let page: HistoryPage
    try {
      page = await opts.readPage(
        {
          beforeId: reachedId || targetCursor + 1,
          limit: Math.min(HISTORY_PAGE_EVENTS, remaining),
        },
        AbortSignal.any([opts.signal, wait]),
      )
    } catch {
      // Not swallowed: `historyBackfillNotice` tells the operator.
      return outcome(opts.signal.aborted ? 'cancelled' : wait.aborted ? 'timeout' : 'failed')
    }
    if (opts.signal.aborted) return outcome('cancelled')
    const checked = quarantineRunEvents(page.events)
    if (checked.quarantined.length) opts.onQuarantine(checked.quarantined)
    if (checked.events.length) opts.onBatch(checked.events)
    if (page.oldestId !== null) reachedId = page.oldestId
    if (!page.hasMore || page.oldestId === null) break
    remaining -= page.events.length
  }
  return outcome('complete')
}

/**
 * Operator-facing copy for a backfill that timed out or failed; `null` when nothing needs saying. A long run that loads
 * only its newest events is no error: Activity says so in a quiet line with its "Load older" button.
 */
export function historyBackfillNotice(outcome: HistoryBackfillOutcome): string | null {
  const { status, reachedId, targetCursor } = outcome
  const retry = 'Use “Load older” in Activity to continue.'
  if (status === 'timeout') {
    return reachedId > 0
      ? `Event history stopped at #${reachedId}: the server went quiet before older events arrived. ${retry}`
      : `Event history timed out before any of the ${targetCursor} earlier events arrived.`
  }
  if (status === 'failed') {
    return reachedId > 0
      ? `Event history before #${reachedId} could not be loaded. ${retry}`
      : 'Event history could not be loaded; only live events from now on are shown.'
  }
  return null
}
