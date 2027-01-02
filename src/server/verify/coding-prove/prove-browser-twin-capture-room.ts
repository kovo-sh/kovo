/**
 * How long a pre-write clean-twin capture may hold the write it waits for (`layer: verify`): what each visit may take of
 * the budget, from the time the capture's own visits took.
 */
import { PAUSED_PAGE_WRITE_CAPTURE_MS } from '../../core/budgets/run-safety-budgets-witness.ts'
import { assertNever } from '../../run-status.ts'

/** What a pre-write capture has taken of its budget so far, read on that budget. */
export interface TwinCaptureSpend {
  /** Budget left when the capture began. */
  readonly startedWithMs: number
  /** The longest visit whose page settled: what one more page may cost. */
  readonly longestSettledMs: number
  /** Time taken by visits that gave no settled page: a page that hangs, or a visit that failed. */
  readonly unsettledMs: number
  /** A visit took all the time it was given without a settled page. */
  readonly clockRanOut: boolean
}

/**
 * What holds the write while its twins render. `script_hop`: a hop of the script, whose budget is the round's own and must
 * still pay for the write. `paused_page_write`: a page's own write, whose budget is already the capture's alone; the paused
 * page keeps its browser slot, so a visit may have to wait for another one and gets all that is left.
 */
export type TwinCaptureKind = 'script_hop' | 'paused_page_write'

/** Longest that pages which never settle may hold the write, together. */
export function hangAllowanceMs(kind: TwinCaptureKind, startedWithMs: number): number {
  switch (kind) {
    case 'script_hop':
      return Math.min(PAUSED_PAGE_WRITE_CAPTURE_MS, startedWithMs / 2)
    case 'paused_page_write':
      return startedWithMs
    default:
      return assertNever(kind, 'TwinCaptureKind')
  }
}

/**
 * How much of `remainingMs` the next twin visit may take; `0` leaves the rest to the write. No visit may take more than
 * `hangRoomMs`, its share of the {@link hangAllowanceMs} earlier hung pages left. A page the run merely loaded is unlikely
 * to show the write, so it gets a twin only while the capture has taken less of the budget than it leaves. A likely page
 * is skipped once the pages before it show there is no room for its visit and as much again for the write.
 */
export function twinVisitRoomOf(
  likely: boolean,
  remainingMs: number,
  hangRoomMs: number,
  spend: TwinCaptureSpend,
): number {
  if (likely)
    return remainingMs < 2 * spend.longestSettledMs ? 0 : Math.min(remainingMs, hangRoomMs)
  if (spend.clockRanOut) return 0
  const spentMs = spend.startedWithMs - remainingMs
  return Math.max(0, Math.min(hangRoomMs, (remainingMs - spentMs) / 2))
}
