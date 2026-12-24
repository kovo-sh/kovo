/**
 * The outer run poller's stop deadline across the post-loop review (CLI `--timeout-sec` loop, realistic-bench
 * `waitForTerminal`).
 *
 * Phase 1 spends the run's whole wall, then `closeRunSession` runs the ONE blind review pass on its one registered wall
 * (<= `TIER2_JUDGED_WALL_HARD_CEILINGS.maxWallMs`) and records its deadline on its `started` event. A poller that sent
 * `stop` at its own deadline would abort it seconds in. So the poller's stop deadline is:
 *   - no pass started (or skipped): `deadlineAt` (zero extra wait);
 *   - the pass started, not ended: its deadline + `closeGraceMs` (the pass aborts itself at its wall);
 *   - the pass ended (settled / failed): the end + `closeGraceMs`. The pass tears its reviewer down before it records its
 *     end, so the close tail's run status follows right after it;
 * never earlier than `deadlineAt`, never later than the one registered ceiling. The first time the review moves the stop
 * past `deadlineAt`, the poller reports it once (`onExtended`; `POLLER_REVIEW_EXTENDED_EVENT` on the run).
 */
import { TIER2_JUDGED_EVENT } from '../../src/server/orchestration/run-session-judged.ts'
import {
  TIER2_JUDGED_WALL_DEFAULTS,
  TIER2_JUDGED_WALL_HARD_CEILINGS,
} from '../../src/server/run-safety-budgets.ts'
import { assertNever } from '../../src/shared/run-status.ts'

/** The run event a poller records when the review first moves its stop deadline. */
export const POLLER_REVIEW_EXTENDED_EVENT = 'poller.review_deadline_extended'

type ReviewPollPhase =
  | { readonly kind: 'not_started' }
  | { readonly kind: 'reviewing'; readonly passDeadlineMs: number }
  | { readonly kind: 'ended'; readonly endedAtMs: number }

/** One run event row as `Store.eventsAfter` returns it. */
interface ReviewPollEvent {
  readonly id: number
  readonly kind: string
  readonly detail: Readonly<Record<string, unknown>>
  readonly createdAt: number
}

/** Fold one run event into the phase. A `started` without a finite deadline grants no extension (fail closed). */
function foldReviewPollPhase(phase: ReviewPollPhase, event: ReviewPollEvent): ReviewPollPhase {
  switch (event.kind) {
    case TIER2_JUDGED_EVENT.started: {
      const deadlineMs = event.detail['deadlineMs']
      return typeof deadlineMs === 'number' && Number.isFinite(deadlineMs)
        ? { kind: 'reviewing', passDeadlineMs: deadlineMs }
        : phase
    }
    case TIER2_JUDGED_EVENT.settled:
    case TIER2_JUDGED_EVENT.failed:
      // A bind failure (no `started`) or a teardown fault after the end never opens a window.
      return phase.kind === 'reviewing' ? { kind: 'ended', endedAtMs: event.createdAt } : phase
    default:
      return phase
  }
}

/** The poller's stop deadline for `phase` (pure), clamped to the registered review ceiling. */
function reviewPollStopAtMs(deadlineAt: number, phase: ReviewPollPhase): number {
  const { closeGraceMs } = TIER2_JUDGED_WALL_DEFAULTS
  switch (phase.kind) {
    case 'not_started':
      return deadlineAt
    case 'reviewing': {
      const ceilingMs = deadlineAt + TIER2_JUDGED_WALL_HARD_CEILINGS.maxWallMs
      const passDeadlineMs = Math.min(phase.passDeadlineMs, ceilingMs)
      return Math.max(deadlineAt, passDeadlineMs + closeGraceMs)
    }
    case 'ended':
      return Math.max(deadlineAt, phase.endedAtMs + closeGraceMs)
    default:
      return assertNever(phase, 'ReviewPollPhase')
  }
}

/**
 * A run's live stop deadline: each call reads the run events recorded since the last call (`readEventsAfter(id)`,
 * ascending ids, paged until empty) and returns `reviewPollStopAtMs` for the folded phase.
 */
export function createTier2PollDeadline(input: {
  readonly deadlineAt: number
  readonly readEventsAfter: (afterId: number) => readonly ReviewPollEvent[]
  /** Called once, with the first stop deadline the review moved past `deadlineAt`. */
  readonly onExtended: (stopAtMs: number) => void
}): () => number {
  let cursor = 0
  let phase: ReviewPollPhase = { kind: 'not_started' }
  let extended = false
  return () => {
    for (
      let page = input.readEventsAfter(cursor);
      page.length > 0;
      page = input.readEventsAfter(cursor)
    ) {
      for (const event of page) phase = foldReviewPollPhase(phase, event)
      cursor = page[page.length - 1]!.id
    }
    const stopAtMs = reviewPollStopAtMs(input.deadlineAt, phase)
    if (!extended && stopAtMs > input.deadlineAt) {
      extended = true
      input.onExtended(stopAtMs)
    }
    return stopAtMs
  }
}
