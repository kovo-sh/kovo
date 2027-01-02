/**
 * The outer run poller's stop deadline across the post-loop review (CLI `--timeout-sec` loop, realistic-bench
 * `waitForTerminal`).
 *
 * Phase 1 spends the run's whole wall, then `closeRunSession` runs the ONE blind review pass on its one registered wall
 * (<= `TIER2_JUDGED_WALL_HARD_CEILINGS.maxWallMs`) and records its deadline on its `started` event. A poller that sent
 * `stop` at its own deadline would abort it seconds in. So the poller's stop deadline is:
 *   - Phase 1 still running: `deadlineAt` (zero extra wait);
 *   - Phase 1 ended (`v9.option7.completed` / `.failed`; `closeRunSession` is entered right after it): the close settles
 *     the leads, releases the live targets, pins the repo and binds the reviewer before the pass can record its
 *     `started`. None of that spends the pass wall, so the poller waits for it, up to the registered review ceiling;
 *   - the pass started, not ended: its deadline + `closeGraceMs` (the pass aborts itself at its wall), its wall at most
 *     the registered ceiling;
 *   - the pass ended (settled / failed / skipped): the end + `closeGraceMs`. The pass tears its reviewer down before it
 *     records its end, so the close tail's run status follows right after it;
 *   - the policy lookup of the confirmed findings (`tier1-policy-disclaimer-pass.ts`) follows the pass within that grace. It
 *     records the same `started` and end, so its own window opens and closes the same way;
 *   - the session closed without a pass, or a `started` carried no usable deadline: `deadlineAt` again;
 * never earlier than `deadlineAt`. The first time the close moves the stop past `deadlineAt`, the poller reports it once
 * (`onExtended`; `POLLER_REVIEW_EXTENDED_EVENT` on the run).
 */
import { TIER2_JUDGED_EVENT } from '../../src/server/orchestration/run-session-judged.ts'
import { TIER1_POLICY_EVENT } from '../../src/server/orchestration/tier1-policy-disclaimer-pass.ts'
import {
  TIER2_JUDGED_WALL_DEFAULTS,
  TIER2_JUDGED_WALL_HARD_CEILINGS,
} from '../../src/server/run-safety-budgets.ts'
import { assertNever } from '../../src/shared/run-status.ts'

/** The run event a poller records when the review first moves its stop deadline. */
export const POLLER_REVIEW_EXTENDED_EVENT = 'poller.review_deadline_extended'

type ReviewPollPhase =
  | { readonly kind: 'no_window' }
  | { readonly kind: 'closing' }
  | { readonly kind: 'reviewing'; readonly startedAtMs: number; readonly passDeadlineMs: number }
  | { readonly kind: 'ended'; readonly endedAtMs: number }

/** One run event row as `Store.eventsAfter` returns it. */
interface ReviewPollEvent {
  readonly id: number
  readonly kind: string
  readonly detail: Readonly<Record<string, unknown>>
  readonly createdAt: number
}

/** Fold one run event into the phase. A `started` without a finite deadline ends any window (fail closed). */
function foldReviewPollPhase(phase: ReviewPollPhase, event: ReviewPollEvent): ReviewPollPhase {
  switch (event.kind) {
    case 'v9.option7.completed':
    case 'v9.option7.failed':
      return { kind: 'closing' }
    case TIER1_POLICY_EVENT.started:
    case TIER2_JUDGED_EVENT.started: {
      const deadlineMs = event.detail['deadlineMs']
      return typeof deadlineMs === 'number' && Number.isFinite(deadlineMs)
        ? { kind: 'reviewing', startedAtMs: event.createdAt, passDeadlineMs: deadlineMs }
        : { kind: 'no_window' }
    }
    case TIER2_JUDGED_EVENT.settled:
    case TIER2_JUDGED_EVENT.failed:
    case TIER2_JUDGED_EVENT.skipped:
    case TIER1_POLICY_EVENT.settled:
    case TIER1_POLICY_EVENT.failed:
      // An end with no close entry or `started` before it, or a teardown fault after the end, never opens a window.
      return phase.kind === 'reviewing' || phase.kind === 'closing'
        ? { kind: 'ended', endedAtMs: event.createdAt }
        : phase
    case 'seam.session.closed':
      // Closed without a pass: a run still `running` now belongs to a successor session, still in its own Phase 1.
      return phase.kind === 'closing' ? { kind: 'no_window' } : phase
    default:
      return phase
  }
}

/** The poller's stop deadline for `phase` (pure); each wait is clamped to the registered review ceiling. */
function reviewPollStopAtMs(deadlineAt: number, phase: ReviewPollPhase): number {
  const { closeGraceMs } = TIER2_JUDGED_WALL_DEFAULTS
  const { maxWallMs } = TIER2_JUDGED_WALL_HARD_CEILINGS
  switch (phase.kind) {
    case 'no_window':
      return deadlineAt
    case 'closing':
      return deadlineAt + maxWallMs
    case 'reviewing': {
      // From the pass's own start: a close that began it late never costs it the end of its wall.
      const ceilingMs = Math.max(deadlineAt, phase.startedAtMs) + maxWallMs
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
  /** Called once, with the first stop deadline the close moved past `deadlineAt`. */
  readonly onExtended: (stopAtMs: number) => void
}): () => number {
  let cursor = 0
  let phase: ReviewPollPhase = { kind: 'no_window' }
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
