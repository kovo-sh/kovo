/**
 * The outer run poller's stop deadline across the post-loop review phase (CLI `--timeout-sec` loop, realistic-bench
 * `waitForTerminal`).
 *
 * Phase 1 spends the run's whole wall, then `closeRunSession` runs the Tier 2 Judged pass and, after it, the Tier 3
 * Source-Evidenced pass, each on its own registered wall and each recording its deadline on its `started` event. A
 * poller that sent `stop` at its own deadline would abort them seconds in. So the poller's stop deadline is:
 *   - no pass started (a skipped tier included): `deadlineAt` (zero extra wait);
 *   - a pass started, not ended:  that pass's deadline + `closeGraceMs` (the pass aborts itself at its wall);
 *   - the last started pass ended (settled / failed): the end + `closeGraceMs`. A pass tears its reviewer down before it
 *     records its end, so the next tier's `started` (or the close tail's run status) follows right after it;
 * never earlier than `deadlineAt`, never later than ONE combined ceiling (both tiers' registered wall ceilings).
 */
import { TIER2_JUDGED_EVENT } from '../../src/server/orchestration/run-session-judged.ts'
import { TIER3_SOURCE_EVIDENCE_EVENT } from '../../src/server/orchestration/run-session-source-evidence.ts'
import {
  TIER2_JUDGED_WALL_DEFAULTS,
  TIER2_JUDGED_WALL_HARD_CEILINGS,
  TIER3_SOURCE_EVIDENCE_WALL_HARD_CEILINGS,
} from '../../src/server/run-safety-budgets.ts'
import { assertNever } from '../../src/shared/run-status.ts'

/** The combined Phase 2 ceiling past the poller's own deadline. */
const REVIEW_PHASE_MAX_WALL_MS =
  TIER2_JUDGED_WALL_HARD_CEILINGS.maxWallMs + TIER3_SOURCE_EVIDENCE_WALL_HARD_CEILINGS.maxWallMs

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
    case TIER2_JUDGED_EVENT.started:
    case TIER3_SOURCE_EVIDENCE_EVENT.started: {
      const deadlineMs = event.detail['deadlineMs']
      return typeof deadlineMs === 'number' && Number.isFinite(deadlineMs)
        ? { kind: 'reviewing', passDeadlineMs: deadlineMs }
        : phase
    }
    case TIER2_JUDGED_EVENT.settled:
    case TIER2_JUDGED_EVENT.failed:
    case TIER3_SOURCE_EVIDENCE_EVENT.settled:
    case TIER3_SOURCE_EVIDENCE_EVENT.failed:
      // A bind failure (no `started`) or a teardown fault after the end never opens a window.
      return phase.kind === 'reviewing' ? { kind: 'ended', endedAtMs: event.createdAt } : phase
    default:
      return phase
  }
}

/** The poller's stop deadline for `phase` (pure), clamped to the combined ceiling. */
function reviewPollStopAtMs(deadlineAt: number, phase: ReviewPollPhase): number {
  const { closeGraceMs } = TIER2_JUDGED_WALL_DEFAULTS
  switch (phase.kind) {
    case 'not_started':
      return deadlineAt
    case 'reviewing': {
      const passDeadlineMs = Math.min(phase.passDeadlineMs, deadlineAt + REVIEW_PHASE_MAX_WALL_MS)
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
}): () => number {
  let cursor = 0
  let phase: ReviewPollPhase = { kind: 'not_started' }
  return () => {
    for (
      let page = input.readEventsAfter(cursor);
      page.length > 0;
      page = input.readEventsAfter(cursor)
    ) {
      for (const event of page) phase = foldReviewPollPhase(phase, event)
      cursor = page[page.length - 1]!.id
    }
    return reviewPollStopAtMs(input.deadlineAt, phase)
  }
}
