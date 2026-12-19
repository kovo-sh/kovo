/**
 * The outer run poller's stop deadline across the Tier 2 Judged handoff (CLI `--timeout-sec` loop, realistic-bench
 * `waitForTerminal`).
 *
 * Phase 1 spends the run's whole wall, then `closeRunSession` starts the Judged pass on its own registered wall
 * (`resolveTier2JudgedWallMs`) and records its deadline on `policy.tier2_judged.started`. A poller that sent `stop` at
 * its own deadline would abort that pass seconds in. So the poller's stop deadline is:
 *   - no pass started:            `deadlineAt` (zero extra wait: no leads, skipped, Phase 1 still running);
 *   - pass started, not ended:    the pass deadline + `closeGraceMs` (the pass aborts itself at its wall);
 *   - pass ended (settled/failed): the end + `closeGraceMs` (the close tail settles the run status right after);
 * never earlier than `deadlineAt`, and a wedged pass is stopped once the bounded deadline passes.
 */
import { TIER2_JUDGED_EVENT } from '../../src/server/orchestration/run-session-judged.ts'
import {
  TIER2_JUDGED_WALL_DEFAULTS,
  TIER2_JUDGED_WALL_HARD_CEILINGS,
} from '../../src/server/run-safety-budgets.ts'
import { assertNever } from '../../src/shared/run-status.ts'

type Tier2PollPhase =
  | { readonly kind: 'not_started' }
  | { readonly kind: 'judging'; readonly judgedDeadlineMs: number }
  | { readonly kind: 'ended'; readonly endedAtMs: number }

/** One run event row as `Store.eventsAfter` returns it. */
interface Tier2PollEvent {
  readonly id: number
  readonly kind: string
  readonly detail: Readonly<Record<string, unknown>>
  readonly createdAt: number
}

/** Fold one run event into the pass phase. A `started` without a finite deadline grants no extension (fail closed). */
function foldTier2PollPhase(phase: Tier2PollPhase, event: Tier2PollEvent): Tier2PollPhase {
  switch (event.kind) {
    case TIER2_JUDGED_EVENT.started: {
      const deadlineMs = event.detail['deadlineMs']
      return typeof deadlineMs === 'number' && Number.isFinite(deadlineMs)
        ? { kind: 'judging', judgedDeadlineMs: deadlineMs }
        : { kind: 'not_started' }
    }
    case TIER2_JUDGED_EVENT.settled:
    case TIER2_JUDGED_EVENT.failed:
      // A bind failure (no `started`) or a teardown fault after the end never opens a window.
      return phase.kind === 'judging' ? { kind: 'ended', endedAtMs: event.createdAt } : phase
    default:
      return phase
  }
}

/** The poller's stop deadline for `phase` (pure). The pass deadline is clamped to the registered wall ceiling. */
function tier2PollStopAtMs(deadlineAt: number, phase: Tier2PollPhase): number {
  const { closeGraceMs } = TIER2_JUDGED_WALL_DEFAULTS
  switch (phase.kind) {
    case 'not_started':
      return deadlineAt
    case 'judging': {
      const judgedDeadlineMs = Math.min(
        phase.judgedDeadlineMs,
        deadlineAt + TIER2_JUDGED_WALL_HARD_CEILINGS.maxWallMs,
      )
      return Math.max(deadlineAt, judgedDeadlineMs + closeGraceMs)
    }
    case 'ended':
      return Math.max(deadlineAt, phase.endedAtMs + closeGraceMs)
    default:
      return assertNever(phase, 'Tier2PollPhase')
  }
}

/**
 * A run's live stop deadline: each call reads the run events recorded since the last call (`readEventsAfter(id)`,
 * ascending ids, paged until empty) and returns `tier2PollStopAtMs` for the folded phase.
 */
export function createTier2PollDeadline(input: {
  readonly deadlineAt: number
  readonly readEventsAfter: (afterId: number) => readonly Tier2PollEvent[]
}): () => number {
  let cursor = 0
  let phase: Tier2PollPhase = { kind: 'not_started' }
  return () => {
    for (
      let page = input.readEventsAfter(cursor);
      page.length > 0;
      page = input.readEventsAfter(cursor)
    ) {
      for (const event of page) phase = foldTier2PollPhase(phase, event)
      cursor = page[page.length - 1]!.id
    }
    return tier2PollStopAtMs(input.deadlineAt, phase)
  }
}
