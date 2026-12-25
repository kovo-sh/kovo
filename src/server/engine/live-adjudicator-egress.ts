/**
 * The post-worker adjudicator's egress: the scan's own (budget, breaker, custody, fact log) on Phase 2's terms.
 *
 * A deadline stop ends everything Phase 1's egress answers to: its metrics latch `timed_out`, its run signal aborts and
 * its run row leaves `running`. The review it hands over to is still authorized, so this egress carries its own run
 * limit (the pass deadline and review signal) and its own read scope. A state change keeps the scan's approval, which
 * fails closed once Phase 1's signal has aborted.
 */
import type { Phase2AbortSignal } from '../core/lifecycle/phase-signals.ts'
import type { Grant } from '../boundary/transport/broker.ts'
import type { Run } from '../store.ts'
import type { V9BrokerHttpTransport } from './index.ts'
import { createV9BrokerTransport, type RunDeadline, type V9EgressCtx } from './live-egress.ts'

type RunOwnership = Pick<Run, 'status' | 'sessionEpoch'>

/**
 * `true` while the run row is `stopped` straight from the session opened at `pinned` (the epoch trigger bumps it exactly
 * once) and that session's deadline has passed: its deadline stop, never an earlier operator stop or a successor.
 */
export function stoppedAtSessionDeadline(
  pinned: Pick<Run, 'sessionEpoch'>,
  fresh: RunOwnership,
  deadlineMs: number,
  nowMs: number,
): boolean {
  return (
    nowMs >= deadlineMs &&
    fresh.status === 'stopped' &&
    fresh.sessionEpoch === pinned.sessionEpoch + 1
  )
}

/** The scan's grant, its reads bound to the review: the approved origins, while the run is this session's. */
function reviewGrantOf(
  e: V9EgressCtx,
  sessionDeadlineMs: number,
  signal: Phase2AbortSignal,
): Grant {
  const { host, run } = e
  const admitted = new Set(
    run.candidates.filter(c => run.approved.includes(c.id)).map(c => c.origin),
  )
  return {
    ...e.grant,
    canRead: origin => {
      if (signal.aborted || !admitted.has(origin)) return false
      const fresh = host.storage.run(run.id)
      const owned =
        (fresh.status === 'running' && fresh.sessionEpoch === run.sessionEpoch) ||
        stoppedAtSessionDeadline(run, fresh, sessionDeadlineMs, host.runtime.wallNow())
      return owned && host.permitted(fresh, origin)
    },
  }
}

/** Open the adjudicator's transport over the scan's `egress` for one review pass. */
export function createV9AdjudicatorTransport(
  egress: V9EgressCtx,
  sessionDeadlineMs: number,
  passDeadline: RunDeadline,
  signal: Phase2AbortSignal,
): V9BrokerHttpTransport {
  return createV9BrokerTransport({
    ...egress,
    host: { ...egress.host, signal },
    grant: reviewGrantOf(egress, sessionDeadlineMs, signal),
    metrics: {
      probesSent: 0,
      costUsd: 0,
      tokens: 0,
      confirmedPersisted: 0,
      startedAt: egress.host.runtime.wallNow(),
      terminationReason: 'completed',
    },
    deadlineMs: passDeadline,
  })
}
