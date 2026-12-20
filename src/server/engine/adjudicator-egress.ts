/**
 * The post-worker adjudicator's OWN egress context over the run's live broker. Phase 1 ends at its wall deadline
 * (`metrics.terminationReason === 'timed_out'` latches on the scan's egress), so the Tier 2 Defense-Attorney can
 * never send through the scan's transport. This opens a fresh run-limit context bound to the Tier 2 pass deadline:
 *
 *   - fresh `V9LiveMetrics` (`terminationReason: 'completed'`), so Phase 1's latched `timed_out` is not inherited;
 *   - `deadline` is the adjudicator's pass deadline (never Phase 1's horizon);
 *   - everything else is the scan's egress verbatim: the run's `host.signal` (external cancellation), the run's
 *     spend / request budget (`storage.checkBudgetExceeded`), the approval grant, the origin budget breaker, and the
 *     host fact log + recorded exchanges (every adjudicator exchange stays a host-attested fact).
 *
 * The read-only method fence (`ADJUDICATOR_READ_ONLY`) stays in the seam send, before this transport is reached.
 */
import type { Option7HttpTransport } from './engine-contracts.ts'
import type { V9LiveMetrics } from './live-bootstrap.ts'
import { createV9BrokerTransport, type RunDeadline, type V9EgressCtx } from './live-egress.ts'

/** Open the adjudicator's broker transport over `e`'s run broker, its run limit bound to `deadline`. */
export function openAdjudicatorEgress(e: V9EgressCtx, deadline: RunDeadline): Option7HttpTransport {
  const metrics: V9LiveMetrics = {
    probesSent: 0,
    costUsd: 0,
    tokens: 0,
    confirmedPersisted: 0,
    startedAt: Date.now(),
    terminationReason: 'completed',
  }
  return createV9BrokerTransport({ ...e, metrics, deadlineMs: deadline })
}
