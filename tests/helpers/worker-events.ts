/** The Root's worker events as a test reads them: straight from a real pool, or through an orchestrator's push. */
import assert from 'node:assert/strict'
import type { RootOrchestrator } from '../../src/server/engine/coding-swarm/root-orchestration.ts'
import type { RootFrontier } from '../../src/server/engine/coding-swarm/root-surface-facts.ts'
import type { SettledWorkerReport } from '../../src/server/engine/coding-swarm/root-worker-events.ts'
import type { SwarmWorkerPool } from '../../src/server/engine/coding-swarm/swarm-worker-loop.ts'

/** The next batch holding a settled report, taken and acknowledged like a served Root turn (`[]`: nobody is left running). */
export async function nextReports(
  pool: SwarmWorkerPool,
  signal: AbortSignal,
): Promise<readonly SettledWorkerReport[]> {
  for (;;) {
    const batch = pool.events.peekEvents()
    pool.events.eventsShown()
    pool.events.eventsRead()
    if (batch !== null && batch.reports.length > 0) return batch.reports
    if (pool.busy === 0 || signal.aborted) return []
    await pool.events.next(signal, null)
  }
}

/** The frontier lists `root` puts on a push made right now. */
export function pushedFrontier(root: RootOrchestrator): RootFrontier {
  root.bindWorkerEvents({
    peekEvents: () => ({
      batchId: 'e1',
      reports: [],
      workers: [],
      openLeads: [],
      heldLeads: [],
      quietWorkers: [],
    }),
    eventsShown: () => {},
    eventsRead: () => {},
    conversationOpened: () => {},
    parkUntilEvent: async () => {},
    hasActiveChildren: () => false,
    hasUncollectedEvents: () => true,
  })
  return (root.workerEvents.peekEvents() ?? assert.fail('a batch is pending')).frontier
}
