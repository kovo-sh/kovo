import { nodeSqlite } from '../fault-apps/node-sqlite.ts'
import type { LoopbackScenario } from '../sim-loopback-scenario.ts'

/**
 * The database refuses the scan's first statement, so the opening listing answers 500 and every later one 200: a status
 * split on both builds that is no flaw. `wire-lead-no-auto-prover.test.ts` runs it with sub-workers, where the split is
 * posted as host wire facts beside the model's own leads.
 */
export const scenario: LoopbackScenario = {
  app: nodeSqlite,
  faults: [{ edge: 'database', from: 1, count: 1 }],
}
