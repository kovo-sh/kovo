/** A `wait_for_workers` host summary with nothing to report, for tests of the pool itself. */
import type { RootHostSummary } from '../../src/server/engine/coding-swarm/root-surface-facts.ts'

export const noHostSummary = (): RootHostSummary => ({
  activeChildren: 0,
  maxChildren: 0,
  liveRoutes: 0,
  getOnlyPaths: 0,
  unsentAllowedPaths: 0,
  routeCoverageFile: null,
  verbsSent: {},
  spendUsd: 0,
  budgetUsd: 1,
  secondsLeft: null,
  openWork: 'idle_worker_slots=0 unvisited_dirs=0 unproved_served_2xx=0',
  unownedOperations: { total: 0, unchanged: 0, removed: [], rows: [] },
})
