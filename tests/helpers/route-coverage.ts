/** Reads over the raw route lists of a real `SwarmRouteLedger` (the test's own projections, never a product one). */
import type { SwarmRouteLedger } from '../../src/server/engine/coding-swarm/swarm-route-ledger.ts'

/** Every operation the run discovered, first-seen order, as its origin spells it. */
export const discoveredOps = (ledger: SwarmRouteLedger): string[] =>
  ledger.coverage().discoveredRoutes.map(r => r.op)

/** Every operation some persona got a `2xx` on, first-seen order. */
export const answered2xxOps = (ledger: SwarmRouteLedger): string[] =>
  ledger
    .coverage()
    .liveRoutes.filter(r => r.statuses.some(s => s < 300))
    .map(r => r.op)
