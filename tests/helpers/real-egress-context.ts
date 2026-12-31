/**
 * The egress context of a run (`V9EgressCtx`: what every request of the live engine goes through) over its real grant
 * (`real-grant.ts`): the broker, recorder, breaker and trace are those of the run graph, and each request lands in a real
 * fact log and in the store. Built as `buildV9LiveSeam` builds it, without the parts that serve only the model: no template
 * catalog of captured traffic and no list of canaries.
 */
import type { V9EgressCtx } from '../../src/server/engine/live-egress.ts'
import { LiveRoleDenialLedger } from '../../src/server/engine/live-role-denial-ledger.ts'
import { createHostFactLog } from '../../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'
import type { RealGrant } from './real-grant.ts'

export function realEgressContext(of: RealGrant) {
  const { graph, run, assignmentId, grant, secrets, disposableObjects } = of
  const startedAt = graph.runtime.wallNow()
  return {
    ...{ host: graph, run, assignmentId, grant, secrets, disposableObjects },
    metrics: {
      ...{ probesSent: 0, costUsd: 0, tokens: 0, confirmedPersisted: 0, startedAt },
      terminationReason: 'completed',
    },
    ...{ recordedExchanges: [], exchangeMeta: new Map(), principalTiers: new Map() },
    deadlineMs: startedAt + graph.config.maxDurationMs,
    breaker: graph.originBudgetBreaker,
    factLog: createHostFactLog(),
    liveRoleDenial: { ledger: new LiveRoleDenialLedger({}) },
  } satisfies V9EgressCtx
}
