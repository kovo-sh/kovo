/**
 * Canonical test factory for a fake broker's quiesce lease methods over a REAL run-scoped origin quiesce seam
 * (`BrokerOriginQuiesce` -> `OriginQuiesceBarrier`), so tests exercise the real exclusive lease semantics instead of an
 * ad-hoc fake.
 */
import { liveHostRuntime } from '../../src/server/core/fx/host-runtime.ts'
import type { RequestBroker } from '../../src/server/boundary/transport/broker.ts'
import { BrokerOriginQuiesce } from '../../src/server/boundary/transport/broker-origin-quiesce.ts'
import { valueOf } from './result-arms.ts'

/** The broker's quiesce lease methods over a real run quiesce seam (for hand-rolled fake brokers). */
export function brokerQuiesceLeaseMethods(
  quiesce: BrokerOriginQuiesce = new BrokerOriginQuiesce(liveHostRuntime),
): Pick<
  RequestBroker,
  'acquireQuiesceLease' | 'acquireQuiesceHold' | 'releaseQuiesceLease' | 'quiesceTelemetry'
> {
  const acquireQuiesceHold: RequestBroker['acquireQuiesceHold'] = (scope, signal, hold) =>
    quiesce.acquireHoldLease({
      runKey: scope.runId,
      origin: scope.origin,
      workerId: scope.assignmentId,
      signal,
      hold,
    })
  return {
    acquireQuiesceLease: async (scope, signal) =>
      valueOf(await acquireQuiesceHold(scope, signal, 'exclusive_prove')),
    acquireQuiesceHold,
    releaseQuiesceLease: (runId, leaseToken) => quiesce.releaseLease(runId, leaseToken),
    // C93 M1: the per-run worker quiesce telemetry the swarm kernel port reads at settlement.
    quiesceTelemetry: runId => {
      const telemetry = quiesce.forRun(runId).telemetry()
      return { ...telemetry, distinctWorkerBuckets: Object.keys(telemetry.workers).length }
    },
  }
}
