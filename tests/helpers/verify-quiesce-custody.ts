/**
 * Canonical test factory for a fake broker's quiesce lease methods over a REAL run-scoped origin quiesce seam
 * (`BrokerOriginQuiesce` -> `OriginQuiesceBarrier`), so tests exercise the real exclusive lease semantics instead of an
 * ad-hoc fake.
 */
import type { RequestBroker } from '../../src/server/boundary/transport/broker.ts'
import { BrokerOriginQuiesce } from '../../src/server/boundary/transport/broker-origin-quiesce.ts'

/** The broker's quiesce lease methods over a real run quiesce seam (for hand-rolled fake brokers). */
export function brokerQuiesceLeaseMethods(
  quiesce: BrokerOriginQuiesce = new BrokerOriginQuiesce(),
): Pick<RequestBroker, 'acquireQuiesceLease' | 'releaseQuiesceLease'> {
  return {
    acquireQuiesceLease: (scope, signal) =>
      quiesce.acquireLease({
        runKey: scope.runId,
        origin: scope.origin,
        workerId: scope.assignmentId ?? 'default',
        signal,
      }),
    releaseQuiesceLease: (runId, leaseToken) => quiesce.releaseLease(runId, leaseToken),
  }
}
