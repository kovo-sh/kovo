/**
 * Canonical test factory for the `VerifyQuiesceCustody` port: the production `brokerVerifyQuiesceCustody` binding over
 * a REAL run-scoped origin quiesce seam (`BrokerOriginQuiesce` -> `OriginQuiesceBarrier`), so tests exercise the real
 * exclusive lease semantics instead of an ad-hoc fake.
 */
import type { RequestBroker } from '../../src/server/boundary/transport/broker.ts'
import { BrokerOriginQuiesce } from '../../src/server/boundary/transport/broker-origin-quiesce.ts'
import {
  brokerVerifyQuiesceCustody,
  type VerifyQuiesceCustody,
} from '../../src/server/verify/adjudicator/verify-quiesce-custody.ts'

export interface TestVerifyQuiesce {
  readonly custody: VerifyQuiesceCustody
  /** The run's quiesce seam: hops enter it exactly as the broker does (`enterHop`). */
  readonly quiesce: BrokerOriginQuiesce
  readonly runId: string
  readonly workerId: string
}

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

export function testVerifyQuiesceCustody(
  runId = 'run-verify-quiesce',
  workerId = 'pre_swarm',
): TestVerifyQuiesce {
  const quiesce = new BrokerOriginQuiesce()
  const custody = brokerVerifyQuiesceCustody(brokerQuiesceLeaseMethods(quiesce), runId, workerId)
  return { custody, quiesce, runId, workerId }
}
