/**
 * What a prove host sends through, over the real egress context of a run (`real-egress-context.ts`): the live transport, the
 * coding swarm's own send for its proof rounds, and the run's fact log as their evidence.
 */
import { createSeamSend } from '../../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import { createV9BrokerTransport } from '../../src/server/engine/live-egress.ts'
import { bindRecordedEvidence } from '../../src/server/verify/coding-prove/prove-host-ports.ts'
import { realEgressContext } from './real-egress-context.ts'
import type { RealGrant } from './real-grant.ts'
import { createTestExecutionSeam, createTestSeamBridgeState } from './seam-test-factory.ts'

export function realSeamSend(of: RealGrant) {
  const egress = realEgressContext(of)
  const transport = createV9BrokerTransport(egress)
  const seam = createTestExecutionSeam({ storage: of.stored.store, v9Transport: transport })
  const { proveSend } = createSeamSend(
    createTestSeamBridgeState(of.run.id, seam),
    new Set(of.personas.keys()),
    () => {},
    transport,
  )
  return { egress, transport, recording: bindRecordedEvidence(egress.factLog, proveSend) }
}
