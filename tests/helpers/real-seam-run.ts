/**
 * The engine seam of a real run (`real-grant.ts`) with the bridge state its sends count into: what a test needs to send as
 * the scan does (`createSeamSend`). Its transport, broker, fact log and store are those of the run's own egress context.
 */
import type { V9Option7ExecutionSeam } from '../../src/server/engine/index.ts'
import { createV9BrokerTransport } from '../../src/server/engine/live-egress.ts'
import type { HostFactLog } from '../../src/server/host-fact-log.ts'
import { realEgressContext } from './real-egress-context.ts'
import type { RealGrant } from './real-grant.ts'
import { createTestExecutionSeam, createTestSeamBridgeState } from './seam-test-factory.ts'

/** `factLog`: the run's own fact log, when it opens with facts an operator's login capture recorded. */
export function realSeamRun(
  of: RealGrant,
  factLog?: HostFactLog,
  overrides: Partial<V9Option7ExecutionSeam> = {},
) {
  const egress = realEgressContext(of)
  const log = factLog ?? egress.factLog
  const transport = createV9BrokerTransport({ ...egress, factLog: log })
  const seam = createTestExecutionSeam({
    storage: of.stored.store,
    swarmRuntime: { factLog: log, persistSwarmLead: () => {}, personas: of.personas },
    v9Transport: transport,
    ...overrides,
  })
  const counters = new Map<string, number>()
  const st = createTestSeamBridgeState(of.run.id, seam, counters)
  return { transport, factLog: log, seam, st, counters }
}
