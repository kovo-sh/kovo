/**
 * The engine seam of a real run (`watched-run.ts`) with the bridge state its sends count into: what a test needs to send as
 * the scan does (`createSeamSend`). Its transport, broker, fact log and store are those of the run's own egress context.
 */
import type { V9Option7ExecutionSeam } from '../../src/server/engine/index.ts'
import { createV9BrokerTransport } from '../../src/server/engine/live-egress.ts'
import { createTestExecutionSeam, createTestSeamBridgeState } from './seam-test-factory.ts'
import type { WatchedRun } from './watched-run.ts'

export function realSeamRun(
  { run, egress }: WatchedRun,
  overrides: Partial<V9Option7ExecutionSeam> = {},
) {
  const { factLog } = egress
  const transport = createV9BrokerTransport(egress)
  const seam = createTestExecutionSeam({
    storage: run.stored.store,
    swarmRuntime: { factLog, persistSwarmLead: () => {}, personas: run.personas },
    v9Transport: transport,
    ...overrides,
  })
  const counters = new Map<string, number>()
  const st = createTestSeamBridgeState(run.run.id, seam, counters)
  return { transport, factLog, seam, st, counters }
}
