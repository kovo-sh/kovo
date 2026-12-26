import { jvmPg } from '../fault-apps/jvm-pg.ts'
import type { LoopbackScenario } from '../sim-loopback-scenario.ts'

/** The database refuses the scan's first statement, so its opening listing answers 500; the proof follows. */
export const scenario: LoopbackScenario = {
  app: jvmPg,
  faults: [{ edge: 'database', from: 1, count: 1 }],
}
