import { phpMysql } from '../fault-apps/php-mysql.ts'
import type { LoopbackScenario } from '../sim-loopback-scenario.ts'

/** The opening listing's connection is reset; the proof's stored write then answers with a redirect, not a body. */
export const scenario: LoopbackScenario = {
  app: phpMysql,
  faults: [{ edge: 'target', route: 'GET /notes', from: 1, count: 1 }],
}
