/** The sensor facts of an explore round that armed no sensor (for tests that open their own round). */
import type { ExploreSensorFacts } from '../../src/server/core/ports/host-sensor-digest.ts'

export const UNARMED_SENSORS: ExploreSensorFacts = {
  digest: {
    oob: { kind: 'none' },
    browserExec: { kind: 'none' },
    fsSentinel: { kind: 'none' },
    dbDiff: { kind: 'unavailable' },
  },
  universe: 'canonical',
  oobCredit: { kind: 'credited' },
  unadmittedOobCallbacks: 0,
}
