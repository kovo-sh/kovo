/** A browser that shows the pages of a scan, to a test of the lab's Firebase services that opens none. */
import type { ScanBrowser } from '../../src/server/boundary/egress/lab-firebase-service.ts'
import type { ChangeTurns } from '../../src/server/boundary/egress/lab-firestore-turns.ts'

/** Of a visit that may write nothing. */
const NO_CHANGE: ChangeTurns = { begin: async () => ({ kind: 'refused', why: 'visit' }) }

export const scanBrowser = (
  passwords: ScanBrowser['passwords'],
  more: Partial<ScanBrowser> = {},
): ScanBrowser => ({
  ...{ kind: 'scan', passwords, onHeldBack: () => undefined, turns: NO_CHANGE },
  ...{ isOwn: () => false, isApp: () => false },
  ...more,
})
