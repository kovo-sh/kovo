/** A browser that shows the pages of a scan, to a test of the lab's Firebase services that opens none. */
import type { ScanBrowser } from '../../src/server/boundary/egress/lab-firebase-service.ts'

export const scanBrowser = (
  passwords: ScanBrowser['passwords'],
  more: Partial<ScanBrowser> = {},
): ScanBrowser => ({
  ...{ kind: 'scan', passwords, onHeldBack: () => undefined },
  ...{ isOwn: () => false, isApp: () => false, ...more },
})
