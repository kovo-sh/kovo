/**
 * Canonical live-page members for structural browser fakes. `ScopedBrowserRuntime.openLivePage` and
 * `BrowserHandle.openLivePage` are required seam members (no optional port methods); a fake that never drives a live
 * page carries these, which fail loudly if the code under test unexpectedly opens one.
 */
import type { ScopedBrowserRuntime } from '../../src/server/boundary/browser/scoped-browser-grant.ts'
import type { BrowserHandle } from '../../src/server/boundary/browser/port.ts'

/** `ScopedBrowserRuntime.openLivePage` of a fake that never opens a live page. */
export const unexpectedRuntimeLivePage: ScopedBrowserRuntime['openLivePage'] = async () => {
  throw new Error('test fake: unexpected ScopedBrowserRuntime.openLivePage call')
}

/** `BrowserHandle.openLivePage` of a fake that never opens a live page. */
export const unexpectedHandleLivePage: BrowserHandle['openLivePage'] = async () => {
  throw new Error('test fake: unexpected BrowserHandle.openLivePage call')
}
