/**
 * Canonical live-page members for structural browser fakes. `ScopedBrowserRuntime.openLivePage` and
 * `BrowserHandle.openLivePage` are required seam members (no optional port methods); a fake that never drives a live
 * page carries these, which fail loudly if the code under test unexpectedly opens one.
 */
import {
  DEFAULT_LIVE_EMULATION,
  type ScopedLiveLocator,
  type ScopedLivePage,
} from '../../src/server/boundary/browser/scoped-browser-live-page-types.ts'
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

/** Context options and capture of a live page opened as a proof round opens one: Chromium defaults, no files. */
export const PLAIN_LIVE_PAGE = {
  emulation: DEFAULT_LIVE_EMULATION,
  capture: { kind: 'none' },
  onHeldBack: () => undefined,
} as const

const unused = async (): Promise<never> => {
  throw new Error('test fake: unexpected live page call')
}

/** `ScopedLivePage` members of a fake page that drives none of them. */
export const UNUSED_PAGE_MEMBERS = {
  title: unused,
  goBack: unused,
  goForward: unused,
  consoleMessages: unused,
  pageErrors: unused,
} satisfies Partial<ScopedLivePage>

/** `ScopedLiveLocator` members of a fake locator that drives none of them. */
export const UNUSED_LOCATOR_MEMBERS = {
  filter: (): never => {
    throw new Error('test fake: unexpected live locator call')
  },
  clear: unused,
  uncheck: unused,
  pressSequentially: unused,
  allTextContents: unused,
  isHidden: unused,
  isEnabled: unused,
  isChecked: unused,
} satisfies Partial<ScopedLiveLocator>
