/**
 * The ONE `ScopedBrowser` binder every live seam uses (Council #43 W0-05): hosted `Execution` and in-process
 * `runCell` cells both reach it through `buildV9LiveSeam`, so `rt.browser` and the coding prove host's `kovo.browser`
 * (`seam-kernel-port.ts` `browserPort`) are bound from the same grant-scoped runtime in every mode.
 */
import { createBrowserPort } from '../boundary/browser/port.ts'
import type { ScopedBrowser } from '../boundary/browser/scoped-browser.ts'
import {
  bindScopedBrowserGrant,
  type ScopedBrowserRuntime,
} from '../boundary/browser/scoped-browser-grant.ts'
import type { BrokerExchangeResult, Grant } from '../boundary/transport/broker.ts'

/**
 * The run's ONE `ScopedBrowser`, grant-bound to the approved origins; leases never close it (the run releases it).
 * `recordExchange` is the run's canonical exchange recorder: every rendered-visit exchange persists through it.
 */
export function bindLiveSeamBrowser(
  browser: ScopedBrowser | null,
  grant: Grant,
  origins: readonly string[],
  recordExchange: (exchange: BrokerExchangeResult) => string,
): ScopedBrowserRuntime | null {
  if (!browser) return null
  const port = createBrowserPort({
    openBrowser: async () => ({ browser, close: async () => undefined }),
  })
  return bindScopedBrowserGrant({
    port,
    grant,
    allowedOrigins: origins,
    onExchange: recordExchange,
  })
}
