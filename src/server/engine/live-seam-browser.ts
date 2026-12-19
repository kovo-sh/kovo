/**
 * The ONE `ScopedBrowser` binder every live seam uses (Council #43 W0-05): hosted `Execution` and in-process
 * `runCell` cells both reach it through `buildV9LiveSeam`, so the coding prove host's `kovo.browser`
 * (`seam-kernel-port.ts` `browserPort`) is bound from the same grant-scoped runtime in every mode.
 */
import type {
  CorsCrossOriginReadOutcome,
  PersonaCorsReadTarget,
} from '../boundary/browser/cross-site-browser-session.ts'
import type {
  CrossSiteCsrfOutcome,
  CrossSiteReadback,
  PersonaCrossSiteForgery,
} from '../boundary/browser/cross-site-csrf.ts'
import type { VirtualUpstreamMap } from '../boundary/egress/gateway-virtual-upstream.ts'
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

/** The run's persona-scoped cross-site read: `(persona, target)` -> one Mode 2 Chromium CORS read witness. */
export type PersonaCrossOriginReader = (
  persona: string,
  target: PersonaCorsReadTarget,
) => Promise<CorsCrossOriginReadOutcome>

/**
 * The run `ScopedBrowser`'s cross-site CORS read, on the same grant narrowed to the approved origins as
 * {@link bindLiveSeamBrowser}: each read rides `ScopedBrowser.runCrossOriginRead` (owner teardown + Tier 0 guard).
 */
export function bindLiveSeamCrossOriginRead(
  browser: ScopedBrowser | null,
  grant: Grant,
  origins: readonly string[],
): PersonaCrossOriginReader | null {
  if (!browser) return null
  const scoped = approvedOriginGrant(grant, origins)
  return (persona, target) =>
    browser.runCrossOriginRead({ ...target, persona }, scoped, target.signal)
}

/** `grant` narrowed to the approved origins (every Mode 2 cross-site primitive of the run browser). */
function approvedOriginGrant(grant: Grant, origins: readonly string[]): Grant {
  const allowed = new Set(origins)
  return { ...grant, canRead: origin => allowed.has(origin) && grant.canRead(origin) }
}

/** The run's `browser_csrf` recorder: one persona forgery (+ credential-free twin) bracketed by `readback`. */
export type PersonaCrossSiteForger = (
  req: PersonaCrossSiteForgery,
  readback: CrossSiteReadback,
) => Promise<CrossSiteCsrfOutcome>

/**
 * The run `ScopedBrowser`'s Mode 2 cross-site forgery on the approved-origin grant; `upstreams` are the run's extra
 * loopback virtual upstreams (lab aliases such as `http://mock-idp:8080`), reached by the canary page's proxy.
 */
export function bindLiveSeamCrossSiteCsrf(
  browser: ScopedBrowser | null,
  grant: Grant,
  origins: readonly string[],
  upstreams: VirtualUpstreamMap,
): PersonaCrossSiteForger | null {
  if (!browser) return null
  const scoped = approvedOriginGrant(grant, origins)
  return (req, readback) => browser.runCrossSiteCsrf({ ...req, upstreams }, scoped, readback)
}
