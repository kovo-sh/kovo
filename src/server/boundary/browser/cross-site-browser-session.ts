/**
 * Mode 2 cross-site browser session (`layer: boundary`): the ONE real-Chromium primitive for cross-site witnesses (the
 * `header_contract` CORS credentialed read and the script-drivable `kovo.crossSite()` origin). A sandboxed Chromium, launched with
 * the session's ephemeral CA SPKI pin (`cross-site-proxy.ts`), opens a REAL network document on a host-owned virtual
 * origin (`kovo-xs-<hex>.invalid`, or the round's minted canary host) served through the loopback proxy, so the page is a
 * genuine cross-site context and Chromium's own SOP / CORS / SameSite / cookie policy decides every exchange:
 *
 * - zero interception: no Playwright route ever exists (`page.route()` / `context.route()` throw
 *   `cross_site_page_route_forbidden`), so no fulfilled response and no auto-answered preflight can forge a read;
 * - egress: an exact-origin loopback proxy admitting ONLY the target origin plus the virtual upstream;
 * - TLS: contexts keep `ignoreHTTPSErrors: false`; only the session CA's key is trusted, and only for the virtual host;
 * - cookies: only the persona's OWN issued cookies for the target are seeded, as its session jar rotated or cleared them
 *   (`RequestBroker.effectiveCrossSiteCookies`), attributes as recorded (`HttpOnly` kept;
 *   an omitted `SameSite` is seeded as explicit `Lax`; a `Partitioned` cookie stays in the target's own top-level
 *   partition; an invalid `SameSite=None` without `Secure` and a cookie keyed to another site are dropped, never
 *   repaired); credential values never leave the Mode 2 modules;
 * - wire facts: the CDP witness (`cross-site-cdp-witness.ts`) records the cookie names Chromium itself attached.
 *
 * This file holds the script-drivable live origin and re-exports the rest: cookie seeding (`cross-site-seed-cookies.ts`),
 * the browser and its session (`cross-site-chromium-session.ts`) and the CORS read (`cross-site-origin-read.ts`). None of
 * those modules imports it.
 */
import { randomBytes } from 'node:crypto'
import type { LoginUniverse } from '../../broker-session-isolation.ts'
import { grantAllowsLocalLab } from '../../core/config/index.ts'
import { isGrantedLabOrigin } from '../auth/lab-secure-cookie.ts'
import type { VirtualUpstreamMap } from '../egress/gateway-virtual-upstream.ts'
import type { Grant, RequestBroker } from '../transport/broker.ts'
import { acquireUnderSignal, disposeBounded } from './browser-resource-custody.ts'
import { crossSiteCookieHmac } from './browser-witness-wire-ledger.ts'
import {
  adoptCrossSiteChromium,
  forbidRouting,
  openCrossSiteChannel,
  type CrossSiteLauncher,
} from './cross-site-chromium-session.ts'
import {
  attestedCrossSiteCookies,
  openCrossSiteOriginPage,
  openCrossSiteOriginServer,
  type CrossSiteCapturedRequest,
  type CrossSiteOriginPageSession,
  type CrossSiteOriginServer,
  type CrossSiteServedRoute,
  type CrossSiteSessionCookie,
} from './cross-site-origin-server.ts'
import { mintCrossSiteVirtualHost, type CrossSiteTargetCustody } from './cross-site-proxy.ts'
import {
  crossSiteSeedCookies,
  nothingSeedable,
  personaCrossSiteCookies,
  type CrossSiteCookieSource,
} from './cross-site-seed-cookies.ts'

export type { CrossSiteOriginPageSession, CrossSiteSessionCookie }
export {
  crossSiteSeedCookies,
  type CrossSiteCookieDropReason,
  type CrossSiteCookieSeed,
  type CrossSiteCookieSource,
} from './cross-site-seed-cookies.ts'
export {
  openCrossSiteBrowserSession,
  type CrossSiteBrowserSession,
  type CrossSiteLauncher,
  type CrossSiteSessionOutcome,
  type CrossSiteSessionRequest,
} from './cross-site-chromium-session.ts'
export {
  runCrossSiteRead,
  type CorsCrossOriginReadOutcome,
  type CorsReadUnansweredCause,
  type CrossOriginReadRequest,
  type PersonaCorsReadTarget,
} from './cross-site-origin-read.ts'

// ---------------------------------------------------------------------------------------------
// Script-drivable Mode 2 cross-site origin (`kovo.crossSite(routes?)`)
// ---------------------------------------------------------------------------------------------

/** Whether `CrossSiteLiveOrigin.newPage` arms the page's execution attestor with a host-minted sink nonce. */
export type CrossSiteNonceArming =
  | { readonly kind: 'armed'; readonly nonce: string }
  | { readonly kind: 'unarmed' }

export interface CrossSiteLiveOriginRequest {
  readonly targetOrigin: string
  /** Which copy of the target every page of the origin reaches: the live one, or ONE lab fork. */
  readonly universe: LoginUniverse
  /** The session jar every persona page's cookies are read through, when the page opens. */
  readonly cookieSource: CrossSiteCookieSource
  /** Extra loopback virtual upstreams the run's browser reaches (lab aliases); empty when none. */
  readonly upstreams: VirtualUpstreamMap
  /** Judges every hop a page of this origin sends to the target, before it leaves the proxy. */
  readonly custody: CrossSiteTargetCustody
  readonly signal: AbortSignal
}

export interface CrossSiteLiveOrigin {
  readonly kind: 'open'
  readonly origin: string
  readonly targetOrigin: string
  setRoutes(routes: ReadonlyMap<string, CrossSiteServedRoute>): void
  requests(): readonly CrossSiteCapturedRequest[]
  onRequest(listener: (req: CrossSiteCapturedRequest) => void): () => void
  /** `arming`: arm the page's host execution attestor with the round's sink nonce (bound to the target origin). */
  newPage(
    persona: string | null,
    signal: AbortSignal,
    arming: CrossSiteNonceArming,
  ): Promise<CrossSiteOriginPageSession>
  close(): Promise<void>
}

export type CrossSiteLiveOriginOutcome =
  | CrossSiteLiveOrigin
  | { readonly kind: 'unavailable'; readonly reason: string }

/**
 * Open one script-drivable Mode 2 cross-site origin on the target's scheme: a host-owned virtual origin server
 * (`kovo-xs-<hex>.invalid`) with default `200 OK` capture and an isolated hardened Chromium instance whose
 * `newPage(persona)` creates a fresh BrowserContext per call (cookie-less for `null`, else strictly seeded with ONLY
 * `persona`'s own cookies). Routing is forbidden on every page and context; every wire request is CDP-sealed.
 */
export async function openCrossSiteLiveOrigin(
  req: CrossSiteLiveOriginRequest,
  grant: Grant,
  broker: Pick<RequestBroker, 'effectiveCrossSiteCookies' | 'getRegisteredSecrets'>,
  launcher?: CrossSiteLauncher,
): Promise<CrossSiteLiveOriginOutcome> {
  if (!URL.canParse(req.targetOrigin))
    return { kind: 'unavailable', reason: 'cross_site_url_invalid' }
  const target = new URL(new URL(req.targetOrigin).origin)
  if (target.protocol !== 'http:' && target.protocol !== 'https:')
    return { kind: 'unavailable', reason: 'cross_site_url_invalid' }
  if (!grant.canRead(target.origin)) {
    grant.audit('denied', target.origin)
    return { kind: 'unavailable', reason: 'cross_site_target_out_of_grant' }
  }
  req.signal.throwIfAborted()
  const scheme = target.protocol === 'https:' ? 'https:' : 'http:'
  // Register-close-before-await (`browser-resource-custody.ts`): the teardown is attached before the first acquisition
  // and keys on the resources that exist; an abort mid-open never returns a live server or browser.
  let ownedServer: CrossSiteOriginServer | null = null
  let ownedBrowser: Awaited<ReturnType<CrossSiteLauncher>> | null = null
  const sessionKey = randomBytes(32)
  const openPages = new Set<CrossSiteOriginPageSession>()
  let closed = false
  let closing: Promise<void> | null = null
  const close = (): Promise<void> => {
    req.signal.removeEventListener('abort', onAbort)
    closed = true
    return (closing ??= (async () => {
      const sessions = [...openPages]
      openPages.clear()
      await Promise.allSettled(sessions.map(s => s.close()))
      const [openBrowser, openServer] = [ownedBrowser, ownedServer]
      if (openBrowser) await disposeBounded('cross-site origin browser', () => openBrowser.close())
      if (openServer) await disposeBounded('cross-site origin server', () => openServer.close())
    })())
  }
  const onAbort = (): void => void close()
  req.signal.addEventListener('abort', onAbort, { once: true })
  let server: CrossSiteOriginServer
  let browser: Awaited<ReturnType<CrossSiteLauncher>>
  try {
    server = await acquireUnderSignal(req.signal, {
      acquire: () =>
        openCrossSiteOriginServer(
          target,
          mintCrossSiteVirtualHost(),
          {
            scheme,
            universe: req.universe,
            extraUpstreams: req.upstreams,
            wsCookies: { kind: 'sealed', hmac: v => crossSiteCookieHmac(sessionKey, v) },
            custody: req.custody,
            isLabOrigin: isGrantedLabOrigin({ allowLocalLab: grantAllowsLocalLab(grant), grant }),
          },
          req.signal,
        ),
      adopt: opened => {
        ownedServer = opened
      },
      dispose: opened => opened.close(),
    })
    const pin = server.tls.scheme === 'https:' ? server.tls.pin : null
    const launch = await adoptCrossSiteChromium(req.signal, pin, launcher, launched => {
      ownedBrowser = launched
    })
    if (launch.kind === 'unavailable') {
      await close()
      return launch
    }
    browser = launch.browser
  } catch (err) {
    await close()
    throw err
  }

  const newPage = async (
    persona: string | null,
    pageSignal: AbortSignal,
    nonceArming: CrossSiteNonceArming,
  ): Promise<CrossSiteOriginPageSession> => {
    if (closed) throw new Error('cross_site_origin_closed')
    // A persona page is labelled authenticated downstream: a persona the grant does not custody, or one whose cookies
    // strict seeding dropped entirely, is a known custody gap that fails closed here (never a cookie-less "persona").
    if (persona !== null && !grant.personas?.has(persona))
      throw new Error(`cross_site_persona_not_in_grant: "${persona}"`)
    const page = { source: req.cookieSource, universe: req.universe }
    const cookies =
      persona === null ? [] : personaCrossSiteCookies(broker, { persona, ...page }, target, grant)
    const { seeds, dropped } = crossSiteSeedCookies(cookies, target)
    if (persona !== null && seeds.length === 0)
      throw new Error(nothingSeedable('cross_site_no_seedable_cookies', dropped))
    const sessionCookies = attestedCrossSiteCookies(cookies, sessionKey)
    if (seeds.length > 0 && sessionCookies.length === 0)
      throw new Error(
        `cross_site_cookie_samesite_unattested: the host saw no Set-Cookie that issued ` +
          `${seeds.map(s => s.name).join(', ')} of "${persona}", so their SameSite is unknown. ` +
          'A cross-site page opens only as a user whose cookies the host saw issued; do not retry as this one',
      )
    const channel = persona === null ? null : openCrossSiteChannel(grant, persona)
    const session = await openCrossSiteOriginPage({
      ...{ browser, server, grant, persona, seeds, sessionCookies, sessionKey },
      ...{ originSignal: req.signal, pageSignal, forbidRouting },
      registeredSecrets: () => broker.getRegisteredSecrets(),
      arming:
        nonceArming.kind === 'armed'
          ? { kind: 'armed', nonce: nonceArming.nonce, expectedOrigin: target.origin }
          : { kind: 'unarmed' },
      onClose: s => (openPages.delete(s), channel?.close(true)),
    }).catch((err: unknown) => {
      channel?.close(true)
      throw err
    })
    openPages.add(session)
    return session
  }

  return {
    kind: 'open',
    origin: server.origin,
    targetOrigin: target.origin,
    setRoutes: routes => server.setRoutes(routes),
    requests: () => server.requests(),
    onRequest: listener => server.onRequest(listener),
    newPage,
    close,
  }
}
