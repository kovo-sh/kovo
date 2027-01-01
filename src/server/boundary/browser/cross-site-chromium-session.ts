/**
 * The isolated Mode 2 Chromium (`layer: boundary`): launch and adopt it, forbid routing on it, and open one witnessed
 * cross-site page in it. The contract every Mode 2 session keeps is documented in `cross-site-browser-session.ts`.
 */
import { randomBytes, randomUUID } from 'node:crypto'
import { principalLineage } from '../transport/broker-jar-types.ts'
import { normalizeRunKey } from '../transport/broker-types.ts'
import type { Grant } from '../transport/broker.ts'
import { acquireUnderSignal, disposeBounded } from './browser-resource-custody.ts'
import { scopedContextOptions } from './browser-session-hydration.ts'
import { attachCdpWitnessBus, requiredHostCdpSession } from './browser-witness-cdp.ts'
import { crossSiteCookieHmac } from './browser-witness-wire-ledger.ts'
import { attachCrossSiteCdpWitness, type CrossSiteCdpWitness } from './cross-site-cdp-witness.ts'
import {
  crossSiteCanaryHandler,
  openCrossSiteOrigin,
  type CrossSiteOrigin,
  type CrossSiteOriginOptions,
} from './cross-site-proxy.ts'
import {
  buildCrossSitePlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
  newHardenedBrowserContext,
} from './launch.ts'
import type { ChromiumPlaywrightLauncher, PlaywrightBrowser, PlaywrightLivePage } from './launch.ts'
import type { BrowserSeedCookie } from './scoped-browser.ts'

/** Chromium's Local Network Access permission, granted to the virtual origin ONLY (orthogonal to SOP / CORS). */
const LOCAL_NETWORK_ACCESS = 'local-network-access'
const ROUTE_INSTALLERS = ['route', 'routeFromHAR', 'routeWebSocket'] as const

/** The calls Mode 2 makes on its Chromium. */
type CrossSiteChromium = Pick<PlaywrightBrowser, 'newContext' | 'close'>

export type CrossSiteLauncher = ChromiumPlaywrightLauncher<CrossSiteChromium>['launch']

export interface CrossSiteSessionRequest {
  /** The target origin under test (http / https). */
  readonly target: URL
  /** `.invalid` virtual host the cross-site page is served from. */
  readonly virtualHost: string
  /** Already strictly seeded cookies ({@link crossSiteSeedCookies}). */
  readonly seeds: readonly BrowserSeedCookie[]
  /** Canary scheme + extra loopback upstreams (`openCrossSiteOrigin`). */
  readonly origin: CrossSiteOriginOptions
  readonly signal: AbortSignal
}

export interface CrossSiteBrowserSession {
  readonly kind: 'open'
  /** Host-generated id of the isolated BrowserContext. */
  readonly browserContextId: string
  /** The virtual origin the page actually runs on. */
  readonly canaryOrigin: string
  /** The cross-site page (loaded from the virtual origin); routing is forbidden on it and its context. */
  readonly page: PlaywrightLivePage
  readonly witness: CrossSiteCdpWitness
  close(): Promise<void>
}

export type CrossSiteSessionOutcome =
  | CrossSiteBrowserSession
  | { readonly kind: 'unavailable'; readonly reason: string }

/** Shadow every route installer on `target` (a Playwright page or context): Mode 2 never intercepts. */
export function forbidRouting(target: object): void {
  for (const method of ROUTE_INSTALLERS) {
    Object.defineProperty(target, method, {
      configurable: false,
      writable: false,
      value: () => {
        throw new Error(
          `cross_site_page_route_forbidden: Mode 2 sessions never intercept requests (${method})`,
        )
      },
    })
  }
}

/** A Mode 2 Chromium launch: the adopted browser, or the launch failure (never an abort: that rejects). */
type CrossSiteChromiumLaunch =
  | { readonly kind: 'launched'; readonly browser: CrossSiteChromium }
  | { readonly kind: 'unavailable'; readonly reason: string }

/**
 * Launch one isolated Mode 2 Chromium under `signal`, adopted into the owner's teardown the instant it arrives. A launch
 * failure is `unavailable`; an abort rejects with its reason (a browser that arrives after it is disposed).
 */
export async function adoptCrossSiteChromium(
  signal: AbortSignal,
  pin: Parameters<typeof buildCrossSitePlaywrightChromiumLaunchOptions>[0],
  launcher: CrossSiteLauncher | undefined,
  adopt: (browser: CrossSiteChromium) => void,
): Promise<CrossSiteChromiumLaunch> {
  try {
    const browser = await acquireUnderSignal(signal, {
      acquire: () =>
        launchPlaywrightChromium(buildCrossSitePlaywrightChromiumLaunchOptions(pin), launcher),
      adopt,
      dispose: opened => opened.close(),
    })
    return { kind: 'launched', browser }
  } catch (err) {
    signal.throwIfAborted()
    return {
      kind: 'unavailable',
      reason: `browser_launch_unavailable: ${err instanceof Error ? err.message : String(err)}`,
    }
  }
}

/** Open one Mode 2 session; `launcher` defaults to the shared Playwright loader (`launchPlaywrightChromium`). */
export async function openCrossSiteBrowserSession(
  req: CrossSiteSessionRequest,
  launcher?: CrossSiteLauncher,
): Promise<CrossSiteSessionOutcome> {
  req.signal.throwIfAborted()
  // Register-close-before-await (`browser-resource-custody.ts`): the teardown keys on the resources that exist.
  let ownedOrigin: CrossSiteOrigin | null = null
  let ownedBrowser: CrossSiteChromium | null = null
  let closing: Promise<void> | null = null
  const close = (): Promise<void> => {
    req.signal.removeEventListener('abort', onAbort)
    return (closing ??= (async () => {
      const [browser, origin] = [ownedBrowser, ownedOrigin]
      if (browser) await disposeBounded('cross-site session browser', () => browser.close())
      if (origin) await disposeBounded('cross-site session origin', () => origin.close())
    })())
  }
  const onAbort = (): void => void close()
  req.signal.addEventListener('abort', onAbort, { once: true })
  try {
    const origin = await acquireUnderSignal(req.signal, {
      acquire: () =>
        openCrossSiteOrigin(
          req.target,
          req.virtualHost,
          req.origin,
          crossSiteCanaryHandler,
          req.signal,
        ),
      adopt: opened => {
        ownedOrigin = opened
      },
      dispose: opened => opened.close(),
    })
    const pin = origin.tls.scheme === 'https:' ? origin.tls.pin : null
    const browser = await adoptCrossSiteChromium(req.signal, pin, launcher, launched => {
      ownedBrowser = launched
    })
    if (browser.kind === 'unavailable') {
      await close()
      return browser
    }
    const context = await acquireUnderSignal(req.signal, {
      acquire: () =>
        newHardenedBrowserContext(
          browser.browser,
          scopedContextOptions(origin.proxy.proxyConfig, 'Kovo/3 cross-site session'),
        ),
      // The context (and its page below) close with the session's browser.
      adopt: () => undefined,
      dispose: opened => opened.close(),
    })
    if (req.seeds.length > 0) await context.addCookies([...req.seeds])
    await context.grantPermissions([LOCAL_NETWORK_ACCESS], { origin: origin.origin })
    forbidRouting(context)
    const page = await acquireUnderSignal(req.signal, {
      acquire: () => context.newPage(),
      adopt: () => undefined,
      dispose: opened => opened.close(),
    })
    forbidRouting(page)
    const browserContextId = randomUUID()
    // No persona custody compares this read's cookie values: the witness hashes them under a key nobody keeps.
    const valueKey = randomBytes(32)
    const bus = await attachCdpWitnessBus(
      await requiredHostCdpSession(context, page),
      browserContextId,
      v => crossSiteCookieHmac(valueKey, v),
      [],
    )
    const witness = await attachCrossSiteCdpWitness(bus, { kind: 'unarmed' })
    req.signal.throwIfAborted()
    await page.goto(`${origin.origin}/`, { waitUntil: 'load' })
    return {
      kind: 'open',
      browserContextId,
      canaryOrigin: origin.origin,
      page,
      witness,
      close,
    }
  } catch (err) {
    await close()
    throw err
  }
}

/**
 * DJ-RCP S2 (CE-16): a persona-seeded cross-site page drives the persona's server session outside every broker hop, so
 * it is a principal lineage channel from open to close (any page action counts as client activity).
 */
export function openCrossSiteChannel(
  grant: Grant,
  persona: string,
): { close(sent: boolean): void } {
  return principalLineage.beginExternalChannel(normalizeRunKey(grant.scopePolicy?.runId), persona)
}
