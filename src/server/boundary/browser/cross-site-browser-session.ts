/**
 * Mode 2 cross-site browser session (`layer: boundary`): the ONE real-Chromium primitive for cross-site witnesses (the
 * `header_contract` CORS credentialed read and the cross-origin WebSocket handshake). A sandboxed Chromium, launched with
 * the session's ephemeral CA SPKI pin (`cross-site-proxy.ts`), opens a REAL network document on a host-owned virtual
 * origin (`kovo-xs-<hex>.invalid`, or the round's minted canary host) served through the loopback proxy, so the page is a
 * genuine cross-site context and Chromium's own SOP / CORS / SameSite / cookie policy decides every exchange:
 *
 * - zero interception: no Playwright route ever exists (`page.route()` / `context.route()` throw
 *   `cross_site_page_route_forbidden`), so no fulfilled response and no auto-answered preflight can forge a read;
 * - egress: an exact-origin loopback proxy admitting ONLY the target origin plus the virtual upstream;
 * - TLS: contexts keep `ignoreHTTPSErrors: false`; only the session CA's key is trusted, and only for the virtual host;
 * - cookies: only the persona's OWN issued cookies for the target are seeded, attributes as recorded (`HttpOnly` kept;
 *   an omitted `SameSite` is seeded as explicit `Lax`; an invalid `SameSite=None` without `Secure` and any `Partitioned`
 *   cookie are dropped, never repaired); credential values never leave this module;
 * - wire facts: the CDP witness (`cross-site-cdp-witness.ts`) records the cookie names Chromium itself attached.
 */
import { randomBytes, randomUUID } from 'node:crypto'
import type { NamedSecret } from '../../redact.ts'
import type { ResolvedPersona } from '../custody/vault-types.ts'
import type { VirtualUpstreamMap } from '../egress/gateway-virtual-upstream.ts'
import { parseCookieHeaderPairs } from '../transport/broker-jar.ts'
import { principalLineage } from '../transport/broker-jar-types.ts'
import { normalizeRunKey } from '../transport/broker-types.ts'
import type { Grant } from '../transport/broker.ts'
import { attachCrossSiteCdpWitness } from './cross-site-cdp-witness.ts'
import type { CrossSiteCdpWitness } from './cross-site-cdp-witness.ts'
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
import {
  crossSiteCanaryHandler,
  crossSiteVirtualScheme,
  mintCrossSiteVirtualHost,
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
import { scopedContextOptions } from './scoped-browser-isolated-visit.ts'
import { assertBrowserTierEnabled } from './scoped-browser-visit-validation.ts'
import { filterCookiesForOrigin, toPlaywrightSeedCookie } from './session-seed.ts'
import { acquireUnderSignal, disposeBounded } from './browser-resource-custody.ts'

export type { CrossSiteOriginPageSession, CrossSiteSessionCookie }

// kovo-cap: physical:BROWSER_CSWSH_WITNESS_FRAMES — per-probe received-frame digests (surplus counted, never kept).
export const CSWSH_WITNESS_MAX_FRAMES = 256
/** Chromium's Local Network Access permission, granted to the virtual origin ONLY (orthogonal to SOP / CORS). */
const LOCAL_NETWORK_ACCESS = 'local-network-access'
const ROUTE_INSTALLERS = ['route', 'routeFromHAR', 'routeWebSocket'] as const

export type CrossSiteLauncher = ChromiumPlaywrightLauncher<PlaywrightBrowser>['launch']

// ---------------------------------------------------------------------------------------------
// Cookie seeding
// ---------------------------------------------------------------------------------------------

export type CrossSiteCookieDropReason = 'samesite_none_without_secure' | 'partitioned' | 'expired'

export interface CrossSiteCookieSeed {
  readonly seeds: readonly BrowserSeedCookie[]
  readonly dropped: readonly { readonly name: string; readonly reason: CrossSiteCookieDropReason }[]
}

/**
 * Strict Mode 2 seeding of the persona's cookies for `target`: domain / path scope only (whether a `Secure` /
 * `SameSite` cookie rides a cross-site request is Chromium's own send-time decision); `HttpOnly` preserved; an omitted
 * `SameSite` becomes explicit `Lax` (Chromium's default, never `None`); an invalid `SameSite=None` without `Secure` and
 * a `Partitioned` (CHIPS) cookie, keyed to a top-level site the host never recorded, are dropped (fail closed).
 */
export function crossSiteSeedCookies(
  cookies: readonly BrowserSeedCookie[],
  target: URL,
): CrossSiteCookieSeed {
  const seeds: BrowserSeedCookie[] = []
  const dropped: { name: string; reason: CrossSiteCookieDropReason }[] = []
  for (const cookie of filterCookiesForOrigin(cookies, `https://${target.host}`)) {
    if (cookie.partitioned === true) {
      dropped.push({ name: cookie.name, reason: 'partitioned' })
      continue
    }
    if (cookie.sameSite === 'None' && cookie.secure !== true) {
      dropped.push({ name: cookie.name, reason: 'samesite_none_without_secure' })
      continue
    }
    const seed = toPlaywrightSeedCookie(
      { ...cookie, sameSite: cookie.sameSite ?? 'Lax' },
      target.origin,
    )
    if (seed === null) dropped.push({ name: cookie.name, reason: 'expired' })
    else seeds.push(seed)
  }
  return { seeds, dropped }
}

type PersonaCredential = Pick<
  ResolvedPersona,
  'session' | 'authKind' | 'secret' | 'originAllowlist'
>

/**
 * The browser cookies `persona` holds for `target`: its issued session-bundle cookies (recorded attributes kept), else,
 * for a static cookie-file persona whose `originAllowlist` admits the target origin (the broker's own gate), its
 * operator `Cookie` pairs as host-only cookies on the target host (no attribute is invented).
 */
export function personaCrossSiteCookies(
  persona: PersonaCredential | undefined,
  target: URL,
): readonly BrowserSeedCookie[] {
  if (!persona) return []
  const issued = persona.session?.bundle?.cookies ?? []
  if (issued.length > 0 || persona.authKind !== 'cookie') return issued
  if (!persona.originAllowlist.includes(target.origin)) return []
  return [...parseCookieHeaderPairs(persona.secret)].map(([name, value]) => ({
    name,
    value,
    domain: target.hostname,
    path: '/',
  }))
}

// ---------------------------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------------------------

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
function forbidRouting(target: object): void {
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
  | { readonly kind: 'launched'; readonly browser: PlaywrightBrowser }
  | { readonly kind: 'unavailable'; readonly reason: string }

/**
 * Launch one isolated Mode 2 Chromium under `signal`, adopted into the owner's teardown the instant it arrives. A launch
 * failure is `unavailable`; an abort rejects with its reason (a browser that arrives after it is disposed).
 */
async function adoptCrossSiteChromium(
  signal: AbortSignal,
  pin: Parameters<typeof buildCrossSitePlaywrightChromiumLaunchOptions>[0],
  launcher: CrossSiteLauncher | undefined,
  adopt: (browser: PlaywrightBrowser) => void,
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
  let ownedBrowser: PlaywrightBrowser | null = null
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
    const witness = await attachCrossSiteCdpWitness(context, page)
    req.signal.throwIfAborted()
    await page.goto(`${origin.origin}/`, { waitUntil: 'load' })
    return {
      kind: 'open',
      browserContextId: randomUUID(),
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

// ---------------------------------------------------------------------------------------------
// Cross-origin credentialed read (CORS witness)
// ---------------------------------------------------------------------------------------------

export interface CrossOriginReadRequest {
  readonly persona: string
  /** Host-minted canary origin (`https://kovo-cors-<hex>.invalid`); its host names the virtual origin. */
  readonly canaryOrigin: string
  /** Absolute target URL (the credentialed variant's exact URL). */
  readonly targetUrl: string
  /** Only a bodiless no-preflight read is replayed: the probe never re-sends a mutation. */
  readonly method: 'GET' | 'HEAD'
  readonly signal: AbortSignal
}

/** The read request minus the persona (the persona-scoped port supplies it). */
export type PersonaCorsReadTarget = Omit<CrossOriginReadRequest, 'persona'>

export type CorsCrossOriginReadOutcome =
  | {
      readonly kind: 'read'
      readonly status: number
      /** The CORS-safelisted `Content-Type` the page script read (`''` when absent). */
      readonly contentType: string
      readonly body: string
      readonly seededCookies: number
      /** Cookies Chromium itself attached to the read (CDP ExtraInfo); `null` = not observed. */
      readonly attachedCookies: number | null
    }
  | {
      readonly kind: 'blocked'
      readonly detail: string
      readonly seededCookies: number
      readonly attachedCookies: number | null
    }
  | { readonly kind: 'unavailable'; readonly reason: string }

type PageReadResult =
  | {
      readonly ok: true
      /** The origin Chromium ran the read from (`self.origin`), i.e. the `Origin` it sent. */
      readonly origin: string
      readonly status: number
      readonly contentType: string
      readonly body: string
    }
  | { readonly ok: false; readonly origin: string; readonly detail: string }

/** Runs inside Chromium on the cross-site page: a real credentialed CORS read (never follows a redirect). */
async function pageCrossOriginRead(arg: { url: string; method: string }): Promise<PageReadResult> {
  const origin = self.origin
  try {
    const r = await fetch(arg.url, {
      method: arg.method,
      credentials: 'include',
      mode: 'cors',
      redirect: 'error',
      cache: 'no-store',
    })
    if (r.type === 'opaque' || r.type === 'opaqueredirect')
      return { ok: false, origin, detail: `opaque_${r.type}` }
    const body = await r.text()
    const contentType = r.headers.get('content-type') ?? ''
    return { ok: true, origin, status: r.status, contentType, body }
  } catch (err) {
    const detail = err instanceof Error ? `${err.name}: ${err.message}` : String(err)
    return { ok: false, origin, detail }
  }
}

/** `unavailable` reason when strict seeding left nothing (cookie names are not secret; values never leave). */
function nothingSeedable(prefix: string, dropped: CrossSiteCookieSeed['dropped']): string {
  return dropped.length === 0
    ? prefix
    : `${prefix}: ${dropped.map(d => `${d.name}(${d.reason})`).join(', ')}`
}

/** Distinct cookie names Chromium attached to requests for `url` (`null` when no ExtraInfo was observed). */
function attachedCookiesFor(witness: CrossSiteCdpWitness, url: string): number | null {
  const seen = witness.requests().filter(r => r.url === url && r.extraInfoSeen)
  return seen.length === 0 ? null : new Set(seen.flatMap(r => r.attachedCookieNames)).size
}

function readOrigins(req: CrossOriginReadRequest): { target: URL; canary: URL } | string {
  if (!URL.canParse(req.targetUrl) || !URL.canParse(req.canaryOrigin))
    return 'cors_probe_url_invalid'
  const target = new URL(req.targetUrl)
  const canary = new URL(req.canaryOrigin)
  const http = (u: URL) => u.protocol === 'http:' || u.protocol === 'https:'
  if (!http(target) || !http(canary) || canary.origin !== req.canaryOrigin)
    return 'cors_probe_url_invalid'
  if (canary.hostname === target.hostname) return 'cors_probe_canary_same_origin'
  // The page runs on `crossSiteVirtualScheme(target)`: a canary of another scheme is an origin Chromium never uses.
  if (canary.protocol !== crossSiteVirtualScheme(target)) return 'cors_probe_canary_scheme_mismatch'
  if (req.method !== 'GET' && req.method !== 'HEAD') return 'cors_probe_method_not_read'
  return { target, canary }
}

/**
 * DJ-RCP S2 (CE-16): a persona-seeded cross-site page drives the persona's server session outside every broker hop, so
 * it is a principal lineage channel from open to close (any page action counts as client activity).
 */
function openCrossSiteChannel(grant: Grant, persona: string): { close(sent: boolean): void } {
  return principalLineage.beginExternalChannel(normalizeRunKey(grant.scopePolicy?.runId), persona)
}

/**
 * One real Chromium credentialed cross-origin read of `targetUrl` from the cross-site page, seeded with ONLY `persona`'s
 * own cookies. `unavailable` = no browser runtime, an invalid / out-of-grant request, or nothing seedable; `blocked` =
 * Chromium refused the read; `read` = the cross-site page script read the body. Tier 0 throws (scoped-browser parity).
 */
export async function runCrossSiteRead(
  req: CrossOriginReadRequest,
  grant: Grant,
  launcher?: CrossSiteLauncher,
): Promise<CorsCrossOriginReadOutcome> {
  assertBrowserTierEnabled(grant)
  const origins = readOrigins(req)
  if (typeof origins === 'string') return { kind: 'unavailable', reason: origins }
  const { target, canary } = origins
  if (!grant.canRead(target.origin)) {
    grant.audit('denied', target.origin)
    return { kind: 'unavailable', reason: 'cors_probe_target_out_of_grant' }
  }
  const cookies = personaCrossSiteCookies(grant.personas?.get(req.persona), target)
  if (cookies.length === 0)
    return { kind: 'unavailable', reason: 'cors_probe_persona_no_browser_cookies' }
  const { seeds, dropped } = crossSiteSeedCookies(cookies, target)
  if (seeds.length === 0)
    return {
      kind: 'unavailable',
      reason: nothingSeedable('cross_site_no_seedable_cookies', dropped),
    }
  const session = await openCrossSiteBrowserSession(
    {
      target,
      virtualHost: canary.hostname,
      seeds,
      origin: { scheme: crossSiteVirtualScheme(target), extraUpstreams: new Map() },
      signal: req.signal,
    },
    launcher,
  )
  if (session.kind === 'unavailable') return session
  const channel = openCrossSiteChannel(grant, req.persona)
  try {
    req.signal.throwIfAborted()
    const r = await session.page.evaluate(pageCrossOriginRead, {
      url: target.href,
      method: req.method,
    })
    // Fail closed unless the observed page origin (the `Origin` Chromium sent) IS the requested canary.
    if (session.canaryOrigin !== canary.origin || r.origin !== canary.origin)
      return {
        kind: 'unavailable',
        reason: `cors_probe_canary_origin_mismatch: page ran on ${r.origin}, not ${canary.origin}`,
      }
    const attachedCookies = attachedCookiesFor(session.witness, target.href)
    if (!r.ok)
      return { kind: 'blocked', detail: r.detail, seededCookies: seeds.length, attachedCookies }
    return {
      kind: 'read',
      status: r.status,
      contentType: r.contentType,
      body: r.body,
      seededCookies: seeds.length,
      attachedCookies,
    }
  } finally {
    await session.close()
    channel.close(true)
  }
}

// ---------------------------------------------------------------------------------------------
// Cross-origin WebSocket (CSWSH) witness
// ---------------------------------------------------------------------------------------------

interface PageWsObservation {
  readonly connected: boolean
  readonly closeCode: number | null
  readonly blockedByBrowser: boolean
  readonly digests: string[]
  readonly omitted: number
}

/** Runs inside Chromium on the cross-site page: one real cross-origin socket, frames digested in-page. */
async function pageCrossOriginWs(arg: {
  url: string
  observeMs: number
  maxFrames: number
}): Promise<PageWsObservation> {
  let ws: WebSocket
  try {
    ws = new WebSocket(arg.url)
  } catch {
    return { connected: false, closeCode: null, blockedByBrowser: true, digests: [], omitted: 0 }
  }
  ws.binaryType = 'arraybuffer'
  const hex = (buf: ArrayBuffer) =>
    Array.from(new Uint8Array(buf), b => b.toString(16).padStart(2, '0')).join('')
  const digests: Array<Promise<string>> = []
  let omitted = 0
  let connected = false
  const closeCode = await new Promise<number>(resolve => {
    const timer = setTimeout(() => ws.close(1000), arg.observeMs)
    ws.onopen = () => {
      connected = true
    }
    ws.onmessage = (ev: MessageEvent<string | ArrayBuffer>) => {
      if (digests.length >= arg.maxFrames) return void (omitted += 1)
      const bytes =
        typeof ev.data === 'string' ? new TextEncoder().encode(ev.data) : new Uint8Array(ev.data)
      digests.push(crypto.subtle.digest('SHA-256', bytes).then(hex))
    }
    ws.onclose = ev => {
      clearTimeout(timer)
      resolve(ev.code)
    }
  })
  return {
    connected,
    closeCode,
    blockedByBrowser: false,
    digests: await Promise.all(digests),
    omitted,
  }
}

/** Host-side cross-origin WebSocket (CSWSH) probe: the target socket and the persona whose issued cookies Chromium holds. */
export interface CrossOriginWsProbeRequest {
  readonly targetWsUrl: string
  readonly persona: string
  /** Operator wall-clock window (ms) the page keeps the socket before closing it (a pending handshake fails then). */
  readonly observeMs: number
}

/** Chromium's own outcome of `new WebSocket(target)` run on a host-owned cross-site origin (never a forged cookie). */
export type BrowserCrossOriginWsWitness =
  | {
      readonly kind: 'observed'
      readonly browserContextId: string
      readonly canaryOrigin: string
      readonly connected: boolean
      /** SHA-256 (hex) of each received frame's bytes in arrival order; payloads never leave the page. */
      readonly receivedFrameDigests: readonly string[]
      /** Frames past the registered digest ceiling (counted, never digested). */
      readonly frameDigestsOmitted: number
      readonly closeCode: number | null
      /** Chromium refused the socket itself (constructor threw): no handshake ever left the browser. */
      readonly blockedByBrowser: boolean
      readonly seededCookies: number
    }
  | { readonly kind: 'unavailable'; readonly reason: string }

/** `ws:` / `wss:` target and the http(s) origin its handshake (and cookie scope) belongs to; a string = refusal. */
function wsProbeTarget(raw: string): { readonly url: URL; readonly httpOrigin: URL } | string {
  if (!URL.canParse(raw)) return 'cswsh_probe_url_invalid'
  const url = new URL(raw)
  if (url.protocol !== 'ws:' && url.protocol !== 'wss:') return 'cswsh_probe_url_not_websocket'
  return {
    url,
    httpOrigin: new URL(`${url.protocol === 'wss:' ? 'https:' : 'http:'}//${url.host}`),
  }
}

/** One Mode 2 CSWSH witness: the persona's own cookies seeded, the socket opened from a fresh virtual cross-site page. */
export async function runCrossSiteWsProbe(
  req: CrossOriginWsProbeRequest,
  grant: Grant,
  signal: AbortSignal,
  launcher?: CrossSiteLauncher,
): Promise<BrowserCrossOriginWsWitness> {
  assertBrowserTierEnabled(grant)
  const target = wsProbeTarget(req.targetWsUrl)
  if (typeof target === 'string') return { kind: 'unavailable', reason: target }
  if (!Number.isFinite(req.observeMs) || req.observeMs <= 0)
    return { kind: 'unavailable', reason: 'cswsh_probe_observe_window_invalid' }
  if (!grant.canRead(target.httpOrigin.origin)) {
    grant.audit('denied', target.httpOrigin.origin)
    return { kind: 'unavailable', reason: 'cswsh_probe_target_out_of_grant' }
  }
  const cookies = personaCrossSiteCookies(grant.personas?.get(req.persona), target.httpOrigin)
  const { seeds, dropped } = crossSiteSeedCookies(cookies, target.httpOrigin)
  if (seeds.length === 0)
    return {
      kind: 'unavailable',
      reason: nothingSeedable('cswsh_probe_persona_no_browser_cookies', dropped),
    }
  const session = await openCrossSiteBrowserSession(
    {
      target: target.httpOrigin,
      virtualHost: mintCrossSiteVirtualHost(),
      seeds,
      origin: { scheme: crossSiteVirtualScheme(target.httpOrigin), extraUpstreams: new Map() },
      signal,
    },
    launcher,
  )
  if (session.kind === 'unavailable') return session
  const channel = openCrossSiteChannel(grant, req.persona)
  try {
    signal.throwIfAborted()
    const seen = await session.page.evaluate(pageCrossOriginWs, {
      url: target.url.href,
      observeMs: req.observeMs,
      maxFrames: CSWSH_WITNESS_MAX_FRAMES,
    })
    if (seen.omitted > 0) {
      process.emitWarning(
        `CSWSH witness kept ${seen.digests.length} frame digests, ${seen.omitted} omitted`,
        {
          code: 'KOVO_BROWSER_CSWSH_FRAMES_TRUNCATED',
        },
      )
    }
    return {
      kind: 'observed',
      browserContextId: session.browserContextId,
      canaryOrigin: session.canaryOrigin,
      connected: seen.connected,
      receivedFrameDigests: seen.digests,
      frameDigestsOmitted: seen.omitted,
      closeCode: seen.closeCode,
      blockedByBrowser: seen.blockedByBrowser,
      seededCookies: seeds.length,
    }
  } finally {
    await session.close()
    channel.close(true)
  }
}

// ---------------------------------------------------------------------------------------------
// Script-drivable Mode 2 cross-site origin (`kovo.crossSite(routes?)`)
// ---------------------------------------------------------------------------------------------

export interface CrossSiteLiveOriginRequest {
  readonly targetOrigin: string
  /** Extra loopback virtual upstreams the run's browser reaches (lab aliases); empty when none. */
  readonly upstreams: VirtualUpstreamMap
  readonly signal: AbortSignal
}

export interface CrossSiteLiveOrigin {
  readonly kind: 'open'
  readonly origin: string
  readonly targetOrigin: string
  setRoutes(routes: ReadonlyMap<string, CrossSiteServedRoute>): void
  requests(): readonly CrossSiteCapturedRequest[]
  onRequest(listener: (req: CrossSiteCapturedRequest) => void): () => void
  newPage(persona: string | null, signal: AbortSignal): Promise<CrossSiteOriginPageSession>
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
  registeredSecrets: () => readonly NamedSecret[],
  launcher?: CrossSiteLauncher,
): Promise<CrossSiteLiveOriginOutcome> {
  assertBrowserTierEnabled(grant)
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
  let ownedBrowser: PlaywrightBrowser | null = null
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
  let browser: PlaywrightBrowser
  try {
    server = await acquireUnderSignal(req.signal, {
      acquire: () =>
        openCrossSiteOriginServer(
          target,
          mintCrossSiteVirtualHost(),
          { scheme, extraUpstreams: req.upstreams },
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
  ): Promise<CrossSiteOriginPageSession> => {
    if (closed) throw new Error('cross_site_origin_closed')
    const resolved = persona === null ? undefined : grant.personas?.get(persona)
    // A persona page is labelled authenticated downstream: a persona the grant does not custody, or one whose cookies
    // strict seeding dropped entirely, is a known custody gap that fails closed here (never a cookie-less "persona").
    if (persona !== null && resolved === undefined)
      throw new Error(`cross_site_persona_not_in_grant: "${persona}"`)
    const { seeds, dropped } =
      persona === null
        ? { seeds: [] as readonly BrowserSeedCookie[], dropped: [] }
        : crossSiteSeedCookies(personaCrossSiteCookies(resolved, target), target)
    if (persona !== null && seeds.length === 0)
      throw new Error(nothingSeedable('cross_site_no_seedable_cookies', dropped))
    const sessionCookies =
      persona === null
        ? []
        : attestedCrossSiteCookies(resolved?.session?.bundle?.cookies ?? [], sessionKey)
    const channel = persona === null ? null : openCrossSiteChannel(grant, persona)
    const session = await openCrossSiteOriginPage({
      ...{ browser, server, grant, persona, seeds, sessionCookies, sessionKey },
      ...{ originSignal: req.signal, pageSignal, forbidRouting, registeredSecrets },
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
