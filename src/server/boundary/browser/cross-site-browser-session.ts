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
 * - cookies: only the persona's OWN issued cookies for the target are seeded, attributes as recorded (`HttpOnly` kept;
 *   an omitted `SameSite` is seeded as explicit `Lax`; a `Partitioned` cookie stays in the target's own top-level
 *   partition; an invalid `SameSite=None` without `Secure` and a cookie keyed to another site are dropped, never
 *   repaired); credential values never leave this module;
 * - wire facts: the CDP witness (`cross-site-cdp-witness.ts`) records the cookie names Chromium itself attached.
 */
import type { CrossSiteInitiator } from '../../core/ports/browser-witness.ts'
import { requireCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { randomBytes, randomUUID } from 'node:crypto'
import type { LoginUniverse } from '../../broker-session-isolation.ts'
import { assertNever } from '../../run-status.ts'
import { schemefulSite } from '../../public-suffix.ts'
import type { NamedSecret } from '../../redact.ts'
import type { ResolvedPersona } from '../custody/vault-types.ts'
import type { VirtualUpstreamMap } from '../egress/gateway-virtual-upstream.ts'
import { parseCookieHeaderPairs } from '../transport/broker-jar.ts'
import { principalLineage } from '../transport/broker-jar-types.ts'
import { normalizeRunKey } from '../transport/broker-types.ts'
import type { Grant } from '../transport/broker.ts'
import { attachCdpWitnessBus, requiredHostCdpSession } from './browser-witness-cdp.ts'
import { attachCrossSiteCdpWitness, type CrossSiteCdpWitness } from './cross-site-cdp-witness.ts'
import { postMessageCarries } from './cross-site-post-message.ts'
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
  type CrossSiteTargetCustody,
} from './cross-site-proxy.ts'
import { crossSiteCookieHmac } from './browser-witness-wire-ledger.ts'
import {
  buildCrossSitePlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
  newHardenedBrowserContext,
} from './launch.ts'
import type { ChromiumPlaywrightLauncher, PlaywrightBrowser, PlaywrightLivePage } from './launch.ts'
import type { BrowserSeedCookie } from './scoped-browser.ts'
import { assertBrowserTierEnabled } from './scoped-browser-visit-validation.ts'
import { custodyCookieOfRecord } from '../custody/session-snapshot-codec.ts'
import {
  filterCookiesForOrigin,
  pageCookieOf,
  scopedContextOptions,
} from './browser-session-hydration.ts'
import { acquireUnderSignal, disposeBounded } from './browser-resource-custody.ts'

export type { CrossSiteOriginPageSession, CrossSiteSessionCookie }

/** Chromium's Local Network Access permission, granted to the virtual origin ONLY (orthogonal to SOP / CORS). */
const LOCAL_NETWORK_ACCESS = 'local-network-access'
const ROUTE_INSTALLERS = ['route', 'routeFromHAR', 'routeWebSocket'] as const

export type CrossSiteLauncher = ChromiumPlaywrightLauncher<PlaywrightBrowser>['launch']

// ---------------------------------------------------------------------------------------------
// Cookie seeding
// ---------------------------------------------------------------------------------------------

export type CrossSiteCookieDropReason = 'samesite_none_without_secure' | 'partitioned' | 'expired'

/** A Mode 2 seed: unpartitioned, or in the partition Chromium uses while the target itself is the top-level document. */
type CrossSiteSeed = BrowserSeedCookie & {
  /**
   * Playwright's spelling of the CHIPS key's ancestor bit. Always set beside `partitionKey`: Playwright defaults it to
   * `true`, a partition no top-level request to the target ever reads.
   */
  readonly _crHasCrossSiteAncestor?: false
}

export interface CrossSiteCookieSeed {
  readonly seeds: readonly CrossSiteSeed[]
  readonly dropped: readonly { readonly name: string; readonly reason: CrossSiteCookieDropReason }[]
}

/**
 * Strict Mode 2 seeding of the persona's cookies for `target`: domain / path scope only (whether a `Secure` /
 * `SameSite` cookie rides a cross-site request is Chromium's own send-time decision); `HttpOnly` preserved; an omitted
 * `SameSite` becomes explicit `Lax` (Chromium's default, never `None`); an invalid `SameSite=None` without `Secure` is
 * dropped (fail closed).
 *
 * A `Partitioned` (CHIPS) cookie is seeded under the target's OWN top-level site, so Chromium attaches it to a cross-site
 * navigation or form POST that lands on the target, never to a subresource or frame of the cross-site page. One a browser
 * reported keyed to another site, or one without `Secure` (Chromium refuses it), is dropped.
 */
export function crossSiteSeedCookies(
  cookies: readonly BrowserSeedCookie[],
  target: URL,
): CrossSiteCookieSeed {
  const seeds: CrossSiteSeed[] = []
  const site = schemefulSite(target)
  const targetOrigin = requireCanonicalOrigin(target.origin)
  const dropped: { name: string; reason: CrossSiteCookieDropReason }[] = []
  for (const cookie of filterCookiesForOrigin(cookies, `https://${target.host}`)) {
    const { partition } = custodyCookieOfRecord(cookie)
    const foreign = partition.kind === 'keyed' && partition.topLevelSite !== site
    if (foreign || (partition.kind !== 'none' && cookie.secure !== true)) {
      dropped.push({ name: cookie.name, reason: 'partitioned' })
      continue
    }
    if (cookie.sameSite === 'None' && cookie.secure !== true) {
      dropped.push({ name: cookie.name, reason: 'samesite_none_without_secure' })
      continue
    }
    const seed = pageCookieOf(custodyCookieOfRecord(cookie), targetOrigin)
    if (seed === null) dropped.push({ name: cookie.name, reason: 'expired' })
    else if (partition.kind === 'none') seeds.push(seed)
    else seeds.push({ ...seed, partitionKey: site, _crHasCrossSiteAncestor: false })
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

// ---------------------------------------------------------------------------------------------
// Cross-origin credentialed read (CORS witness)
// ---------------------------------------------------------------------------------------------

export interface CrossOriginReadRequest {
  readonly persona: string
  /** Host-minted canary origin (`https://kovo-cors-<hex>.invalid`); its host names the virtual origin. */
  readonly canaryOrigin: string
  /** The attacker document that reads: the canary page, or a sandboxed (opaque-origin, `Origin: null`) frame of it. */
  readonly from: CrossSiteInitiator['kind']
  /** Absolute target URL (the credentialed variant's exact URL). */
  readonly targetUrl: string
  /** Only a bodiless no-preflight read is replayed: the probe never re-sends a mutation. */
  readonly method: 'GET' | 'HEAD'
  /** Which copy of the target answers: the live one, or the ONE lab fork the round proves on. */
  readonly universe: LoginUniverse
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
      /** The document that read the body, as Chromium and the CDP witness named it. */
      readonly initiator: CrossSiteInitiator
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

/** The page-side handle of the sandboxed reader frame, installed by {@link pageOpenOpaqueReader}. */
const OPAQUE_READER = '__kovoOpaqueReader'

/**
 * The sandboxed reader's whole document (host-authored): it announces itself, runs each job its embedder posts through the
 * same credentialed read as the canary page, and posts the result back.
 */
const OPAQUE_READER_DOCUMENT = `<!doctype html><script>
const read = ${pageCrossOriginRead.toString()};
addEventListener('message', async e => {
  if (e.source !== parent) return;
  parent.postMessage({ job: e.data.job, result: await read(e.data.arg) }, '*');
});
parent.postMessage({ job: 'ready' }, '*');
</script>`

/** Runs inside Chromium on the canary page: embed the sandboxed reader and wait until its script runs. */
async function pageOpenOpaqueReader(arg: { handle: string; html: string }): Promise<void> {
  const frame = document.createElement('iframe')
  frame.setAttribute('sandbox', 'allow-scripts')
  frame.setAttribute('allow', 'local-network-access')
  frame.srcdoc = arg.html
  Reflect.set(globalThis, arg.handle, frame)
  await new Promise<void>(resolve => {
    addEventListener('message', function ready(e) {
      if (e.source !== frame.contentWindow || e.data?.job !== 'ready') return
      removeEventListener('message', ready)
      resolve()
    })
    document.body.append(frame)
  })
}

/** Runs inside Chromium on the canary page: hand the reader one job; only that frame's own answer is taken. */
async function pageRunOpaqueReader(arg: {
  handle: string
  job: string
  read: { url: string; method: string }
}): Promise<PageReadResult> {
  const frame: unknown = Reflect.get(globalThis, arg.handle)
  if (!(frame instanceof HTMLIFrameElement) || frame.contentWindow === null)
    throw new Error('cross_site_opaque_reader_missing')
  const reader = frame.contentWindow
  return await new Promise<PageReadResult>(resolve => {
    addEventListener('message', function answer(e) {
      if (e.source !== reader || e.origin !== 'null' || e.data?.job !== arg.job) return
      removeEventListener('message', answer)
      resolve(e.data.result)
    })
    reader.postMessage({ job: arg.job, arg: arg.read }, '*')
  })
}

/** One read by the requested document, and the host's attestation of who that document was. */
type AttestedRead =
  | {
      readonly kind: 'done'
      readonly result: PageReadResult
      readonly initiator: CrossSiteInitiator
    }
  | { readonly kind: 'unattested'; readonly reason: string }

/** Wait for the page's witness to settle: `null` once it has, else why its record is incomplete. An abort rejects. */
async function witnessGapOf(
  session: CrossSiteBrowserSession,
  signal: AbortSignal,
): Promise<string | null> {
  const drained = await session.witness.drain(signal)
  signal.throwIfAborted()
  switch (drained.kind) {
    case 'settled':
      return null
    case 'deadline':
      return `cors_probe_drain_deadline: ${drained.pending.join(', ')}`
    default:
      return assertNever(drained, 'WitnessDrain')
  }
}

async function readFrom(
  session: CrossSiteBrowserSession,
  from: CrossSiteInitiator['kind'],
  read: { url: string; method: string },
  signal: AbortSignal,
): Promise<AttestedRead> {
  const canary = requireCanonicalOrigin(session.canaryOrigin)
  switch (from) {
    case 'canary': {
      const result = await session.page.evaluate(pageCrossOriginRead, read)
      return { kind: 'done', result, initiator: { kind: 'canary', origin: canary } }
    }
    case 'opaque_child': {
      const opened = { handle: OPAQUE_READER, html: OPAQUE_READER_DOCUMENT }
      await session.page.evaluate(pageOpenOpaqueReader, opened)
      // Chromium starts a sandboxed `srcdoc` on its own: only once it is instrumented are its message and request seen.
      const unready = await witnessGapOf(session, signal)
      if (unready !== null) return { kind: 'unattested', reason: unready }
      const job = randomUUID()
      const result = await session.page.evaluate(pageRunOpaqueReader, {
        ...{ handle: OPAQUE_READER, job, read },
      })
      const unsettled = await witnessGapOf(session, signal)
      if (unsettled !== null) return { kind: 'unattested', reason: unsettled }
      // The frame the isolated-world listener saw receive this very job, from the canary page.
      const log = session.witness.messageLog()
      const receivers = log.messages
        .filter(m => m.isTrusted && m.origin === canary && postMessageCarries(m.data, job))
        .map(m => m.receiver)
      const [receiver, ...others] = receivers
      // Only a complete log proves this frame the sole receiver.
      if (
        log.kind !== 'complete' ||
        receiver === undefined ||
        others.length > 0 ||
        receiver.selfOrigin !== 'null'
      )
        return { kind: 'unattested', reason: 'cors_probe_opaque_frame_unattested' }
      const { frameId } = receiver
      const initiator = { kind: 'opaque_child' as const, embedderOrigin: canary, frameId }
      return { kind: 'done', result, initiator }
    }
    default:
      return assertNever(from, 'CrossSiteInitiator')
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
      origin: {
        scheme: crossSiteVirtualScheme(target),
        universe: req.universe,
        extraUpstreams: new Map(),
        wsCookies: { kind: 'unobserved' },
        custody: { kind: 'read_only' },
      },
      signal: req.signal,
    },
    launcher,
  )
  if (session.kind === 'unavailable') return session
  const channel = openCrossSiteChannel(grant, req.persona)
  try {
    req.signal.throwIfAborted()
    const job = { url: target.href, method: req.method }
    const read = await readFrom(session, req.from, job, req.signal)
    if (read.kind === 'unattested') return { kind: 'unavailable', reason: read.reason }
    const { result: r, initiator } = read
    // Fail closed unless the reader's own origin (the `Origin` Chromium sent) is the one it was asked to read from: the
    // requested canary, or the opaque origin of its sandboxed frame.
    const expected = initiator.kind === 'canary' ? canary.origin : 'null'
    if (session.canaryOrigin !== canary.origin || r.origin !== expected)
      return {
        kind: 'unavailable',
        reason: `cors_probe_canary_origin_mismatch: page ran on ${r.origin}, not ${expected}`,
      }
    // The read's CDP events may trail its settled promise: the cookies are read once its request settled.
    const gap = await witnessGapOf(session, req.signal)
    if (gap !== null) return { kind: 'unavailable', reason: gap }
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
      initiator,
    }
  } finally {
    await session.close()
    channel.close(true)
  }
}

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
          {
            scheme,
            universe: req.universe,
            extraUpstreams: req.upstreams,
            wsCookies: { kind: 'sealed', hmac: v => crossSiteCookieHmac(sessionKey, v) },
            custody: req.custody,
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
