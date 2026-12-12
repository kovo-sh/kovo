/**
 * Host-brokered Chromium cross-origin read probe (`layer: boundary`): the ONE real-browser primitive behind the
 * `header_contract` `cors_credentialed_read` browser witness. A hardened, sandboxed Chromium context (Kovo's authoritative
 * launch builder + hardened context, every byte of egress through an `EgressGateway` loopback proxy admitting ONLY the
 * exact target origin) is seeded with the persona's own cookies for the target origin (with their issued `SameSite` /
 * `Secure` attributes, so Chromium itself decides what a cross-site request carries). Navigation to the host-minted canary
 * origin is served a blank page via `context.route`; every route is then removed (`unrouteAll`) BEFORE the page script
 * runs, so the credentialed `fetch` crosses Chromium's real network stack with zero Playwright interception: no
 * route-fulfilled response (Playwright stamps a permissive ACAO on those) and no auto-answered CORS preflight. Chromium's
 * own SOP / CORS enforcement decides whether the canary page can read the body; a blocked read (TypeError / opaque /
 * redirect) is `blocked`, never a read. Credential values never leave this module: the outcome carries the status, the
 * CORS-safelisted `Content-Type` and the body the page script itself read.
 */
import { buildPlaywrightChromiumLaunchOptions, launchPlaywrightChromium } from './launch.ts'
import type { ChromiumPlaywrightLauncher } from './launch.ts'
import { newHardenedBrowserContext } from './launch.ts'
import { filterCookiesForOrigin, toPlaywrightSeedCookie } from './session-seed.ts'
import type { BrowserSeedCookie } from './scoped-browser.ts'
import { createExactOriginLoopbackProxy } from '../egress/exact-origin-proxy.ts'
import { parseCookieHeaderPairs } from '../transport/broker-jar.ts'
import type { ResolvedPersona } from '../custody/vault-types.ts'

/** Structural subset of a Playwright `Route` the probe drives (canary document only). */
interface CorsProbeRoute {
  fulfill(options: { status: number; contentType: string; body: string }): Promise<void>
}
interface CorsProbePage {
  goto(url: string, options?: { waitUntil?: 'load' | 'domcontentloaded' }): Promise<unknown>
  evaluate<T, A>(fn: (arg: A) => T | Promise<T>, arg: A): Promise<T>
}
interface CorsProbeContext {
  addCookies(cookies: BrowserSeedCookie[]): Promise<void>
  grantPermissions(permissions: string[], options: { origin: string }): Promise<void>
  route(url: string, handler: (route: CorsProbeRoute) => Promise<void> | void): Promise<void>
  unrouteAll(options?: { behavior?: 'wait' | 'ignoreErrors' | 'default' }): Promise<void>
  newPage(): Promise<CorsProbePage>
  close(): Promise<void>
}
export interface CorsProbeBrowser {
  newContext(options?: Record<string, unknown>): Promise<CorsProbeContext>
  close(): Promise<void>
}

export interface CorsCrossOriginReadRequest {
  /** Host-minted canary origin (`https://kovo-cors-<hex>.invalid`) the page script runs on. */
  readonly canaryOrigin: string
  /** Absolute target URL (the credentialed variant's exact URL). */
  readonly targetUrl: string
  /** Only a bodiless no-preflight read is replayed: the probe never re-sends a mutation. */
  readonly method: 'GET' | 'HEAD'
  /** The persona's issued cookies (any origin); only those the target origin would receive are seeded. */
  readonly cookies: readonly BrowserSeedCookie[]
  readonly signal: AbortSignal
}

export type CorsCrossOriginReadOutcome =
  | {
      readonly kind: 'read'
      readonly status: number
      /** The CORS-safelisted `Content-Type` the page script read (`''` when absent). */
      readonly contentType: string
      readonly body: string
      /** Cookies seeded for the target origin (names are not secret; values never leave the probe). */
      readonly seededCookies: number
    }
  | { readonly kind: 'blocked'; readonly detail: string; readonly seededCookies: number }
  | { readonly kind: 'unavailable'; readonly reason: string }

export interface CorsReadProbeDeps {
  /** Injectable Playwright launcher (hermetic tests); defaults to the shared `playwright-core` loader. */
  readonly launch?: ChromiumPlaywrightLauncher<CorsProbeBrowser>['launch']
}

const CANARY_PAGE = '<!doctype html><meta charset="utf-8"><title>kovo cors canary</title>'
/** Chromium's Local Network Access permission, granted to the canary origin ONLY (orthogonal to SOP / CORS). */
const LOCAL_NETWORK_ACCESS = 'local-network-access'

type PageReadResult =
  | {
      readonly ok: true
      readonly status: number
      readonly contentType: string
      readonly body: string
    }
  | { readonly ok: false; readonly detail: string }

/** Runs inside Chromium on the canary page: a real credentialed CORS read (never follows a redirect). */
async function pageCrossOriginRead(arg: { url: string; method: string }): Promise<PageReadResult> {
  try {
    const r = await fetch(arg.url, {
      method: arg.method,
      credentials: 'include',
      mode: 'cors',
      redirect: 'error',
      cache: 'no-store',
    })
    if (r.type === 'opaque' || r.type === 'opaqueredirect')
      return { ok: false, detail: `opaque_${r.type}` }
    const body = await r.text()
    return { ok: true, status: r.status, contentType: r.headers.get('content-type') ?? '', body }
  } catch (err) {
    return { ok: false, detail: err instanceof Error ? `${err.name}: ${err.message}` : String(err) }
  }
}

/** Validate the probe target fail-closed: http(s) URLs, canary unrelated (another origin) to the target. */
function probeOrigins(req: CorsCrossOriginReadRequest): { target: URL; canary: URL } | string {
  let target: URL, canary: URL
  try {
    target = new URL(req.targetUrl)
    canary = new URL(req.canaryOrigin)
  } catch {
    return 'cors_probe_url_invalid'
  }
  const http = (u: URL) => u.protocol === 'http:' || u.protocol === 'https:'
  if (!http(target) || !http(canary) || canary.origin !== req.canaryOrigin)
    return 'cors_probe_url_invalid'
  if (canary.origin === target.origin) return 'cors_probe_canary_same_origin'
  if (req.method !== 'GET' && req.method !== 'HEAD') return 'cors_probe_method_not_read'
  return { target, canary }
}

async function launchProbeBrowser(
  deps: CorsReadProbeDeps,
): Promise<CorsProbeBrowser | { readonly reason: string }> {
  try {
    const opts = buildPlaywrightChromiumLaunchOptions()
    return await launchPlaywrightChromium<CorsProbeBrowser>(opts, deps.launch)
  } catch (err) {
    return {
      reason: `browser_launch_unavailable: ${err instanceof Error ? err.message : String(err)}`,
    }
  }
}

/**
 * One real Chromium credentialed cross-origin read from `canaryOrigin`. `unavailable` = no browser runtime (or an invalid
 * request); `blocked` = Chromium refused the read; `read` = the canary page script read the body cross-origin.
 */
export async function runChromiumCrossOriginRead(
  req: CorsCrossOriginReadRequest,
  deps: CorsReadProbeDeps = {},
): Promise<CorsCrossOriginReadOutcome> {
  const origins = probeOrigins(req)
  if (typeof origins === 'string') return { kind: 'unavailable', reason: origins }
  const { target, canary } = origins
  req.signal.throwIfAborted()
  // Domain / path scope only (credentials never reach another host); whether a `Secure` / `SameSite` cookie rides the
  // cross-site read is Chromium's own send-time decision, so the scheme gate is not pre-empted here.
  const seeds = filterCookiesForOrigin(req.cookies, `https://${target.host}`)
    .map(c => toPlaywrightSeedCookie(withChromiumDefaultSameSite(c), target.origin))
    .filter((c): c is BrowserSeedCookie => c !== null)
  const proxy = await createExactOriginLoopbackProxy(target)
  const launched = await launchProbeBrowser(deps)
  if (!('newContext' in launched)) {
    await proxy.close()
    return { kind: 'unavailable', reason: launched.reason }
  }
  const browser = launched
  let closing: Promise<void> | null = null
  const teardown = () => (closing ??= browser.close().finally(() => proxy.close()))
  const onAbort = () => void teardown().catch(() => undefined)
  req.signal.addEventListener('abort', onAbort, { once: true })
  try {
    const context = await newHardenedBrowserContext(browser, {
      ignoreHTTPSErrors: false,
      javaScriptEnabled: true,
      serviceWorkers: 'block',
      proxy: proxy.proxyConfig,
    })
    if (seeds.length > 0) await context.addCookies(seeds)
    await context.grantPermissions([LOCAL_NETWORK_ACCESS], { origin: canary.origin })
    await context.route(`${canary.origin}/**`, route =>
      route.fulfill({ status: 200, contentType: 'text/html; charset=utf-8', body: CANARY_PAGE }),
    )
    const page = await context.newPage()
    await page.goto(`${canary.origin}/`, { waitUntil: 'load' })
    // Zero interception during the read: Chromium's own network stack + CORS check decide (see module doc).
    await context.unrouteAll({ behavior: 'wait' })
    req.signal.throwIfAborted()
    const r = await page.evaluate(pageCrossOriginRead, { url: target.href, method: req.method })
    if (!r.ok) return { kind: 'blocked', detail: r.detail, seededCookies: seeds.length }
    return {
      kind: 'read',
      status: r.status,
      contentType: r.contentType,
      body: r.body,
      seededCookies: seeds.length,
    }
  } finally {
    req.signal.removeEventListener('abort', onAbort)
    await teardown()
  }
}

/** The probe request minus the credential seed (the persona-scoped reader supplies that from custody). */
export type PersonaCorsReadTarget = Omit<CorsCrossOriginReadRequest, 'cookies'>

/**
 * A cookie whose issuer recorded no `SameSite` is seeded as Chromium's own default (`Lax`), never `None`: a cross-site
 * read only carries a cookie whose recorded attributes say a real browser would send it.
 */
function withChromiumDefaultSameSite(cookie: BrowserSeedCookie): BrowserSeedCookie {
  return cookie.sameSite ? cookie : { ...cookie, sameSite: 'Lax' }
}

/**
 * The custody view the persona reader needs: the minted browser session bundle (issued cookie attributes) and, for a
 * static cookie-file persona, the operator `Cookie` credential plus the origins custody attaches it to.
 */
export type CorsPersonaCustody = ReadonlyMap<
  string,
  Pick<ResolvedPersona, 'session' | 'authKind' | 'secret' | 'originAllowlist'>
>
type CorsPersonaCredential = CorsPersonaCustody extends ReadonlyMap<string, infer P> ? P : never

/**
 * The browser cookies `persona` holds for `targetUrl`: its issued session bundle cookies (recorded attributes kept), else,
 * for a static cookie-file persona whose `originAllowlist` admits the target origin (the broker's own gate), its
 * operator `Cookie` pairs as host-only cookies on the target host. A `Cookie` header records no attributes, so no
 * `SameSite` / `Secure` is invented ({@link withChromiumDefaultSameSite} seeds Chromium's `Lax` default).
 */
function corsSeedCookiesOf(
  persona: CorsPersonaCredential | undefined,
  targetUrl: string,
): readonly BrowserSeedCookie[] {
  if (!persona) return []
  const issued = persona.session?.bundle?.cookies ?? []
  if (issued.length > 0 || persona.authKind !== 'cookie') return issued
  let target: URL
  try {
    target = new URL(targetUrl)
  } catch {
    return []
  }
  if (!persona.originAllowlist.includes(target.origin)) return []
  return [...parseCookieHeaderPairs(persona.secret)].map(([name, value]) => ({
    name,
    value,
    domain: target.hostname,
    path: '/',
  }))
}

/**
 * Persona-scoped reader over the run's credential custody: seeds ONLY `persona`'s own cookies (issued session bundle or
 * static `Cookie` credential, domain-scoped to the target by {@link runChromiumCrossOriginRead}). A persona with no
 * browser cookie for the target has nothing a browser would replay cross-origin: `unavailable`, Chromium never launches.
 */
export function createPersonaCorsReader(
  personas: CorsPersonaCustody,
  deps: CorsReadProbeDeps = {},
): (persona: string, target: PersonaCorsReadTarget) => Promise<CorsCrossOriginReadOutcome> {
  return async (persona, target) => {
    const cookies = corsSeedCookiesOf(personas.get(persona), target.targetUrl)
    if (cookies.length === 0)
      return { kind: 'unavailable', reason: 'cors_probe_persona_no_browser_cookies' }
    return runChromiumCrossOriginRead({ ...target, cookies }, deps)
  }
}
