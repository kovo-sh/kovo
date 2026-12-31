/**
 * The ONE setup and teardown of every auth browser (`layer: boundary`): interactive capture, headless refresh and form
 * login. Hosts are resolved once and pinned before Chromium starts, and the loopback proxy dials those pins; the guards
 * are on the context before its page exists; teardown is page, context, guard, browser, then proxy.
 */
import { whenCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { FirestoreListening } from '../egress/lab-firestore-listening.ts'
import { LISTENS_NOWHERE } from '../egress/lab-firestore-service.ts'
import type { EndSignInWrites, SignInEnd } from './sign-in-marks.ts'
import type { SignInTimers } from './sign-in-page-activity.ts'
import { SignInPageActivity } from './sign-in-page-activity.ts'
import { BROWSER_REFRESH_BUDGET } from '../../core/budgets/run-safety-budgets-auth.ts'
import { normalizeHostname } from '../../public-suffix.ts'
import {
  buildPlaywrightChromiumLaunchOptions,
  installBrowserContextEgressGuards,
  launchPlaywrightChromium,
  newHardenedBrowserContext,
} from '../browser/launch.ts'
import { defaultResolveHost, isLoopbackLiteral } from '../egress/gateway.ts'
import type { EgressLoopbackProxy } from '../egress/gateway.ts'
import { defaultEgressBoundary } from '../egress/spi.ts'
import type {
  AuthBrowserContext,
  AuthBrowserDriver,
  AuthBrowserPage,
} from './auth-browser-driver.ts'
import {
  authWsRelayOf,
  createAuthLoopbackProxy,
  type AuthContainment,
  type AuthPolicyCell,
} from './auth-loopback-proxy.ts'
import { isCredentialAddressAdmitted, isLabCredentialOrigin } from './auth-origin-policy.ts'
import type { AuthOriginPolicy } from './auth-origin-policy.ts'
import type { AuthWireObserver } from './auth-wire-observer.ts'
import type { BrowserSessionChromiumLaunchOptions } from './browser-session-auth-types.ts'
import { createOrderedRefreshTeardown, throwIfRefreshAborted } from './refresh-abort.ts'
import { reportCustodyFailure } from '../browser/browser-custody-failure.ts'

export type ResolveHost = (hostname: string) => Promise<string[]>
/** Hostname to the validated addresses it resolved to before the browser started. */
export type PinnedHosts = ReadonlyMap<string, readonly string[]>

/**
 * Resolve `policy`'s hosts and `extraHosts` once, keeping only hosts whose every address the policy admits: loopback only
 * for an exact loopback literal, loopback or private only for a lab credential origin.
 */
async function resolvePinnedHosts(
  resolveHost: ResolveHost,
  policy: AuthOriginPolicy,
  extraHosts: readonly string[],
): Promise<PinnedHosts> {
  const isLabOrigin = whenCanonicalOrigin(origin => isLabCredentialOrigin(policy, origin))
  const loopbackHosts = new Set<string>()
  const labHosts = new Set<string>()
  const hosts = new Set(extraHosts.map(normalizeHostname))
  for (const origin of [...policy.personaOrigins, ...policy.idpOrigins]) {
    if (!URL.canParse(origin)) continue
    const host = normalizeHostname(new URL(origin).hostname)
    hosts.add(host)
    if (!policy.personaOrigins.has(origin)) continue
    if (isLoopbackLiteral(host)) loopbackHosts.add(host)
    if (isLabOrigin(origin)) labHosts.add(host)
  }
  hosts.delete('')
  const pins = new Map<string, readonly string[]>()
  await Promise.all(
    [...hosts].map(async host => {
      // An unresolvable host gets no pin; the proxy resolves and judges it again if the page ever asks for it.
      const addresses = (await resolveHost(host).catch(reportCustodyFailure('host_resolve'))) ?? []
      const grant = { exactAllowlisted: loopbackHosts.has(host), labOrigin: labHosts.has(host) }
      // Fail closed on any mixed or rebound private/metadata/loopback resolution.
      if (addresses.length && addresses.every(a => isCredentialAddressAdmitted(a, grant)))
        pins.set(host, [...addresses])
    }),
  )
  return pins
}

/** The proxy's resolver: a pinned host keeps its pins, and any other host keeps its first answer for this browser. */
export function pinnedHostResolver(pins: PinnedHosts, resolveHost: ResolveHost): ResolveHost {
  const held = new Map(pins)
  return async hostname => {
    const host = normalizeHostname(hostname)
    const pinned = held.get(host)
    if (pinned) return [...pinned]
    const addresses = await resolveHost(hostname)
    // A concurrent lookup may have answered first: that answer stands.
    if (addresses.length > 0 && !held.has(host)) held.set(host, addresses)
    return [...(held.get(host) ?? addresses)]
  }
}

/** What a profile installs on its context beyond the hardened options: both run around the page's life. */
export interface AuthContextGuard {
  readonly attachPage: (page: AuthBrowserPage) => Promise<void>
  readonly dispose: () => Promise<void>
}

/** How a profile opens its proxy and browser, and guards its context. */
export interface AuthBrowserPorts {
  readonly openProxy: (pins: PinnedHosts) => Promise<EgressLoopbackProxy>
  /** What its pages listen to at the lab's Firestore. */
  readonly listening: FirestoreListening
  readonly launch: (pins: PinnedHosts) => Promise<AuthBrowserDriver>
  readonly guard: (context: AuthBrowserContext, pins: PinnedHosts) => Promise<AuthContextGuard>
  /** Marks a time in which its pages may write to `origins`, until the returned (idempotent) call (`sign-in-marks.ts`). */
  readonly beginWrites: (origins: Iterable<string>) => EndSignInWrites
}

export interface AuthBrowserSessionRequest extends AuthBrowserPorts {
  readonly policy: AuthOriginPolicy
  readonly resolveHost: ResolveHost
  /** Hosts to pin beside the policy's own origins. */
  readonly extraHosts: readonly string[]
  readonly contextOptions: Readonly<Record<string, unknown>>
  readonly observer: Pick<AuthWireObserver, 'attach'>
  readonly timers: SignInTimers
  /** Aborting closes Chromium at once, which ends a navigation under way; the proxy goes last, in `close`. */
  readonly signal: AbortSignal | undefined
}

export interface AuthBrowserSession {
  readonly context: AuthBrowserContext
  readonly page: AuthBrowserPage
  readonly activity: SignInPageActivity
  /** Its pages may write to the account's origins again. They may from the start; `close` ends that too. Idempotent. */
  readonly beginWrites: () => void
  /** The app has answered every write of its pages, and they write nothing more while they stay open. Idempotent. */
  readonly endWrites: () => void
  /** Idempotent. */
  readonly close: () => Promise<void>
}

export async function openAuthBrowserSession(
  request: AuthBrowserSessionRequest,
): Promise<AuthBrowserSession> {
  const { policy, signal } = request
  let proxy: EgressLoopbackProxy | undefined
  let browser: AuthBrowserDriver | undefined
  let context: AuthBrowserContext | undefined
  let page: AuthBrowserPage | undefined
  let guard: { close(): Promise<void> } | undefined
  const teardown = createOrderedRefreshTeardown(() => ({
    chromium: [page, context, guard, browser],
    proxy,
  }))
  const onAbort = (): void => void teardown.close({ includeProxy: false })
  signal?.addEventListener('abort', onAbort, { once: true })
  let marked: EndSignInWrites | null = null
  const beginWrites = (): void => void (marked ??= request.beginWrites(policy.personaOrigins))
  const endMark = (end: SignInEnd): void => {
    marked?.(end)
    marked = null
  }
  const close = async (): Promise<void> => {
    signal?.removeEventListener('abort', onAbort)
    try {
      await teardown.close({ includeProxy: true })
    } finally {
      // Nobody waited for an answer: a write that the close cut off may still take effect.
      endMark('unknown')
    }
  }
  const endWrites = (): void => endMark('answered')
  try {
    const pins = await resolvePinnedHosts(request.resolveHost, policy, request.extraHosts)
    throwIfRefreshAborted(signal, 'while resolving hosts')
    proxy = await request.openProxy(pins)
    throwIfRefreshAborted(signal, 'during proxy setup')
    browser = await request.launch(pins)
    throwIfRefreshAborted(signal, 'during browser launch')
    context = await newHardenedBrowserContext(browser, {
      ...request.contextOptions,
      ignoreHTTPSErrors: false,
      javaScriptEnabled: true,
      bypassCSP: false,
      serviceWorkers: 'block',
      proxy: proxy.proxyConfig,
    })
    throwIfRefreshAborted(signal, 'during context setup')
    const activity = new SignInPageActivity(request.timers, request.listening)
    activity.attach(context)
    const installed = await request.guard(context, pins)
    guard = { close: installed.dispose }
    beginWrites()
    page = await context.newPage()
    throwIfRefreshAborted(signal, 'during page setup')
    await installed.attachPage(page)
    activity.attachPage(page)
    if (context.newCDPSession) await activity.followSession(await context.newCDPSession(page))
    request.observer.attach(page)
    return { context, page, activity, beginWrites, endWrites, close }
  } catch (err) {
    await close()
    throw err
  }
}

const NO_PAGE_GUARD: AuthContextGuard = Object.freeze({
  attachPage: async () => undefined,
  dispose: async () => undefined,
})

/**
 * Judge every request of an unattended browser as it leaves Chromium. Playwright routes only the first URL of a redirect
 * chain, and over HTTPS the proxy sees a tunnel, so a followed hop is told here alone: one CDP `Fetch` session on the
 * browser target pauses it, and it leaves only when `allow` admits its own method and URL. A driver without CDP cannot
 * show its hops, so it opens no page.
 */
async function guardEveryHop(
  context: AuthBrowserContext,
  allow: (url: URL, method: string) => boolean,
): Promise<AuthContextGuard> {
  const browser = context.browser?.() ?? null
  if (browser === null)
    throw new Error('Refusing an unattended browser session whose redirect hops cannot be judged.')
  const session = await browser.newBrowserCDPSession()
  const answer = async (requestId: string, method: string, rawUrl: string): Promise<void> => {
    const url = URL.parse(rawUrl)
    // Any other scheme (`about:`, `blob:`) reaches no origin; the context's own route has judged it.
    const local = url !== null && url.protocol !== 'https:' && url.protocol !== 'http:'
    if (local || (url !== null && allow(url, method)))
      return void (await session.send('Fetch.continueRequest', { requestId }))
    const refused = { method, origin: url?.origin ?? null }
    console.warn(JSON.stringify({ type: 'auth.refresh_hop.refused', ...refused }))
    await session.send('Fetch.failRequest', { requestId, errorReason: 'BlockedByClient' })
  }
  // Chromium keeps a hop paused until it is answered, so one that could not be judged or answered never leaves.
  session.on('Fetch.requestPaused', ({ requestId, request }) =>
    answer(requestId, request.method, request.url).catch(reportCustodyFailure('route_abort')),
  )
  // Proxy credentials stay Playwright's.
  await session.send('Fetch.enable', {
    handleAuthRequests: false,
    patterns: [{ urlPattern: '*', requestStage: 'Request' }],
  })
  return {
    attachPage: async () => undefined,
    // Runs once the context is closed: detaching lets go of whatever is still paused.
    dispose: async () =>
      void (await session.detach().catch(reportCustodyFailure('session_dispose'))),
  }
}

/**
 * The ports of a `browser_session` profile (capture and refresh): every context request, WebSocket upgrade and plaintext
 * `ws:` decision is admitted by `cell.current` (the capture swaps operator grants into the cell; refresh never does).
 */
export function browserSessionPorts(p: {
  readonly cell: AuthPolicyCell
  readonly containment: AuthContainment
  readonly launchBrowser:
    | ((opts: BrowserSessionChromiumLaunchOptions) => Promise<AuthBrowserDriver>)
    | undefined
  readonly resolveHost: ResolveHost | undefined
  readonly timeoutMs: number | undefined
  readonly beginWrites: AuthBrowserPorts['beginWrites']
}): AuthBrowserPorts & { readonly resolveHost: ResolveHost } {
  const { cell } = p
  const resolveHost = p.resolveHost ?? defaultResolveHost
  const launch = p.launchBrowser ?? (opts => launchPlaywrightChromium<AuthBrowserDriver>(opts))
  const interactive = cell.current.profile === 'interactive_capture'
  const allow = (url: URL, method: string) =>
    cell.current.evaluateEgress({ origin: url.origin, method, url }).allowed
  return {
    resolveHost,
    listening: LISTENS_NOWHERE,
    beginWrites: p.beginWrites,
    openProxy: pins =>
      createAuthLoopbackProxy(cell, {
        ...p.containment,
        egress: defaultEgressBoundary,
        timeoutMs: p.timeoutMs ?? BROWSER_REFRESH_BUDGET.navigationTimeoutMs,
        resolveHost: pinnedHostResolver(pins, resolveHost),
        labVendorUpstreams: new Map(),
        onDenied: undefined,
      }),
    // The app's page may open a window while a frame of another site loads, here as in a scripted sign-in.
    launch: pins =>
      launch(buildPlaywrightChromiumLaunchOptions({ pinnedHosts: pins, processes: 'per_site' })),
    guard: async context => {
      await installBrowserContextEgressGuards(context, {
        blockedReason: `Blocked by Kovo browser session ${interactive ? 'policy' : 'scope'}.`,
        allowPlaintextWebSocket: () => cell.current.allowLocalLab,
        allowWebSocket: url => allow(url, 'GET'),
        requestGate: {
          passthroughPrefixes: interactive ? ['about:', 'data:', 'blob:'] : ['about:'],
          allow,
        },
        wsRelay: authWsRelayOf(cell),
      })
      return interactive ? NO_PAGE_GUARD : await guardEveryHop(context, allow)
    },
  }
}
