/**
 * The ONE setup and teardown of every auth browser (`layer: boundary`): interactive capture, headless refresh and form
 * login. Hosts are resolved once and pinned before Chromium starts, and the loopback proxy dials those pins; the guards
 * are on the context before its page exists; teardown is page, context, guard, browser, then proxy.
 */
import { whenCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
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
  readonly launch: (pins: PinnedHosts) => Promise<AuthBrowserDriver>
  readonly guard: (context: AuthBrowserContext, pins: PinnedHosts) => Promise<AuthContextGuard>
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
  const close = async (): Promise<void> => {
    signal?.removeEventListener('abort', onAbort)
    await teardown.close({ includeProxy: true })
  }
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
    const activity = new SignInPageActivity(request.timers)
    activity.attach(context)
    const installed = await request.guard(context, pins)
    guard = { close: installed.dispose }
    page = await context.newPage()
    throwIfRefreshAborted(signal, 'during page setup')
    await installed.attachPage(page)
    activity.attachPage(page)
    if (context.newCDPSession) await activity.followSession(await context.newCDPSession(page))
    request.observer.attach(page)
    return { context, page, activity, close }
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
}): AuthBrowserPorts & { readonly resolveHost: ResolveHost } {
  const { cell } = p
  const resolveHost = p.resolveHost ?? defaultResolveHost
  const launch = p.launchBrowser ?? (opts => launchPlaywrightChromium<AuthBrowserDriver>(opts))
  const interactive = cell.current.profile === 'interactive_capture'
  const allow = (url: URL, method: string) =>
    cell.current.evaluateEgress({ origin: url.origin, method, url }).allowed
  return {
    resolveHost,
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
      return NO_PAGE_GUARD
    },
  }
}
