/**
 * Single authoritative Chromium launch-argument builder and Playwright dynamic loader (R2-22).
 *
 * Shared by `boundary/auth/persona-auth.ts`, `boundary/auth/browser-session-auth.ts`, and `scoped-browser.ts` so
 * sandboxing, DNS pinning, WebRTC/QUIC hardening, and Playwright resolution error handling
 * never drift across browser entrypoints.
 */
import { channel } from 'node:diagnostics_channel'
import type { BrowserStartCause } from '../../../shared/browser-starts.ts'
import { runtimeConfigEnv } from '../../core/config/index.ts'
import { LAB_HOST } from '../../core/ports/floor-and-load.ts'
import {
  httpEquivalentOf,
  isTappablePageWebSocketRoute,
  relayTappedWebSocket,
  watchPageSocketEnd,
  WS_POLICY_VIOLATION,
} from './scoped-browser-ws-tap.ts'
import { ROUTED_SOCKET_SEAL_SCRIPT } from './routed-socket-seal.ts'
import type { BrowserWsRelay } from './scoped-browser-ws-tap.ts'

/** Playwright launch options produced by Kovo's authoritative Chromium launch builders. */
/**
 * Playwright's own page-level types for the live persona page (`scoped-browser-live-page.ts`): type-only, re-exported
 * here so `playwright-core` stays named in exactly one `src/server` module (PR-22a).
 */
export type {
  Browser as PlaywrightBrowser,
  BrowserContext as PlaywrightBrowserContext,
  CDPSession as PlaywrightCdpSession,
  Frame as PlaywrightFrame,
  FrameLocator as PlaywrightFrameLocator,
  Locator as PlaywrightLocator,
  Page as PlaywrightLivePage,
  Request as PlaywrightRequest,
  Response as PlaywrightResponse,
  Route as PlaywrightLiveRoute,
} from 'playwright-core'

export interface PlaywrightChromiumLaunchOptions {
  headless: true
  /**
   * Explicitly passed to Playwright (`chromiumSandbox: true` by default).
   * Playwright silently appends `--no-sandbox` whenever `chromiumSandbox !== true`,
   * so omitting this option disables the Chromium sandbox even when `--no-sandbox`
   * is absent from `args`.
   */
  chromiumSandbox: boolean
  /**
   * Playwright's own signal listeners are off: the process decides what a signal does. Two of them only close the browser,
   * and the sandbox exit hooks (`sandbox-exit-hooks.ts`) would take them for a listener that ends the process. Chromium
   * ends by itself when the process does: its DevTools pipe closes.
   */
  handleSIGINT: false
  handleSIGTERM: false
  handleSIGHUP: false
  args: string[]
  /** The browser's whole environment; Playwright's default is this process's. */
  env?: NodeJS.ProcessEnv
}

export interface ChromiumPlaywrightLauncher<TBrowser> {
  launch: (options: PlaywrightChromiumLaunchOptions) => Promise<TBrowser>
}

export interface ChromiumLaunchArgOptions {
  /** Explicit insecure opt-in (`KOVO_INSECURE_NO_SANDBOX=1`). */
  insecureNoSandbox?: boolean | undefined
  /** Optional environment override (used when `insecureNoSandbox` is omitted). */
  env?: NodeJS.ProcessEnv | undefined
  /**
   * Optional hostname -> validated addresses map resolved once before launch.
   * Chromium is pinned to the first validated address with `--host-resolver-rules`;
   * every other name fails closed to `~NOTFOUND` while allowing the host loopback proxy (`127.0.0.1`).
   */
  pinnedHosts?: ReadonlyMap<string, readonly string[]> | undefined
  /**
   * `per_site`: {@link SITE_ISOLATION_FLAG}. Chromium's headless shell shares one process between sites by default. The
   * pooled scan browser keeps that default: its Mode 1 witnesses read the page's own DevTools session alone, which tells
   * nothing of a frame in another process.
   */
  processes?: 'per_site' | 'chromium_default' | undefined
}

/**
 * One process per site. In a shared process, a page that opens a window while a frame of another site starts to load
 * leaves that frame loading for good (`tests/sign-in-window-frame-loads.test.ts`). A frame of another site is then a
 * DevTools target of its own: whoever reads a page's session must follow its frames too (`sign-in-listed-hosts.ts`).
 */
const SITE_ISOLATION_FLAG = '--site-per-process'

const CHROMIUM_SANDBOX_FAILURE_RE =
  /no usable sandbox|suid sandbox|setuid sandbox|chromium sandboxing failed|crbug\.com\/(?:638180|357670)|failed to move to new namespace|clone_newuser|unprivileged_userns|running as root without --no-sandbox/i

/** Whether `KOVO_INSECURE_NO_SANDBOX=1` explicitly disables Chromium's sandbox. */
export function isInsecureNoSandboxEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  return env.KOVO_INSECURE_NO_SANDBOX === '1'
}

function chromiumResolverTarget(address: string): string {
  const bare = address.replace(/^\[|\]$/g, '')
  return bare.includes(':') ? `[${bare}]` : bare
}

/**
 * Build `--host-resolver-rules` pinning validated hosts (when provided), failing closed
 * for unknown names (`MAP * ~NOTFOUND`), and allowing only the local loopback proxy (`EXCLUDE 127.0.0.1`).
 */
export function buildChromiumResolverRules(
  pinnedHosts?: ReadonlyMap<string, readonly string[]>,
): string {
  const rules: string[] = []
  for (const [host, addresses] of pinnedHosts ?? []) {
    const address = addresses[0]
    if (!host || !address) continue
    rules.push(`MAP ${host} ${chromiumResolverTarget(address)}`)
  }
  rules.push('MAP * ~NOTFOUND')
  rules.push('EXCLUDE 127.0.0.1')
  return rules.join(', ')
}

/**
 * Single authoritative Chromium CLI argument builder.
 * Sandboxing is on by default; `--no-sandbox` is appended ONLY when explicitly opted in.
 */
export function buildChromiumLaunchArgs(options: ChromiumLaunchArgOptions = {}): string[] {
  const insecureNoSandbox =
    options.insecureNoSandbox ?? (options.env !== undefined ? isInsecureNoSandboxEnabled(options.env) : false)
  const args = [
    '--disable-dev-shm-usage',
    '--disable-background-networking',
    `--host-resolver-rules=${buildChromiumResolverRules(options.pinnedHosts)}`,
    // Force even loopback targets through the authenticated host loopback proxy (zero direct bypass).
    '--proxy-bypass-list=<-loopback>',
    '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
    '--webrtc-ip-handling-policy=disable_non_proxied_udp',
    // WebTransport is HTTP/3 over UDP and bypasses HTTP interception and WebRTC flags.
    '--disable-quic',
    '--disable-features=WebTransport',
    // Playwright detaches from a SharedWorker, so no route would see what one sends, cookies included.
    '--disable-shared-workers',
  ]
  if (options.processes === 'per_site') {
    args.push(SITE_ISOLATION_FLAG)
  }
  if (insecureNoSandbox) {
    args.push('--no-sandbox')
  }
  return args
}

/**
 * Build the authoritative Playwright `chromium.launch(...)` options.
 * Explicitly sets `chromiumSandbox: true` by default because Playwright silently appends
 * `--no-sandbox` whenever `chromiumSandbox !== true`.
 */
export function buildPlaywrightChromiumLaunchOptions(
  options: ChromiumLaunchArgOptions = {},
): PlaywrightChromiumLaunchOptions {
  const insecureNoSandbox = options.insecureNoSandbox ?? isInsecureNoSandboxEnabled(options.env)
  return {
    headless: true,
    chromiumSandbox: !insecureNoSandbox,
    handleSIGINT: false,
    handleSIGTERM: false,
    handleSIGHUP: false,
    args: buildChromiumLaunchArgs({
      insecureNoSandbox,
      pinnedHosts: options.pinnedHosts,
      processes: options.processes,
    }),
  }
}

/**
 * Chromium's per-SPKI TLS error override: legal ONLY on a launch minted below (a Mode 2 cross-site launch or a lab
 * vendor relay launch), each pinned to a CA whose private key never leaves this process.
 */
const SPKI_ALLOWLIST_FLAG = '--ignore-certificate-errors-spki-list'
/** Option objects minted by the SPKI-pinned launch builders below (the only launches that may carry the flag). */
const pinnedLaunches = new WeakSet<PlaywrightChromiumLaunchOptions>()

const isFlag = (arg: string, flag: string) => arg === flag || arg.startsWith(`${flag}=`)

/** Exactly one canonical base64 SHA-256 digest (32 bytes): never a comma-joined list or a flag-injecting value. */
function isSha256Base64(value: string): boolean {
  const bytes = Buffer.from(value, 'base64')
  return bytes.length === 32 && bytes.toString('base64') === value
}

/**
 * Mode 2 cross-site launch: the authoritative hardened options plus `--ignore-certificate-errors-spki-list` pinned to
 * the per-launch ephemeral CA of the host's virtual cross-site origin (`cross-site-proxy.ts`). Every other host keeps
 * full certificate verification (contexts stay `ignoreHTTPSErrors: false`). A plain-HTTP virtual origin (`pin: null`)
 * adds no TLS override. Mode 2 always runs with one process per site so a cross-site iframe is a real OOPIF.
 */
export function buildCrossSitePlaywrightChromiumLaunchOptions(
  pin: { readonly kind: 'cross_site_ca_spki'; readonly spkiSha256Base64: string } | null,
  options: Omit<ChromiumLaunchArgOptions, 'processes'> = {},
): PlaywrightChromiumLaunchOptions {
  // Full site isolation: every cross-site frame is its own out-of-process target (headless shell defaults it off).
  const base = buildPlaywrightChromiumLaunchOptions({ ...options, processes: 'per_site' })
  if (pin !== null && !isSha256Base64(pin.spkiSha256Base64))
    throw new Error('cross_site_spki_pin_invalid: expected one base64 SHA-256 SPKI hash')
  const launch: PlaywrightChromiumLaunchOptions = {
    ...base,
    args: pin === null ? base.args : [...base.args, `${SPKI_ALLOWLIST_FLAG}=${pin.spkiSha256Base64}`],
  }
  pinnedLaunches.add(launch)
  return launch
}

/** Chromium trust pin for the lab vendor relay (`lab-vendor-relay.ts`): its process-held ephemeral CA's SPKI. */
export interface LabVendorRelaySpkiPin {
  readonly kind: 'lab_vendor_relay_ca_spki'
  readonly spkiSha256Base64: string
}

/**
 * A browser that may visit a lab's faked vendor pages: the authoritative hardened options plus
 * `--ignore-certificate-errors-spki-list` pinned to the lab vendor relay's CA. That CA only signs the relay's leaves
 * for a lab's declared vendor hosts, which the loopback proxy alone routes to the relay; every other host keeps full
 * certificate verification against the public roots.
 */
export function buildLabVendorRelayPlaywrightChromiumLaunchOptions(
  pin: LabVendorRelaySpkiPin,
  options: ChromiumLaunchArgOptions = {},
): PlaywrightChromiumLaunchOptions {
  if (!isSha256Base64(pin.spkiSha256Base64))
    throw new Error('lab_vendor_relay_spki_pin_invalid: expected one base64 SHA-256 SPKI hash')
  const base = buildPlaywrightChromiumLaunchOptions(options)
  const launch: PlaywrightChromiumLaunchOptions = {
    ...base,
    args: [...base.args, `${SPKI_ALLOWLIST_FLAG}=${pin.spkiSha256Base64}`],
  }
  pinnedLaunches.add(launch)
  return launch
}

/** Detect Chromium/Playwright launch failures caused by missing kernel/userns sandbox support. */
export function isChromiumSandboxFailure(error: unknown): boolean {
  if (!error) return false
  const parts: string[] = []
  if (error instanceof Error) {
    parts.push(error.message)
    const cause = (error as { cause?: unknown }).cause
    if (cause instanceof Error) parts.push(cause.message)
    else if (cause != null) parts.push(String(cause))
  } else {
    parts.push(String(error))
  }
  return CHROMIUM_SANDBOX_FAILURE_RE.test(parts.join('\n'))
}

/** One message per launch that the computer itself kept from starting; the run's record reads it (`run-browser-start-log.ts`). */
export const BROWSER_START_FAILED = 'browser.start.failed'
export type BrowserStartFailed = { readonly cause: BrowserStartCause }

/** What of the computer kept Chromium from starting; `null` for any other failure. The texts are Playwright's and the loader's. */
function browserStartCauseOf(error: unknown, chromiumSandbox: boolean): BrowserStartCause | null {
  if (chromiumSandbox && isChromiumSandboxFailure(error)) return 'sandbox_blocked'
  const text = error instanceof Error ? error.message : String(error)
  if (text.includes("Executable doesn't exist at")) return 'not_installed'
  const lacksLibraries = text.includes('error while loading shared libraries')
    || text.includes('Host system is missing dependencies')
  return lacksLibraries ? 'missing_libraries' : null
}

/** Wrap a Chromium sandbox launch failure into a fail-closed, actionable error. */
export function formatChromiumSandboxError(error: unknown): Error {
  const detail = error instanceof Error ? error.message : String(error ?? 'unknown error')
  return new Error(
    `Chromium sandbox failed to start (chromiumSandbox: true; refusing to fall back to --no-sandbox / refusing to silently retry without sandbox). ` +
      `Enable unprivileged user namespaces (e.g. sysctl kernel.unprivileged_userns_clone=1; on Ubuntu 23.10+/24.04 hosts sysctl kernel.apparmor_restrict_unprivileged_userns=0 or a scoped AppArmor userns profile per docs/DOCKER.md; or a seccomp container profile permitting userns such as docker/chromium-seccomp.json), ` +
      `or for local development only set KOVO_INSECURE_NO_SANDBOX=1. Underlying error: ${detail}`,
    { cause: error instanceof Error ? error : undefined },
  )
}

/**
 * Dynamically load one export of Playwright, preferring `playwright-core` and falling back
 * to `@playwright/test` ONLY when `playwright-core` itself cannot be resolved (`MODULE_NOT_FOUND` /
 * `ERR_MODULE_NOT_FOUND`). Real runtime/permission/syntax errors are always rethrown.
 */
async function loadPlaywrightExport<T>(name: 'chromium' | 'request', deps?: {
  importModule?: (specifier: string) => Promise<unknown>
}): Promise<T | undefined> {
  const importMod = deps?.importModule ?? ((specifier: string) => import(/* @vite-ignore */ specifier))
  try {
    const coreMod = await importMod('playwright-core') as Partial<Record<typeof name, T>> | undefined
    if (coreMod?.[name]) return coreMod[name]
  } catch (err) {
    const code = (err as { code?: string } | null)?.code
    if (code !== 'ERR_MODULE_NOT_FOUND' && code !== 'MODULE_NOT_FOUND') {
      throw err
    }
  }
  const pw = await importMod('@playwright/test') as Partial<Record<typeof name, T>> | undefined
  return pw?.[name]
}

/** Playwright's `chromium` launcher ({@link loadPlaywrightExport}). */
export async function loadPlaywrightChromium<TBrowser>(deps?: {
  importModule?: (specifier: string) => Promise<unknown>
}): Promise<ChromiumPlaywrightLauncher<TBrowser>> {
  const chromium = await loadPlaywrightExport<ChromiumPlaywrightLauncher<TBrowser>>('chromium', deps)
  if (!chromium) {
    throw new Error('Playwright chromium launcher is unavailable from both playwright-core and @playwright/test.')
  }
  return chromium
}

/**
 * Linux: with a session bus, Chromium asks systemd for a scope of its own and leaves the cgroup of the scan, whose
 * memory limit and CPU weight then no longer cover it.
 */
function withoutSessionBus(options: PlaywrightChromiumLaunchOptions): PlaywrightChromiumLaunchOptions {
  if (process.platform !== 'linux') return options
  return { ...options, env: { ...runtimeConfigEnv(), ...options.env, DBUS_SESSION_BUS_ADDRESS: 'disabled:' } }
}

/**
 * Shared Playwright Chromium launcher with fail-closed sandbox enforcement.
 * Never silently retries without the sandbox when `chromiumSandbox: true` fails to start.
 */
export async function launchPlaywrightChromium<TBrowser>(
  launchOptions: PlaywrightChromiumLaunchOptions,
  launcher?: ChromiumPlaywrightLauncher<TBrowser>['launch'],
): Promise<TBrowser> {
  if (!launchOptions.chromiumSandbox) {
    console.warn('WARNING: Chromium sandbox disabled (KOVO_INSECURE_NO_SANDBOX=1). Detection fidelity is reduced.')
  } else if (launchOptions.args.some(arg => isFlag(arg, '--no-sandbox'))) {
    throw new Error('Refusing to launch Chromium with --no-sandbox while chromiumSandbox is enabled.')
  }
  if (launchOptions.args.some(arg => isFlag(arg, '--ignore-certificate-errors')))
    throw new Error('Refusing to launch Chromium with --ignore-certificate-errors (certificate checks stay on).')
  if (launchOptions.args.some(arg => isFlag(arg, SPKI_ALLOWLIST_FLAG)) && !pinnedLaunches.has(launchOptions))
    throw new Error(`Refusing ${SPKI_ALLOWLIST_FLAG} outside a Mode 2 cross-site launch or a lab vendor relay launch.`)
  let launchFn = launcher
  if (!launchFn) {
    const chromium = await loadPlaywrightChromium<TBrowser>()
    launchFn = opts => chromium.launch(opts)
  }
  try {
    return await launchFn(withoutSessionBus(launchOptions))
  } catch (err) {
    const cause = browserStartCauseOf(err, launchOptions.chromiumSandbox)
    if (cause !== null) channel(BROWSER_START_FAILED).publish({ cause } satisfies BrowserStartFailed)
    if (cause === 'sandbox_blocked') throw formatChromiumSandboxError(err)
    throw err
  }
}

// ---------------------------------------------------------------------------
// Shared hardened browser-context egress guard (W1-A, DD-06 partial)
// ---------------------------------------------------------------------------
//
// Single authoritative WebRTC / WebSocket / route egress guard for every Kovo browser context
// (persona form + OIDC login, interactive sign-in capture, browser-session refresh). Callers supply
// only their scope decisions; the guard mechanics (init scripts, socket protocol rules, HTTP(S)
// equivalent scope evaluation, fail-closed close/abort) live here exactly once.

/**
 * Disables in-page WebRTC/WebTransport constructors (raw UDP would bypass the loopback proxy), and takes `SharedWorker`
 * away as `--disable-shared-workers` does: a page asks whether it exists. At a lab's secure address `navigator.serviceWorker`
 * goes too, as it is absent under the container's own name; pages ask with `in`, so the property itself is removed. Everywhere
 * else it stays, and registers nothing. Each frame asks for its own origin, which an empty frame has from the page that made
 * it; a sandboxed one has none and goes by its address.
 */
const WEBRTC_GUARD_SCRIPT = `(() => {
  const deny = function () { throw new Error('WebRTC/WebTransport are disabled inside Kovo browser sessions.'); };
  for (const name of ['RTCPeerConnection', 'webkitRTCPeerConnection', 'RTCDataChannel', 'WebTransport']) {
    try { Object.defineProperty(window, name, { configurable: false, writable: false, value: deny }); } catch (e) { void e; }
  }
  try { Object.defineProperty(window, 'SharedWorker', { configurable: false, writable: false, value: undefined }); } catch (e) { void e; }
  const { hostname } = new URL(self.origin === 'null' ? location.href : self.origin);
  if (${LAB_HOST}.test(hostname)) delete Navigator.prototype.serviceWorker;
})();`

/**
 * Fallback when `routeWebSocket` is unavailable: no socket can be scope-checked, so the page itself
 * loses the socket constructors (fail closed). Browser-level sockets to non-pinned names are
 * additionally unreachable because of `--host-resolver-rules`.
 */
const SOCKET_DENY_SCRIPT = `(() => {
  const deny = function () { throw new Error('WebSocket/WebTransport/WebRTC are disabled inside Kovo browser sessions.'); };
  for (const name of ['WebSocket', 'WebTransport', 'RTCPeerConnection', 'webkitRTCPeerConnection', 'RTCDataChannel']) {
    try { Object.defineProperty(window, name, { configurable: false, writable: false, value: deny }); } catch (e) { void e; }
  }
})();`

/**
 * Takes `Worker` away in every document of a context whose `wss:` dials are the relay's to grant: no route sees a
 * Worker's socket and the proxy cannot read its tunnel. The page's own scheme settles nothing: an `http:` page's Worker
 * may dial `wss:` too. Like `SharedWorker`, it reads as absent, so a page that asks whether it exists falls back.
 */
const SECURE_WORKER_DENY_SCRIPT = `(() => {
  if ('Worker' in window) Object.defineProperty(window, 'Worker', { configurable: false, writable: false, value: undefined });
})();`

export interface BrowserGuardWebSocketRoute {
  url(): string
  close(options?: { code?: number; reason?: string }): Promise<void> | void
  connectToServer?(): unknown
}

export interface BrowserGuardRoute {
  request(): { url(): string; method?(): string }
  continue(): Promise<void>
  abort(errorCode?: string): Promise<void>
}

/** Structural subset of a Playwright `BrowserContext` used by the guard. */
export interface BrowserGuardContext {
  addInitScript?(script: string): Promise<unknown>
  route?(pattern: string, handler: (route: BrowserGuardRoute) => Promise<void> | void): Promise<void>
  routeWebSocket?(pattern: string, handler: (ws: BrowserGuardWebSocketRoute) => Promise<void> | void): Promise<void>
}

export interface BrowserRequestGate {
  /** Raw-URL prefixes passed through untouched (e.g. `about:`); everything else must parse and pass `allow`. */
  readonly passthroughPrefixes: readonly string[]
  /** Scope decision for an HTTP(S) request routed through the context. */
  allow(parsed: URL, method: string): boolean
}

export interface BrowserContextEgressGuardOptions {
  /** Close reason sent with code 1008 to every blocked WebSocket upgrade. */
  readonly blockedReason: string
  /** Plain `ws:` is admitted only when this returns `true` for the socket URL (default: never). */
  allowPlaintextWebSocket?(url: URL): boolean
  /** Scope decision for a socket, evaluated on its HTTP(S)-equivalent URL (`wss:`->`https:`, `ws:`->`http:`). */
  allowWebSocket(httpEquivalent: URL): boolean | Promise<boolean>
  /** Optional shared HTTP route gate; omit when the caller installs its own `context.route` handler. */
  readonly requestGate?: BrowserRequestGate
  /** The host relay every admitted socket is connected through. */
  readonly wsRelay: BrowserWsRelay
}

async function guardBrowserWebSocket(ws: BrowserGuardWebSocketRoute, options: BrowserContextEgressGuardOptions): Promise<void> {
  const block = async (): Promise<void> => { await ws.close({ code: WS_POLICY_VIOLATION, reason: options.blockedReason }) }
  try {
    const url = new URL(ws.url())
    const plaintextAllowed = url.protocol === 'ws:' && options.allowPlaintextWebSocket?.(url) === true
    if (url.protocol !== 'wss:' && !plaintextAllowed) return await block()
    if (typeof ws.connectToServer !== 'function') return await block()
    const relayed = isTappablePageWebSocketRoute(ws) ? { page: ws, end: watchPageSocketEnd(ws) } : null
    if (await options.allowWebSocket(httpEquivalentOf(url)) !== true) return await block()
    // Fail closed: a socket whose frames cannot be relayed is never connected unread.
    if (relayed === null) return await block()
    await relayTappedWebSocket(relayed.page, options.wsRelay, options.blockedReason, relayed.end)
  } catch (err) {
    // Fail closed: any parse/scope/connect error closes the socket instead of letting it through.
    void err
    await block()
  }
}

async function guardBrowserRequest(route: BrowserGuardRoute, gate: BrowserRequestGate): Promise<void> {
  const req = route.request()
  const rawUrl = req.url()
  if (gate.passthroughPrefixes.some(prefix => rawUrl.startsWith(prefix))) return await route.continue()
  let parsed: URL
  try {
    parsed = new URL(rawUrl)
  } catch (err) {
    void err
    return await route.abort('blockedbyclient')
  }
  if (!gate.allow(parsed, req.method?.() ?? 'GET')) return await route.abort('blockedbyclient')
  await route.continue()
}

/**
 * Install Kovo's browser-context egress guards: WebRTC/WebTransport init-script denial, scope-checked
 * WebSocket routing (or constructor denial when `routeWebSocket` is unavailable), and the optional
 * shared HTTP route gate.
 */
export async function installBrowserContextEgressGuards(
  context: BrowserGuardContext,
  options: BrowserContextEgressGuardOptions,
): Promise<void> {
  await context.addInitScript?.(WEBRTC_GUARD_SCRIPT)
  const { kind } = options.wsRelay.dial
  if (kind !== 'open' && kind !== 'unjudged') await context.addInitScript?.(SECURE_WORKER_DENY_SCRIPT)
  const gate = options.requestGate
  if (gate && typeof context.route === 'function') {
    await context.route('**/*', route => guardBrowserRequest(route, gate))
  }
  if (typeof context.routeWebSocket === 'function') {
    await context.routeWebSocket('**/*', ws => guardBrowserWebSocket(ws, options))
    // After the routing itself, whose page-side socket it wraps.
    await context.addInitScript?.(ROUTED_SOCKET_SEAL_SCRIPT)
  } else if (context.addInitScript) {
    await context.addInitScript(SOCKET_DENY_SCRIPT)
  } else {
    console.warn('WARNING: routeWebSocket and addInitScript are unavailable; browser WebSocket egress cannot be intercepted.')
  }
}

/** Mandatory hardened options for every Kovo browser context (all routed through the loopback proxy). */
export interface HardenedBrowserContextOptions {
  readonly ignoreHTTPSErrors: false
  readonly javaScriptEnabled: boolean
  readonly serviceWorkers: 'block'
  readonly proxy: unknown
  readonly [extra: string]: unknown
}

/**
 * Single choke point for `browser.newContext(...)`: fails closed unless TLS errors are enforced,
 * CSP is honored (always stamped `bypassCSP: false`, rejecting any caller attempt to disable CSP),
 * service workers are blocked (they would bypass `context.route`), and a host loopback proxy is
 * configured.
 */
export async function newHardenedBrowserContext<TContext>(
  browser: { newContext(options?: Record<string, unknown>): Promise<TContext> },
  options: HardenedBrowserContextOptions,
): Promise<TContext> {
  if (
    options.ignoreHTTPSErrors !== false
    || ('bypassCSP' in options && options.bypassCSP !== false)
    || options.serviceWorkers !== 'block'
    || !options.proxy
  ) {
    throw new Error('Refusing to create a browser context without ignoreHTTPSErrors:false, bypassCSP:false, serviceWorkers:\'block\', and a loopback proxy.')
  }
  return await browser.newContext({ ...options, bypassCSP: false })
}
