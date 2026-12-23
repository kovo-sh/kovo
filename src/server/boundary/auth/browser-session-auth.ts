/**
 * Universal, IdP-agnostic Browser Session Authentication (`BrowserSessionAuth`).
 *
 * Works for every modern web app (Clerk, Auth0, Supabase, Firebase, NextAuth, Google/GitHub SSO,
 * Passkeys, MFA, CAPTCHAs) with ZERO IdP-specific code:
 *
 * 1. Interactive Login Capture via Embedded CDP Screencast (`startInteractiveLoginCapture`):
 *    - Launches an isolated Playwright Chromium context routed exclusively through
 *      `EgressGateway.createLoopbackProxy` (enforcing SSRF/metadata/scope policy).
 *    - Streams live JPEG frames + current URL over CDP `Page.startScreencast` (1280x800, quality ~75)
 *      and forwards mouse/keyboard/navigation events so operators can sign in directly inside Kovo's
 *      UI (including over Tailscale or inside Docker!).
 *    - On completion, snapshots full `context.storageState()` (cookies across app + IdP domains +
 *      `localStorage`) plus any observed `Authorization`/auth headers sent to `targetOrigin`, closes
 *      Chromium cleanly, and returns a storable `BrowserStorageBundle`.
 *    - Enforces strict TTL (default & max 5 min), single-use session IDs, and guaranteed cleanup.
 *
 * 2. Generic Headless `storageState` Auto-Refresh (`refreshBrowserSession`):
 *    - Loads the persisted `storageState` into a fresh headless Playwright context routed through
 *      `EgressGateway.createLoopbackProxy`.
 *    - Navigates to `targetOrigin + (verifyPath || '/')` and waits briefly (`networkidle` / ~2–4s)
 *      so the app's own client-side JS SDK automatically refreshes short-lived JWTs/cookies.
 *    - Captures updated cookies + `localStorage` + observed `Authorization` headers, atomically
 *      persists the updated `BrowserStorageBundle` back to disk (`0600`), and returns fresh
 *      `MintedPersonaSession` material.
 *
 * Module layout: this file is the backward-compatible facade and binds the auth context guards, the auth
 * loopback proxy, and the exported tunables into host ports for the split-out siblings. Egress/scope verdicts live
 * in `auth-origin-policy.ts` (one policy per `AuthEgressProfile`); request/header/bearer observation lives in
 * `auth-wire-observer.ts`. Siblings: `browser-session-auth-types.ts` (shared types), `-interactive.ts` (navigation
 * error surfacing + origin classification), `-capture.ts` (capture session runner), `-capture-input.ts` (CDP mouse/keyboard
 * forwarding), `-escrow.ts` (capture escrow + capture registry), `-persona.ts` (persona persistence), and
 * `-refresh.ts` (unattended `storageState` refresh).
 */
import { constantTimeStringEqual } from '../../safety-primitives.ts'
import {
  formatChromiumSandboxError,
  installBrowserContextEgressGuards,
  launchPlaywrightChromium,
  newHardenedBrowserContext,
} from '../browser/launch.ts'
export { formatChromiumSandboxError as formatChromiumSandboxLaunchError }
import { defaultEgressBoundary as egressBoundary } from '../egress/spi.ts'
import type { EgressLoopbackProxy } from '../egress/gateway.ts'
import type {
  BrowserStorageBundle,
  PlaywrightStorageCookie,
  PlaywrightStorageOrigin,
  PlaywrightStorageState,
} from '../custody/vault.ts'

export type {
  BrowserStorageBundle,
  PlaywrightStorageCookie,
  PlaywrightStorageOrigin,
  PlaywrightStorageState,
}
import type { ScopePolicy } from '../../core/scope/policy.ts'
import { runInteractiveLoginCapture } from './browser-session-auth-capture.ts'
import { bindCaptureEscrowHost } from './browser-session-auth-escrow.ts'
import { bindBrowserSessionPersonaHost } from './browser-session-auth-persona.ts'
import { refreshBrowserSessionWith } from './browser-session-auth-refresh.ts'
import type { BrowserSessionRefreshHost } from './browser-session-auth-refresh.ts'
import { classifyCapturedOriginsWithIdpHosts } from './browser-session-auth-interactive.ts'
import { credentialMintingOrigins } from './observed-custody-manifest.ts'
import type { ObservedCustodyManifest } from './observed-custody-manifest.ts'
import { admitBrowserHttpUrl, createAuthLoopbackProxy, resolveAuthOriginPolicy } from './auth-origin-policy.ts'
import type { AuthPolicyCell } from './auth-origin-policy.ts'
import type {
  BrowserSessionChromiumLaunchOptions,
  CaptureSessionState,
  InteractiveCaptureMetadata,
  InteractiveLoginCaptureSession,
  PlaywrightBrowserLike,
  PlaywrightContextLike,
  RefreshBrowserSessionOptions,
  RefreshedBrowserSession,
} from './browser-session-auth-types.ts'
export type {
  CaptureKeyInput,
  CaptureMouseInput,
  PlaywrightCdpSessionLike,
} from './browser-session-auth-capture-input.ts'
export {
  BrowserCaptureManager,
  CaptureEscrowStore,
  getCaptureEscrowStore,
} from './browser-session-auth-escrow.ts'
export {
  registerBrowserSessionPersonaFromAction,
  updateBrowserSessionPersonaFromAction,
} from './browser-session-auth-persona.ts'
export {
  formatInteractiveNavigationError,
  summarizeBrowserStorageBundle,
} from './browser-session-auth-interactive.ts'
export { wwwSiblingOrigin } from './auth-origin-policy.ts'
export { isVerifyPathModifiedByRun } from './browser-session-auth-refresh.ts'
export type {
  BrowserSessionChromiumLaunchOptions,
  BrowserSessionRefreshBlockedCode,
  CaptureSessionState,
  CaptureStreamEvent,
  CaptureSummary,
  EscrowedCapture,
  InteractiveCaptureMetadata,
  InteractiveLoginCaptureSession,
  PlaywrightBrowserLike,
  PlaywrightContextLike,
  PlaywrightPageLike,
  PlaywrightRouteLike,
  PlaywrightWebSocketRouteLike,
  RefreshBrowserSessionOptions,
  RefreshedBrowserSession,
  ScreencastFrame,
} from './browser-session-auth-types.ts'
export { BrowserSessionRefreshBlockedError } from './browser-session-auth-types.ts'

// ---------------------------------------------------------------------------
// Constants & Types
// ---------------------------------------------------------------------------

export const DEFAULT_CAPTURE_TTL_MS = 5 * 60 * 1000 // 5 minutes
export const MAX_CAPTURE_TTL_MS = 5 * 60 * 1000
export const DEFAULT_CAPTURE_ESCROW_TTL_MS = 5 * 60 * 1000 // 5 minutes
export const MAX_CAPTURE_ESCROW_TTL_MS = 5 * 60 * 1000
export const MAX_CAPTURE_ESCROW_ENTRIES = 64
export const CAPTURE_TOKEN_PREFIX = 'cap_tok_'
export const DEFAULT_CAPTURE_VIEWPORT = { width: 1280, height: 800 } as const
export const DEFAULT_SCREENCAST_QUALITY = 75
export const DEFAULT_REFRESH_SETTLE_MS = 2_500
export const DEFAULT_REFRESH_TIMEOUT_MS = 20_000
export const MAX_CONCURRENT_CAPTURES = 4

/** At most 32 non-empty operator-approved IdP origin entries are considered per persona metadata update. */
function boundIdpOriginEntries(origins: readonly string[]): string[] {
  return origins.slice(0, 32)
}

bindCaptureEscrowHost(
  Object.freeze({
    DEFAULT_CAPTURE_ESCROW_TTL_MS,
    MAX_CAPTURE_ESCROW_TTL_MS,
    MAX_CAPTURE_ESCROW_ENTRIES,
    CAPTURE_TOKEN_PREFIX,
    MAX_CONCURRENT_CAPTURES,
    constantTimeStringEqual,
    startInteractiveLoginCapture,
  }),
)
bindBrowserSessionPersonaHost(Object.freeze({ boundIdpOriginEntries }))

export interface StartInteractiveCaptureOptions {
  projectId: string
  targetOrigin: string
  allowLocalLab?: boolean
  /** Optional additional allowlisted origins for observing target auth headers. */
  allowedOrigins?: readonly string[]
  /** Explicit, operator-approved IdP origins permitted during login capture. */
  idpOrigins?: readonly string[]
  /** Optional project ScopePolicy enforced on capture egress. */
  scopePolicy?: ScopePolicy
  /** Max capture session lifetime in ms (default & hard cap: 5 minutes). */
  ttlMs?: number
  viewport?: { width: number; height: number }
  jpegQuality?: number
  /** Optional callback invoked when the capture transitions to expired/canceled/completed. */
  onClosed?: (id: string, state: CaptureSessionState) => void
  /** Injectable browser launcher / DNS resolver for deterministic testing. */
  launchBrowser?: (opts: BrowserSessionChromiumLaunchOptions) => Promise<PlaywrightBrowserLike>
  resolveHost?: (hostname: string) => Promise<string[]>
}

async function launchDefaultBrowserSessionChromium(
  opts: BrowserSessionChromiumLaunchOptions,
): Promise<PlaywrightBrowserLike> {
  return await launchPlaywrightChromium<PlaywrightBrowserLike>({
    headless: true,
    chromiumSandbox: opts.chromiumSandbox,
    args: opts.args,
  })
}

/**
 * The ONE auth-browser context guard: every context request, WebSocket upgrade, and plaintext `ws:` decision is
 * admitted by `cell.current` (the interactive capture swaps operator grants into the cell; refresh never does).
 */
async function installAuthContextGuards(context: PlaywrightContextLike, cell: AuthPolicyCell): Promise<void> {
  const allow = (url: URL, method: string) =>
    cell.current.evaluateEgress({ origin: url.origin, method, url }).allowed
  const interactive = cell.current.profile === 'interactive_capture'
  await installBrowserContextEgressGuards(context, {
    blockedReason: interactive ? 'Blocked by Kovo browser session policy.' : 'Blocked by Kovo browser session scope.',
    allowPlaintextWebSocket: () => cell.current.allowLocalLab,
    allowWebSocket: url => allow(url, 'GET'),
    requestGate: {
      passthroughPrefixes: interactive ? ['about:', 'data:', 'blob:'] : ['about:'],
      allow: (parsed, method) => allow(parsed, method),
    },
    wsFrames: {
      kind: 'auto_forward',
      reason: interactive
        ? 'interactive login capture: auth custody, not a probe visit'
        : 'browser session refresh: auth custody, not a probe visit',
    },
  })
}

/** The facade-owned auth loopback proxy (default egress boundary; refresh-timeout default). */
async function createAuthBrowserProxy(
  cell: AuthPolicyCell,
  opts: {
    readonly resolveHost: ((hostname: string) => Promise<string[]>) | undefined
    readonly timeoutMs: number | undefined
  },
): Promise<EgressLoopbackProxy> {
  return await createAuthLoopbackProxy(cell, {
    egress: egressBoundary,
    timeoutMs: opts.timeoutMs ?? DEFAULT_REFRESH_TIMEOUT_MS,
    resolveHost: opts.resolveHost,
    labVendorUpstreams: new Map(),
    onDenied: undefined,
  })
}

/**
 * Classify origins visited/observed during interactive sign-in into:
 * - `verifyOrigin` + `verifyPath`: exact signed-in origin & path (e.g. `https://app.app-a.example` + `/dashboard`)
 * - `capturedAppOrigins`: visited first-party app origins (same apex or initial allowlist)
 * - `capturedIdpOrigins`: visited auth/IdP origins approved by the human operator during sign-in
 */
export function classifyInteractiveCapturedOrigins(
  params: Parameters<typeof classifyCapturedOriginsWithIdpHosts>[1] & {
    /** Login-capture custody manifest: its credential-minting origins are the observed IdP/auth origins. */
    custodyManifest?: ObservedCustodyManifest | undefined
  },
): InteractiveCaptureMetadata {
  const { custodyManifest, ...rest } = params
  const minting = credentialMintingOrigins(custodyManifest)
  return classifyCapturedOriginsWithIdpHosts(origin => minting.has(origin), rest)
}

// ---------------------------------------------------------------------------
// 1. Interactive Login Capture via Embedded CDP Screencast
// ---------------------------------------------------------------------------

/** Facade-owned egress/scope guards the interactive capture runner routes every proxy/route/navigation through. */
export interface InteractiveCaptureHost {
  readonly launchDefaultBrowserSessionChromium: typeof launchDefaultBrowserSessionChromium
  readonly classifyInteractiveCapturedOrigins: typeof classifyInteractiveCapturedOrigins
  readonly createAuthBrowserProxy: typeof createAuthBrowserProxy
  readonly installAuthContextGuards: typeof installAuthContextGuards
}

const INTERACTIVE_CAPTURE_HOST: InteractiveCaptureHost = Object.freeze({
  launchDefaultBrowserSessionChromium,
  classifyInteractiveCapturedOrigins,
  createAuthBrowserProxy,
  installAuthContextGuards,
})

/**
 * Start a single-use, TTL-bounded interactive Chromium login capture session.
 * Human-driven interactive sign-in allows public HTTPS navigation & subresources (SSO providers,
 * Clerk JS, Turnstile, CDNs, `www.` redirects) while STILL routing 100% through
 * `EgressGateway.createLoopbackProxy` to enforce SSRF/private-IP/metadata/loopback protection
 * (`allowLocalLab` required for loopback) and keeping `chromiumSandbox: true` + `serviceWorkers: 'block'`.
 */
export async function startInteractiveLoginCapture(
  options: StartInteractiveCaptureOptions,
): Promise<InteractiveLoginCaptureSession> {
  const allowLocalLab = Boolean(options.allowLocalLab)
  const targetUrl = admitBrowserHttpUrl(options.targetOrigin, allowLocalLab, 'targetOrigin')
  const viewport = {
    width: Math.max(320, Math.min(1920, Math.floor(options.viewport?.width ?? DEFAULT_CAPTURE_VIEWPORT.width))),
    height: Math.max(240, Math.min(1200, Math.floor(options.viewport?.height ?? DEFAULT_CAPTURE_VIEWPORT.height))),
  }
  const jpegQuality = Math.max(25, Math.min(95, Math.floor(options.jpegQuality ?? DEFAULT_SCREENCAST_QUALITY)))
  const ttlMs = Math.max(1_000, Math.min(MAX_CAPTURE_TTL_MS, Math.floor(options.ttlMs ?? DEFAULT_CAPTURE_TTL_MS)))
  const geometry = { allowLocalLab, targetUrl, viewport, jpegQuality, ttlMs }
  return await runInteractiveLoginCapture(INTERACTIVE_CAPTURE_HOST, options, geometry)
}

// ---------------------------------------------------------------------------
// 2. Generic Headless `storageState` Auto-Refresh (ZERO IdP-specific code!)
// ---------------------------------------------------------------------------

/** R3-H-6: the unattended refresher context blocks service workers and never bypasses CSP/TLS or the proxy. */
async function newRefreshBrowserContext(
  browser: PlaywrightBrowserLike,
  storageState: PlaywrightStorageState,
  proxy: EgressLoopbackProxy,
): Promise<PlaywrightContextLike> {
  return await newHardenedBrowserContext(browser, {
    storageState,
    ignoreHTTPSErrors: false,
    javaScriptEnabled: true,
    bypassCSP: false,
    serviceWorkers: 'block',
    proxy: proxy.proxyConfig,
  })
}

/**
 * Load a persisted Playwright `storageState` into a fresh headless Chromium context routed
 * through `EgressGateway.createLoopbackProxy`, navigate to `targetOrigin + verifyPath`, wait
 * briefly so the app's own JS SDK rotates any short-lived JWT/session cookies, persist the
 * refreshed `storageState` back to disk (`0600`), and return fresh `MintedPersonaSession` material.
 * Runs `browser-session-auth-refresh.ts` through the facade-owned strict egress/scope guards.
 */
export async function refreshBrowserSession(
  options: RefreshBrowserSessionOptions,
): Promise<RefreshedBrowserSession> {
  // R3-08: the host is built here (not a module const) so the strict egress/scope guards stay directly
  // AST-reachable from this production entry (`resolveAuthOriginPolicy` -> `createAuthLoopbackProxy`).
  const host: BrowserSessionRefreshHost = Object.freeze({
    resolveAuthOriginPolicy,
    createAuthBrowserProxy,
    installAuthContextGuards,
    launchDefaultBrowserSessionChromium,
    newRefreshBrowserContext,
    DEFAULT_REFRESH_SETTLE_MS,
    DEFAULT_REFRESH_TIMEOUT_MS,
  })
  return await refreshBrowserSessionWith(host, options)
}
