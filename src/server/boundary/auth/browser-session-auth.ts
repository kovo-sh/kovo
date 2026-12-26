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
 *      Chromium cleanly, and returns a storable `CaptureSnapshot`.
 *    - Enforces strict TTL (default & max 5 min), single-use session IDs, and guaranteed cleanup.
 *
 * 2. Generic Headless `storageState` Auto-Refresh (`refreshBrowserSession`):
 *    - Loads the persisted `storageState` into a fresh headless Playwright context routed through
 *      `EgressGateway.createLoopbackProxy`.
 *    - Navigates to the admitted verify URL (`admitRefreshTarget`) and waits for the page to fall silent
 *      so the app's own client-side JS SDK automatically refreshes short-lived JWTs/cookies.
 *    - Captures updated cookies + `localStorage` + observed `Authorization` headers, atomically
 *      persists the updated `CaptureSnapshot` back to disk (`0600`), and returns fresh
 *      `MintedPersonaSession` material.
 *
 * Module layout: this file is the import surface. Setup and teardown of the browser live in `auth-browser-session.ts` over
 * the driver types of `auth-browser-driver.ts`; egress/scope verdicts in `auth-origin-policy.ts` (one policy per
 * `AuthEgressProfile`); request/header/bearer observation in `auth-wire-observer.ts`. Siblings: `-types.ts` (shared
 * types), `-interactive.ts` (navigation error surfacing + origin classification), `-capture.ts` (capture session runner),
 * `-capture-input.ts` (CDP mouse/keyboard forwarding), `-escrow.ts` (capture escrow + capture registry), `-persona.ts`
 * (persona persistence), and `-refresh.ts` (refresh-target admission + unattended `storageState` refresh).
 */
import type { ScopePolicy } from '../../core/scope/policy.ts'
import type { AuthBrowserDriver } from './auth-browser-driver.ts'
import type { SignInGeneration } from './issued-session-header-proof.ts'
import type {
  BrowserSessionChromiumLaunchOptions,
  CaptureSessionState,
} from './browser-session-auth-types.ts'

export { formatChromiumSandboxError as formatChromiumSandboxLaunchError } from '../browser/launch.ts'
export type {
  CaptureSnapshot,
  PlaywrightStorageCookie,
  PlaywrightStorageOrigin,
  PlaywrightStorageState,
} from '../custody/vault.ts'
export type { CaptureKeyInput, CaptureMouseInput } from './browser-session-auth-capture-input.ts'
export { startInteractiveLoginCapture } from './browser-session-auth-capture.ts'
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
  classifyInteractiveCapturedOrigins,
  formatInteractiveNavigationError,
  summarizeCapture,
} from './browser-session-auth-interactive.ts'
export { wwwSiblingOrigin } from './auth-origin-policy.ts'
export {
  admitRefreshTarget,
  isVerifyPathModifiedByRun,
  refreshBrowserSession,
} from './browser-session-auth-refresh.ts'
export type { AdmittedRefreshTarget } from './browser-session-auth-refresh.ts'
export type {
  BrowserSessionChromiumLaunchOptions,
  BrowserSessionRefreshBlockedCode,
  CaptureSessionState,
  CaptureStreamEvent,
  CaptureSummary,
  EscrowedCapture,
  InteractiveCaptureMetadata,
  InteractiveLoginCaptureSession,
  RefreshBrowserSessionOptions,
  RefreshedBrowserSession,
  ScreencastFrame,
} from './browser-session-auth-types.ts'
export { BrowserSessionRefreshBlockedError } from './browser-session-auth-types.ts'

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
  /** The first half of a pair: an earlier capture of the SAME account that asked for a second sign-in. */
  firstSignIn?: SignInGeneration | undefined
  /** Max capture session lifetime in ms (default & hard cap: 5 minutes). */
  ttlMs?: number
  viewport?: { width: number; height: number }
  jpegQuality?: number
  /** Optional callback invoked when the capture transitions to expired/canceled/completed. */
  onClosed?: (id: string, state: CaptureSessionState) => void
  /** Injectable browser launcher / DNS resolver for deterministic testing. */
  launchBrowser?: (opts: BrowserSessionChromiumLaunchOptions) => Promise<AuthBrowserDriver>
  resolveHost?: (hostname: string) => Promise<string[]>
}
