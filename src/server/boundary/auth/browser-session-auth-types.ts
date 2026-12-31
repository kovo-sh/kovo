/**
 * Shared browser-session auth types: CDP screencast stream, capture session surface, and
 * refresh options/results (split from `browser-session-auth.ts`).
 */
import type { AuthBrowserDriver } from './auth-browser-driver.ts'
import type { AuthContainment } from './auth-loopback-proxy.ts'
import type { AdmittedRefreshTarget } from './browser-session-auth-refresh.ts'
import type { EndSignInWrites } from './sign-in-marks.ts'
import type { SignInTimers } from './sign-in-page-activity.ts'
import { brandAcrossModuleCopies } from '../../core/js/module-copy-brand.ts'
import type { PlaywrightChromiumLaunchOptions } from '../browser/launch.ts'
import type { CustodyHeaderMap } from '../custody/vault-bundle.ts'
import type { SignInHeaderCustody } from '../custody/custody-manifest-schema.ts'
import type { ObservedCustodyManifest } from '../custody/vault-types.ts'
import type { SignInGeneration } from './issued-session-header-proof.ts'
import type {
  CaptureSnapshot,
  MintedPersonaSession,
  PlaywrightStorageState,
} from '../custody/vault.ts'
import type { CaptureKeyInput, CaptureMouseInput } from './browser-session-auth-capture-input.ts'

export type BrowserSessionChromiumLaunchOptions = Readonly<PlaywrightChromiumLaunchOptions>

export type BrowserSessionRefreshBlockedCode =
  | 'VERIFY_PATH_MODIFIED'
  | 'SCOPE_POLICY_REQUIRED'
  | 'VERIFY_PATH_REQUIRED'
  | 'TARGET_NOT_ADMITTED'

export class BrowserSessionRefreshBlockedError extends Error {
  static {
    brandAcrossModuleCopies(this, 'BrowserSessionRefreshBlockedError')
  }
  readonly code: BrowserSessionRefreshBlockedCode

  constructor(message: string, code: BrowserSessionRefreshBlockedCode = 'VERIFY_PATH_MODIFIED') {
    super(message)
    this.name = 'BrowserSessionRefreshBlockedError'
    this.code = code
  }
}

export interface ScreencastFrame {
  /** Base64-encoded JPEG image frame. */
  data: string
  width: number
  height: number
  timestamp: number
  url: string
  title?: string
}

export type CaptureStreamEvent =
  | { type: 'frame'; frame: ScreencastFrame }
  | { type: 'url'; url: string }
  | { type: 'error'; message: string; url?: string }
  | { type: 'status'; state: CaptureSessionState; reason?: string }

export interface InteractiveCaptureMetadata {
  verifyOrigin: string
  verifyPath: string
  capturedAppOrigins: string[]
  capturedIdpOrigins: string[]
}

export type CaptureSessionState = 'active' | 'completed' | 'canceled' | 'expired'

export interface InteractiveLoginCaptureSession {
  readonly id: string
  readonly projectId: string
  readonly targetOrigin: string
  readonly createdAt: number
  readonly expiresAt: number
  readonly viewport: { width: number; height: number }
  readonly state: CaptureSessionState
  currentUrl(): string
  lastError(): string | null
  latestFrame(): ScreencastFrame | null
  captureMetadata(): InteractiveCaptureMetadata
  subscribe(listener: (event: CaptureStreamEvent) => void): () => void
  dispatchMouse(input: CaptureMouseInput): Promise<void>
  dispatchKey(input: CaptureKeyInput): Promise<void>
  navigate(url: string): Promise<{ url: string }>
  completeCapture(): Promise<CaptureSnapshot>
  /** After completion: this sign-in's header values when only a second sign-in of the same account can judge them. */
  needsSecondSignIn(): SignInGeneration | null
  cancelCapture(): Promise<void>
  dispose(): Promise<void>
}

export interface RefreshBrowserSessionOptions {
  /** The only way in: `admitRefreshTarget` judged its scope policy and its verify path against the active run. */
  target: AdmittedRefreshTarget
  /** Halts the refresh proxy; the caller also binds the same switch to `signal`, which closes the browser. */
  containment: AuthContainment
  /** Timer source of the settle's quiet window. */
  timers: SignInTimers
  /** The mark of this sign-in on the scans it may disturb, naming who asked for it (`sign-in-marks.ts`). */
  beginWrites: (origins: Iterable<string>) => EndSignInWrites
  storageState: PlaywrightStorageState
  /** Allowlisted origins for scoping extracted cookies/headers/storage (defaults to [targetOrigin]). */
  originAllowlist?: readonly string[]
  /** Explicit, operator-approved IdP origins (from login/IdP config — NEVER "any public HTTPS"). */
  idpOrigins?: readonly string[]
  /** Login-capture custody manifest: exact `(origin, method, path)` minters the refresher may replay. */
  custodyManifest?: ObservedCustodyManifest | undefined
  /** Operator-declared renewal endpoint: the one write the refresher may send that no capture observed. */
  refreshUrl?: string | undefined
  /** The headers the capture proved to be the session: the refresh follows their rotation. */
  headerCustody?: SignInHeaderCustody | undefined
  /**
   * Opt-in to preserve third-party cookies outside allowed persona + IdP origins when seeding
   * the refresher context (default `false`: third-party cookies are stripped fail-closed).
   */
  allowThirdPartyCookies?: boolean
  loginUrl?: string | undefined
  /** Longest wait after page load for the client-side JS SDK to rotate its tokens and fall silent (default 4000ms). */
  settleMs?: number
  /** Navigation timeout in ms (default 20_000). */
  timeoutMs?: number
  /** Previously observed auth headers from capture/prior refresh. */
  priorObservedHeaders?: CustodyHeaderMap | undefined
  /** Previously observed per-origin auth headers (preserved across refreshes). */
  priorObservedHeadersByOrigin?: Record<string, Record<string, string>> | undefined
  /** The persona's credential file: the refreshed state is committed to its session snapshot (mode 0600). */
  persistCredentialPath?: string
  /** Vault revocation-epoch check: a revoked persona is a `dead` liveness verdict, never `refreshed`. */
  isRevoked?: () => boolean
  signal?: AbortSignal | undefined
  /** Injectable browser launcher / DNS resolver for deterministic testing. */
  launchBrowser?: (opts: BrowserSessionChromiumLaunchOptions) => Promise<AuthBrowserDriver>
  resolveHost?: ((hostname: string) => Promise<string[]>) | undefined
}

export interface RefreshedBrowserSession {
  session: MintedPersonaSession
  capture: CaptureSnapshot
  cookiesCount: number
  observedHeaders: CustodyHeaderMap
  expiresAt?: number
}

// ---------------------------------------------------------------------------
// Server-Side Capture Escrow (Single-Use captureToken, Project-Bound, 5m TTL)
// ---------------------------------------------------------------------------

export interface CaptureSummary {
  targetOrigin: string
  capturedAt: number
  cookieCount: number
  originCount: number
  /** Safe non-secret list of origins present in storageState (never localStorage values). */
  origins: string[]
  /** Safe non-secret list of observed auth header names (never header values). */
  headerNames: string[]
  hasAuthorizationHeader: boolean
  /** Exact signed-in origin captured when the operator completed login. */
  verifyOrigin: string
  /** Exact signed-in pathname (+ query) captured when the operator completed login. */
  verifyPath: string
  /** First-party app origins visited during interactive sign-in. */
  capturedAppOrigins: string[]
  /** Auth/IdP origins visited or used during interactive sign-in (operator-approved). */
  capturedIdpOrigins: string[]
  /** The app also sends headers one sign-in cannot tell from a selector: they are not saved until a second capture. */
  needsSecondSignIn: boolean
}

export interface EscrowedCapture {
  readonly captureToken: string
  readonly projectId: string
  readonly expiresAt: number
  readonly summary: CaptureSummary
}
