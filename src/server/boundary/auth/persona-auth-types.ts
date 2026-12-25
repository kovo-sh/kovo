/**
 * Persona-auth shared types: the error taxonomy, authentication results, the minimal Playwright surfaces the
 * browser login strategy drives, session-pool contracts, and the manager primitives
 * (`PersonaAuthStrategyDeps`) that the strategy modules call back into. Re-exported unchanged by the
 * `persona-auth.ts` facade.
 */

import type { AuthOriginPolicy } from './auth-origin-policy.ts'
import type {
  BrowserSessionChromiumLaunchOptions,
  PlaywrightBrowserLike,
} from './browser-session-auth.ts'
import type { EgressLoopbackProxy, EgressPolicy } from '../egress/gateway.ts'
import type { VirtualUpstreamMap } from '../egress/gateway-virtual-upstream.ts'
import type { GlobalKillSwitch } from '../../kill-switch.ts'
import type { IsolatedPersonaTarget } from '../../broker-session-isolation.ts'
import type {
  MintedPersonaSession,
  PersonaCookieRecord,
  PersonaStorageSnapshot,
  ResolvedPersona,
} from '../custody/vault.ts'
import type { PersonaLoginAdapter } from '../../../domain.ts'
import type { ScopePolicy } from '../../core/scope/policy.ts'
import type { SignInObservation } from './sign-in-observation.ts'
import type { SignInResponse, SignInTimers } from './sign-in-page-activity.ts'
import type { PlaywrightCdpSession } from '../browser/launch.ts'
import { brandAcrossModuleCopies } from '../../core/js/module-copy-brand.ts'

export type PersonaAuthErrorCode =
  | 'CAPTCHA_DETECTED'
  | 'MFA_REQUIRED'
  | 'INVALID_CREDENTIALS'
  | 'UNSUPPORTED_ADAPTER'
  /** Kovo's credential origin policy refused the destination before any credential left the host. */
  | 'ORIGIN_REFUSED'
  /** The app or its identity provider throttled the sign-in ({@link PersonaRateLimitedError}). */
  | 'RATE_LIMITED'
  | 'AUTH_FAILED'

/**
 * A typed sign-in failure. The auth manager that throws it and the RPC handler that reads it live in different module
 * copies of one server process, so `instanceof` answers from a process-wide tag (`module-copy-brand.ts`).
 */
export class PersonaAuthError extends Error {
  static {
    brandAcrossModuleCopies(this, 'PersonaAuthError')
  }

  readonly code: PersonaAuthErrorCode
  /** What a browser sign-in saw when it failed (`sign-in-observation.ts`); null for every other sign-in. */
  readonly observation: SignInObservation | null

  constructor(
    code: PersonaAuthErrorCode,
    message: string,
    observation: SignInObservation | null = null,
  ) {
    super(message)
    this.name = 'PersonaAuthError'
    this.code = code
    this.observation = observation
  }
}

/** A throttled sign-in: nothing was learned about the credentials; `retryAfterSec` is the wait the server asked for. */
export class PersonaRateLimitedError extends PersonaAuthError {
  static {
    brandAcrossModuleCopies(this, 'PersonaRateLimitedError')
  }

  /** Seconds the server asked to wait; null when it named no wait. */
  readonly retryAfterSec: number | null

  constructor(
    message: string,
    retryAfterSec: number | null,
    observation: SignInObservation | null = null,
  ) {
    super('RATE_LIMITED', message, observation)
    this.retryAfterSec = retryAfterSec
  }
}

/**
 * Adapter session renewer. `recovery` tells the run refresher what a rejection leaves: `credential_login` — the
 * renewer is a distinct grant (e.g. a refresh-token POST), so a full credential login can still recover; `none` — the
 * renewer already repeats the adapter's own login/re-mint, so the rejection is surfaced without a duplicate attempt.
 * `'unchanged'` = a local credential re-read found the bytes already served: nothing was renewed upstream.
 */
export type PersonaSessionRenewer = ((signal?: AbortSignal) => Promise<void | 'unchanged'>) & {
  readonly recovery: 'credential_login' | 'none'
}

export interface AuthenticateResult {
  personaId: string
  handle: string
  /** The universal adapter that minted the session, or `import` for an operator storageState/HAR import. */
  adapterUsed: PersonaLoginAdapter | 'import'
  headerType: 'cookie' | 'bearer' | 'header'
  /** Adapters compute these conditionally; `undefined` means "not applicable" (no expiry / no refresh loop). */
  expiresAt?: number | undefined
  refreshIntervalSec?: number | undefined
  refresh?: PersonaSessionRenewer | undefined
  /**
   * URLs the signed-in page itself `GET` and was answered `2xx` on (`signed-in-page-gets.ts`); empty for a sign-in that
   * drove no page.
   */
  pageGets: readonly string[]
  /** Composite v6 session (cookies/headers/storage bundle) for per-worker clone seeding. */
  session?: MintedPersonaSession
}

export interface PlaywrightFormCookie {
  name: string
  value: string
  domain: string
  path?: string
  httpOnly?: boolean
  secure?: boolean
  sameSite?: 'Strict' | 'Lax' | 'None'
  /** The top-level site a CHIPS `Partitioned` cookie is keyed to (Chromium); absent for an unpartitioned cookie. */
  partitionKey?: string
  /** Playwright expresses cookie expiry in seconds. */
  expires?: number
}

export interface PlaywrightFormLocator {
  count(): Promise<number>
  first(): PlaywrightFormLocator
  /** Playwright `locator.and`: matches of both locators (the submit choice intersects with `getByRole`). */
  and(other: PlaywrightFormLocator): PlaywrightFormLocator
  /** Playwright `locator.filter({ visible: true })`: only the visible matches. */
  filter(options: { visible: true }): PlaywrightFormLocator
  isVisible?(options?: { timeout?: number }): Promise<boolean>
  /** Playwright `locator.waitFor`: resolves once the first match reaches `state`, rejects on `timeout`. */
  waitFor(options: {
    state: 'attached' | 'detached' | 'visible' | 'hidden'
    timeout: number
  }): Promise<void>
  fill(value: string, options?: { timeout?: number }): Promise<void>
  /** Playwright `locator.hover`: waits, like a click, until the control is there, still and uncovered. */
  hover?(options?: { timeout?: number }): Promise<void>
  click(options?: { timeout?: number }): Promise<void>
  press(key: string, options?: { timeout?: number }): Promise<void>
}

export interface PlaywrightFormPage {
  goto(
    url: string,
    options?: { waitUntil?: 'load' | 'domcontentloaded' | 'networkidle'; timeout?: number },
  ): Promise<unknown>
  waitForTimeout(ms: number): Promise<void>
  waitForLoadState?(
    state: 'load' | 'domcontentloaded' | 'networkidle',
    options?: { timeout?: number },
  ): Promise<void>
  url(): string
  locator(selector: string): PlaywrightFormLocator
  /** Playwright `page.getByRole`: accessible, non-hidden buttons (the sign-in submit choice). */
  getByRole(role: 'button', options: { disabled: false }): PlaywrightFormLocator
  frames?(): Array<{ url(): string }>
  mainFrame?(): unknown
  /** Playwright page events: the auth wire observer records `response` custody exchanges through it. */
  on?(event: string, listener: (...args: unknown[]) => void): void
  evaluate<T>(fn: () => T | Promise<T>): Promise<T>
  close(): Promise<void>
}

/**
 * What a completed browser sign-in does with its signed-in page before the browser closes: nothing, or one step on that
 * page (`persona-checkout.ts`). The step reports its own outcome and never throws: the session is already captured.
 */
export type AfterSignIn =
  | { readonly kind: 'close' }
  | { readonly kind: 'use_page'; readonly run: (page: PlaywrightFormPage) => Promise<void> }

export const CLOSE_AFTER_SIGN_IN: AfterSignIn = Object.freeze({ kind: 'close' })

export interface PlaywrightFormRoute {
  request(): {
    url(): string
    method?(): string
    resourceType?(): string
    headers?(): Record<string, string>
    postDataBuffer?(): Buffer | null
    isNavigationRequest?(): boolean
    /** Playwright `request.frame()`: throws while the navigating page has no frame yet. */
    frame?(): { parentFrame(): unknown; page?(): unknown }
    allHeaders?(): Promise<Record<string, string>>
  }
  abort(errorCode?: string): Promise<void>
  continue(): Promise<void>
  fulfill?(options: {
    status?: number
    contentType?: string
    headers?: Record<string, string>
    body?: string | Buffer
  }): Promise<void>
}

export interface PlaywrightFormContext {
  route(url: string, handler: (route: PlaywrightFormRoute) => Promise<void> | void): Promise<void>
  addInitScript?(script: string | (() => void)): Promise<void>
  routeWebSocket?(
    url: string,
    handler: (ws: {
      url(): string
      close(options?: { code?: number; reason?: string }): Promise<void> | void
      connectToServer?(): Promise<void> | void
    }) => Promise<void> | void,
  ): Promise<void>
  newPage(): Promise<PlaywrightFormPage>
  /** The browser-wide and the page's own CDP sessions the sign-in gate judges writes by (`sign-in-cdp-gate.ts`). */
  browser?(): {
    newBrowserCDPSession(): Promise<Pick<PlaywrightCdpSession, 'send' | 'on' | 'detach'>>
  } | null
  newCDPSession?(page: PlaywrightFormPage): Promise<Pick<PlaywrightCdpSession, 'send' | 'on'>>
  /** Playwright context events: how the driver knows what its page is still doing (`sign-in-page-activity.ts`). */
  on?: {
    (
      event: 'request' | 'requestfinished' | 'requestfailed',
      listener: (request: ReturnType<PlaywrightFormRoute['request']>) => void,
    ): void
    (event: 'response', listener: (response: SignInResponse) => void): void
  }
  cookies(urls?: string | string[]): Promise<PlaywrightFormCookie[]>
  close(): Promise<void>
}

export interface PlaywrightFormBrowserLike {
  newContext(options?: Record<string, unknown>): Promise<PlaywrightFormContext>
  close(): Promise<void>
}

export interface ValidatedCredentialTarget {
  url: URL
  addresses: string[]
  exactAllowlisted: boolean
  /** Exactly allowlisted lab origin under a `local_lab` grant (`isLabCredentialOrigin`): plaintext + lab address. */
  labOrigin: boolean
}

/**
 * Plaintext credential custody of one sign-in: `local_lab` only when the persona's project is `local-lab` on a
 * lab-enabled server (`KOVO_ALLOW_LOCAL_LAB=1`); even then plaintext reaches only exactly allowlisted lab origins
 * (`isLabCredentialOrigin`). Every other project is `https_only`.
 */
export type CredentialPlaintextGrant = 'https_only' | 'local_lab'

/** Where a credential may be sent: the persona origin allowlist plus the sign-in's plaintext grant. */
export interface CredentialTargetScope {
  readonly allowlist: readonly string[]
  readonly plaintext: CredentialPlaintextGrant
}

declare const credentialGenerationBrand: unique symbol

/** Pool generation of one shared persona credential (the pool issues them from `1`). */
export type CredentialGeneration = number & { readonly [credentialGenerationBrand]: true }

export const credentialGeneration = (generation: number): CredentialGeneration =>
  generation as CredentialGeneration

/**
 * A credential no pool clone served (a static or vault-read persona). Nothing shows it is older than the pool's current
 * one, so its rejection is handled as a rejection of the current credential, and its success vouches for none.
 */
export const UNATTRIBUTED_GENERATION = credentialGeneration(0)

/**
 * Why a shared persona credential is renewed. An `expiry` always names the generation the rejected request carried, so
 * a request sent under a replaced credential is told apart from a rejection of the current one.
 */
export type RefreshTrigger =
  | { readonly kind: 'expiry'; readonly servedGeneration: CredentialGeneration }
  | {
      readonly kind: 'forced_remint'
      readonly reason: 'preflight_expired' | 'periodic_cadence' | 'state_restore_invalidation'
    }

/** One upstream renewal committed to a run's pool entry (never an out-of-band `rotate()`). */
export interface PersonaPoolRotation {
  readonly handle: string
  readonly generation: CredentialGeneration
  readonly session: MintedPersonaSession
  readonly trigger: RefreshTrigger
}

/**
 * Outcome of one coordinated `PersonaSessionPool` refresh request. `refreshed` goes to the ONE caller that started the
 * renewal; `unchanged`: the renewer re-read the same credential bytes; `aborted`: this caller detached, or the renewal
 * was cancelled with its run.
 */
export type PersonaSessionRefreshOutcome =
  | 'refreshed'
  | 'already-fresh'
  | 'unchanged'
  | 'aborted'
  | 'paced'
  | 'circuit-open'
  | 'failed'
  | 'logged-out'
  | 'unknown'

export interface PersonaSessionRefreshOptions {
  /** This caller's own cancellation: it detaches the caller, never the renewal. */
  signal?: AbortSignal | undefined
}

export interface PersonaSessionPoolOptions {
  /** Minimum interval between successful upstream refreshes for the same entry (default 5_000 ms). */
  minRefreshIntervalMs?: number
  /** Base exponential backoff after a failed refresh (default 2_000 ms). */
  failureBackoffBaseMs?: number
  /** Maximum exponential backoff cap after repeated failures (default 60_000 ms). */
  failureBackoffMaxMs?: number
  /** Consecutive failures before opening the circuit breaker (default 3). */
  circuitBreakerThreshold?: number
  /** How long the circuit breaker stays open before a half-open probe (default 60_000 ms). */
  circuitBreakerOpenMs?: number
  /** Injectable clock for deterministic tests. */
  now?: () => number
}

export interface PersonaSessionRegistration {
  session: MintedPersonaSession
  allowlist: readonly string[]
  /** Upstream renewer (adapter refresh closure or full re-authentication), bound to its run's own cancellation. */
  refresh?: () => Promise<MintedPersonaSession | 'unchanged' | null>
  /** Optional run namespace so concurrent runs sharing a handle never overwrite each other. */
  runId?: string
  /** Optional tenant scope for kill-switch enforcement on background/on-demand refreshes. */
  tenantId?: string | null
  /** Optional callback invoked when an upstream refresh fails. */
  onRefreshError?: (error: unknown) => void
}

export interface PersonaSessionClone {
  readonly id: string
  readonly handle: string
  readonly runId?: string
  /** Shared credential generation this clone has observed for 401 dedup. */
  readonly generation: number
  /** Credential generation most recently served by this clone's header/cookie/storage accessors. */
  readonly servedGeneration: number
  /** Live generation currently active in the owning pool entry. */
  readonly poolGeneration: number
  /** Synchronize `servedGeneration` to the owning pool entry's current generation. */
  syncServedGeneration(): number
  isLoggedOut(): boolean
  /** Headers (incl. scoped `Cookie`) for one origin, or null when outside the allowlist. */
  headersFor(origin: string): Record<string, string> | null
  storageFor(origin: string): PersonaStorageSnapshot | null
  cookiesFor(origin: string): PersonaCookieRecord[]
  /** Rotate this clone's cookie jar only (a logout/token-swap probe never touches siblings). */
  applySetCookie(origin: string, setCookieLines: readonly string[]): void
  /** Report a 401/403/login-redirect expiry from this clone; deduped across siblings into one upstream refresh. */
  reportUnauthorized(
    observedGeneration?: number,
    options?: PersonaSessionRefreshOptions,
  ): Promise<PersonaSessionRefreshOutcome>
  /** Drop this clone's credentials without invalidating the shared session. */
  logout(): void
  dispose(): void
}

/**
 * Who may stop a run's persona refreshers: `'run'` is run-scoped teardown (disposal, session close, a successor
 * start superseding its predecessor); an `AbortSignal` stops them only while the start call that registered with
 * that signal still owns the run's entry, so a superseded start settling late never tears down its successor.
 */
export type RunRefresherStopScope = 'run' | AbortSignal

export interface RunRefresherControllerEntry {
  controller: AbortController
  /** Owner token of the registering start call (its caller's signal, else its own controller's signal). */
  owner: AbortSignal
  releaseKillSwitch: () => void
  releaseOuterSignal?: (() => void) | undefined
  personas?: Map<string, IsolatedPersonaTarget>
}

/** Storage handle a run-scoped persona target carries (`IsolatedPersonaTarget.storage`). */
export type PersonaAuthStore = IsolatedPersonaTarget['storage']

/**
 * Manager-owned primitives the extracted login strategies call back into. `PersonaAuthManager` builds one
 * frozen instance whose methods are late-bound to the manager, so every strategy keeps the exact transport,
 * kill-switch, and egress behaviour of the manager that dispatched it.
 */
export interface PersonaAuthStrategyDeps {
  readonly killSwitch: GlobalKillSwitch
  readonly timeoutMs: number
  readonly signInTimers: SignInTimers
  readonly resolveHost: (hostname: string) => Promise<string[]>
  readonly launchBrowser: (
    pinnedHosts?: ReadonlyMap<string, readonly string[]>,
  ) => Promise<PlaywrightFormBrowserLike>
  readonly launchBrowserSession:
    | ((opts: BrowserSessionChromiumLaunchOptions) => Promise<PlaywrightBrowserLike>)
    | undefined
  /** Operator-facing MFA abort copy (owned by the facade beside its remediation guidance). */
  readonly mfaAbortMessage: (email: string) => string
  assertCredentialTarget(
    rawUrl: string,
    scope: CredentialTargetScope,
    label: string,
    options?: { requireResolution?: boolean },
  ): Promise<ValidatedCredentialTarget>
  credentialFetch(
    url: string,
    init: RequestInit,
    target: ValidatedCredentialTarget,
    signal?: AbortSignal,
    timeoutMs?: number,
    tenantId?: string | null,
  ): Promise<Response>
  finishSession(
    sessionPath: string | undefined,
    session: MintedPersonaSession,
    persist: boolean,
  ): MintedPersonaSession
  /** Fresh-DNS connect safety of a form-login browser origin under `policy` (loopback/lab grants per origin). */
  browserHostSafety(
    origin: string,
    policy: AuthOriginPolicy,
  ): Promise<{ safe: boolean; addresses: string[] }>
  createFormLoopbackProxy(params: {
    policy: AuthOriginPolicy
    pinnedHosts: ReadonlyMap<string, readonly string[]>
    /** The lab vendor relay's upstreams (`browser/lab-vendor-relay.ts`); empty outside a lab sign-in. */
    labVendorUpstreams: VirtualUpstreamMap
    /** Every request the proxy refused during this sign-in (`sign-in-blocked-requests.ts`). */
    onDenied: NonNullable<EgressPolicy['onDenied']>
  }): Promise<EgressLoopbackProxy>
  resolveBrowserRefresherHostInputs(
    storage: PersonaAuthStore,
    projectId: string,
    persona: ResolvedPersona,
    approvedIdpOrigins?: readonly string[],
    explicitRunId?: string,
  ): { scopePolicy: ScopePolicy; modifiedPaths: string[] }
}
