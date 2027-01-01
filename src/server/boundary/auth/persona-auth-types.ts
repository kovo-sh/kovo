/**
 * Persona-auth shared types: the error taxonomy, authentication results, session-pool contracts, and the manager primitives
 * (`PersonaAuthStrategyDeps`) that the strategy modules call back into. Re-exported unchanged by the
 * `persona-auth.ts` facade.
 */

import { assertNever } from '../../../shared/run-status.ts'
import type { AuthOriginPolicy } from './auth-origin-policy.ts'
import type { AuthBrowserDriver, AuthBrowserPage } from './auth-browser-driver.ts'
import type { BrowserSessionChromiumLaunchOptions } from './browser-session-auth-types.ts'
import type { EgressLoopbackProxy, EgressPolicy } from '../egress/gateway.ts'
import type { VirtualUpstreamMap } from '../egress/gateway-virtual-upstream.ts'
import type { ChangeTurns } from '../egress/lab-firestore-turns.ts'
import type { GlobalKillSwitch } from '../../kill-switch.ts'
import type { IsolatedPersonaTarget } from './isolated-mint-target.ts'
import type { EndSignInWrites } from './sign-in-marks.ts'
import type {
  MintedPersonaSession,
  PersonaCookieRecord,
  PersonaStorageSnapshot,
  ResolvedPersona,
} from '../custody/vault.ts'
import type { PersonaSignIn } from '../custody/lab-sign-in-providers.ts'
import type { PersonaLoginAdapter, PersonaLoginConfig } from '../../../domain.ts'
import type { ScopePolicy } from '../../core/scope/policy.ts'
import type { AccountAnswer } from './account-answers.ts'
import type { HeldBackRequest, SignInObservation, UnopenedPage } from './sign-in-seen.ts'
import type { SignInTimers } from './sign-in-page-activity.ts'
import type { LoginRequestPurpose } from '../../observability/run-timeline-tracer.ts'
import { brandAcrossModuleCopies } from '../../core/js/module-copy-brand.ts'
import type { Result } from '../../core/fx/result.ts'

/** Whether a sign-in browser may connect to a host, and the addresses the host has now. */
export interface HostSafety {
  readonly safe: boolean
  readonly addresses: readonly string[]
}

/** The lookup of the host failed, so its addresses are not known. */
export interface HostLookupFailure {
  readonly kind: 'dns_failed'
  readonly reason: string
}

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
 * The app or its sign-in provider could not be reached when the session had to be renewed. Nobody judged the account, and a new
 * sign-in needs the same address: the renewal is tried again, and the password stays where it is.
 */
export class PersonaUnreachableError extends PersonaAuthError {
  static {
    brandAcrossModuleCopies(this, 'PersonaUnreachableError')
  }

  constructor(message: string) {
    super('AUTH_FAILED', message)
  }
}

/**
 * Adapter session renewer. `recovery` tells the run refresher what a rejection leaves: `credential_login` — the
 * renewer is a distinct grant (e.g. a refresh-token POST), so a full credential login can still recover; `none` — the
 * renewer already repeats the adapter's own login/re-mint, so the rejection is surfaced without a duplicate attempt.
 * `'unchanged'` = a local credential re-read found the bytes already served: nothing was renewed upstream.
 */
export type PersonaSessionRenewer = ((
  signal?: AbortSignal,
  /** Why the session is renewed; without a word the credential in use counts as refused. */
  trigger?: RefreshTrigger,
) => Promise<void | 'unchanged'>) & {
  readonly recovery: 'credential_login' | 'none'
  /**
   * When the session has to be renewed next, asked anew after each renewal; absent: at `refreshIntervalSec`. `lookNow` is called
   * when its page received something new before that.
   */
  readonly nextRenewalAtMs?: (lookNow: () => void) => number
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
  /** Requests of the signed-in page whose answer named the account (`account-answers.ts`); empty as for `pageGets`. */
  accountAnswers: readonly AccountAnswer[]
  /** What Kovo kept the page of the sign-in from sending although the account signed in; empty as for `pageGets`. */
  heldBack: readonly HeldBackRequest[]
  /** The last page of the browser that signed in, when it did not open; null when it did, and for a sign-in that drove no page. */
  unopenedPage: UnopenedPage | null
  /** Composite v6 session (cookies/headers/storage bundle) for per-worker clone seeding. */
  session?: MintedPersonaSession
}

/**
 * What a completed browser sign-in does with its signed-in page before the browser closes: nothing, or one step on that
 * page (`persona-checkout.ts`). The step reports its own outcome and never throws: the session is already captured.
 * `keep_open`: a session that ends by itself is renewed by its own page (`signed-in-page.ts`), so the browser stays until
 * `until` aborts or the kill switch trips; any other closes. `changedByRun`: the page is not opened again at that address.
 */
export type AfterSignIn =
  | { readonly kind: 'close' }
  | {
      readonly kind: 'keep_open'
      readonly until: AbortSignal
      readonly changedByRun: (url: URL) => boolean
    }
  | { readonly kind: 'use_page'; readonly run: (page: AuthBrowserPage) => Promise<void> }

export const CLOSE_AFTER_SIGN_IN: AfterSignIn = Object.freeze({ kind: 'close' })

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

/**
 * Aborted once a request of the scan, which needs a session and waits for it, asks for a sign-in: at its start, or when it joins one that
 * the clock began.
 */
export type RequestAsks = AbortSignal

/** Whether a request waits for the renewal that `trigger` asks for, and not only the clock. */
export function asksForRequest(trigger: RefreshTrigger): boolean {
  if (trigger.kind === 'expiry') return true
  switch (trigger.reason) {
    case 'preflight_expired':
    case 'periodic_cadence':
      return false
    case 'state_restore_invalidation':
      return true
    default:
      return assertNever(trigger.reason, 'RefreshTrigger')
  }
}

/** One new login of a run's pool entry: a sign-in or an upstream renewal (never an out-of-band `rotate()`). */
export interface PersonaPoolRotation {
  readonly handle: string
  readonly generation: CredentialGeneration
  readonly session: MintedPersonaSession
  readonly trigger: RefreshTrigger | { readonly kind: 'sign_in' }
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
  refresh?: (
    trigger: RefreshTrigger,
    requestAsks: RequestAsks,
  ) => Promise<MintedPersonaSession | 'unchanged' | null>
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
  ) => Promise<AuthBrowserDriver>
  readonly launchBrowserSession:
    | ((opts: BrowserSessionChromiumLaunchOptions) => Promise<AuthBrowserDriver>)
    | undefined
  /** Operator-facing MFA abort copy (owned by the facade beside its remediation guidance). */
  readonly mfaAbortMessage: (email: string) => string
  assertCredentialTarget(
    rawUrl: string,
    scope: CredentialTargetScope,
    label: string,
    options?: { requireResolution?: boolean },
  ): Promise<ValidatedCredentialTarget>
  /** `AuthBrowserPorts.beginWrites` where this login's requests go: the live target, or its lab fork. */
  readonly beginWrites: (origins: Iterable<string>) => EndSignInWrites
  /** A request that may write has its mark until it is answered (`sign-in-marks.ts`). */
  credentialFetch(
    url: string,
    init: RequestInit,
    target: ValidatedCredentialTarget,
    /** Why this request is sent, for the run timeline; it never changes what goes on the wire. */
    purpose: LoginRequestPurpose,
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
  ): Promise<Result<HostSafety, HostLookupFailure>>
  createFormLoopbackProxy(params: {
    /** The project's tenant: a trip of its kill switch severs the proxy. */
    tenantId: string | null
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

/** Email+password login request (browser login or headless `json`). */
export interface CredentialAuthRequest {
  readonly persona: ResolvedPersona
  readonly config: PersonaLoginConfig
  readonly email: string
  readonly password: string
  readonly targetOrigin: string
  /** `local_lab` only for a local-lab project on a lab-enabled server (see `CredentialPlaintextGrant`). */
  readonly plaintext: CredentialPlaintextGrant
  /** The lab's registered sign-in identity providers for this persona (`lab-sign-in-providers.ts`). */
  readonly signIn: PersonaSignIn
  /** Only a browser login has a page to use; the `json` adapter signs in without one. */
  readonly afterSignIn: AfterSignIn
  /** What each change waits for that the page makes at the lab's Firestore, and who marks it: the run that signs in, if there is one. */
  readonly changeTurns: ChangeTurns
  readonly signal?: AbortSignal | undefined
  readonly tenantId: string | null
  readonly persist: boolean
  /** The qualified header values the project's other personas hold right now (`peerHeaderCredentials`). */
  readonly peerCredentials: () => ReadonlySet<string>
}
