/**
 * `PersonaAuthManager` base layer: owned state (session pool, run refreshers, host-safety
 * cache), the credential transport (`credentialFetch` / `assertCredentialTarget` / `browserHostSafety` / form
 * loopback proxy), session-clone + reauth coordination, and run-refresher lifecycle. The `persona-auth.ts` facade
 * subclass supplies adapter resolution, provider discovery, and the drizzle-backed refresher scope inputs.
 */
import { PersonaAuthError } from './persona-auth-types.ts'
import type {
  AuthenticateResult,
  PersonaAuthStrategyDeps,
  PersonaSessionClone,
  PersonaSessionRegistration,
  PlaywrightFormBrowserLike,
  RunRefresherControllerEntry,
  RunRefresherStopScope,
  CredentialTargetScope,
  ValidatedCredentialTarget,
} from './persona-auth-types.ts'
import type { PersonaAuthManagerOptions } from './persona-auth.ts'
import type {
  BrowserSessionChromiumLaunchOptions,
  PlaywrightBrowserLike,
} from './browser-session-auth.ts'
import type { AuthAdapterRegistry } from './spi.ts'
import { resolveRunPersonas } from '../custody/vault.ts'
import type { MintedPersonaSession } from '../custody/vault.ts'
import { commitPersonaSessionSnapshot } from '../custody/vault.ts'
import { defaultCustodyVault } from '../custody/spi.ts'
import type { CustodyVault } from '../custody/spi.ts'
import { defaultEgressBoundary } from '../egress/spi.ts'
import type { EgressBoundary } from '../egress/spi.ts'
import {
  EgressDeniedError,
  defaultResolveHost,
  isLoopbackLiteral,
  warnIfEnvProxyEnabled,
} from '../egress/gateway.ts'
import type { EgressLoopbackProxy, EgressPolicy } from '../egress/gateway.ts'
import type { VirtualUpstreamMap } from '../egress/gateway-virtual-upstream.ts'
import { KillSwitchTrippedError, globalKillSwitch } from '../../kill-switch.ts'
import type { GlobalKillSwitch } from '../../kill-switch.ts'
import {
  mintedSessionToIsolatedResult,
  resolveIsolatedPersonaTarget,
} from '../../broker-session-isolation.ts'
import type { IsolatedPersonaSession, LoginUniverse } from '../../broker-session-isolation.ts'
import { PersonaSessionPool, normalizePoolRunId } from './persona-auth-pool.ts'
import { startPersonaRunRefreshers } from './persona-auth-refresh.ts'
import type { PersonaRunRefresherHost } from './persona-auth-refresh.ts'
import { poolRefreshToReauthOutcome, reauthErrorClass } from './session-liveness.ts'
import {
  JOINED_INDEPENDENT_SIGNAL_COUNTER,
  drainJoinedIndependentSignalCount,
} from './persona-refresh-flight.ts'
import type { ReauthOutcome } from './session-liveness.ts'
import { defaultScopeEvaluator } from '../../core/scope/spi.ts'
import type { ScopeEvaluator } from '../../core/scope/spi.ts'
import type { BoundaryStore as Store } from '../../core/ports/boundary-storage.ts'
import { defaultAuthAdapterRegistry } from './registry.ts'
import { liveHostRuntime } from '../../core/fx/host-runtime.ts'
import type { SignInTimers } from './sign-in-page-activity.ts'
import { normalizeHostname } from '../../public-suffix.ts'
import { createAuthLoopbackProxy } from './auth-loopback-proxy.ts'
import { keepLabSecureCookiesOf } from './lab-secure-cookie.ts'
import {
  isCredentialAddressAdmitted,
  isLabCredentialOrigin,
  resolveAuthOriginPolicy,
} from './auth-origin-policy.ts'
import type { AuthOriginPolicy } from './auth-origin-policy.ts'
import { launchDefaultChromium } from './persona-auth-browser.ts'

const DEFAULT_TIMEOUT_MS = 15_000
const MAX_PINNED_RESPONSE_BYTES = 2 * 1024 * 1024

/**
 * Test/embedder transport seam only. Production traffic ALWAYS routes through
 * `EgressGateway.egressFetch` (single-resolution DNS pinning + SSRF enforcement).
 */
async function fetchWithInjectedTransport(
  fetchImpl: typeof fetch,
  url: string,
  init: RequestInit,
  timeoutMs: number,
  outerSignal?: AbortSignal,
): Promise<Response> {
  const controller = new AbortController()
  const timer = setTimeout(
    () => controller.abort(new Error(`Login request timed out after ${timeoutMs}ms.`)),
    timeoutMs,
  )
  const onOuterAbort = () => controller.abort(outerSignal?.reason)
  outerSignal?.addEventListener('abort', onOuterAbort, { once: true })
  try {
    // Credential-bearing requests must never replay across a redirect. Every caller (including
    // provider discovery) opts out of automatic redirect following and fails closed on 3xx.
    return await fetchImpl(url, { ...init, redirect: 'manual', signal: controller.signal })
  } finally {
    clearTimeout(timer)
    outerSignal?.removeEventListener('abort', onOuterAbort)
  }
}

export abstract class PersonaAuthManagerBase {
  private readonly fetchImpl: typeof fetch | undefined
  private readonly fetchImplInjected: boolean
  private readonly resolveHostInjected: boolean
  private readonly launchBrowser: (
    pinnedHosts?: ReadonlyMap<string, readonly string[]>,
  ) => Promise<PlaywrightFormBrowserLike>
  private readonly launchBrowserSession:
    | ((opts: BrowserSessionChromiumLaunchOptions) => Promise<PlaywrightBrowserLike>)
    | undefined
  private readonly timeoutMs: number
  private readonly resolveHost: (hostname: string) => Promise<string[]>
  protected readonly killSwitch: GlobalKillSwitch
  private readonly hostSafety = new Map<string, { at: number; addresses: string[] }>()
  private readonly runTimers = new Map<string, NodeJS.Timeout[]>()
  private readonly runControllers = new Map<string, RunRefresherControllerEntry>()
  private readonly sessionPool: PersonaSessionPool
  protected readonly authAdapters: AuthAdapterRegistry
  protected readonly egress: EgressBoundary
  protected readonly custody: CustodyVault
  protected readonly scope: ScopeEvaluator
  protected readonly strategyDeps: PersonaAuthStrategyDeps
  private readonly refresherHost: PersonaRunRefresherHost

  constructor(options: PersonaAuthManagerOptions, mfaAbortMessage: (email: string) => string) {
    this.fetchImplInjected = Boolean(options.fetchImpl)
    this.resolveHostInjected = Boolean(options.resolveHost)
    this.fetchImpl = options.fetchImpl
    this.launchBrowser = options.launchBrowser ?? launchDefaultChromium
    this.launchBrowserSession = options.launchBrowserSession
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS
    this.resolveHost = options.resolveHost ?? defaultResolveHost
    this.killSwitch = options.killSwitch ?? globalKillSwitch
    this.sessionPool = new PersonaSessionPool(options.sessionPoolOptions)
    this.authAdapters = options.authAdapters ?? defaultAuthAdapterRegistry
    this.egress = options.egressBoundary ?? defaultEgressBoundary
    this.custody = options.custodyVault ?? defaultCustodyVault
    this.scope = options.scopeEvaluator ?? defaultScopeEvaluator
    this.strategyDeps = Object.freeze<PersonaAuthStrategyDeps>({
      killSwitch: this.killSwitch,
      timeoutMs: this.timeoutMs,
      signInTimers: { schedule: (...args) => this.signInTimers().schedule(...args) },
      resolveHost: this.resolveHost,
      launchBrowser: this.launchBrowser,
      launchBrowserSession: this.launchBrowserSession,
      mfaAbortMessage,
      assertCredentialTarget: (...args) => this.assertCredentialTarget(...args),
      credentialFetch: (...args) => this.credentialFetch(...args),
      finishSession: (...args) => this.finishSession(...args),
      browserHostSafety: (...args) => this.browserHostSafety(...args),
      createFormLoopbackProxy: params => this.createFormLoopbackProxy(params),
      resolveBrowserRefresherHostInputs: (...args) =>
        this.resolveBrowserRefresherHostInputs(...args),
    })
    this.refresherHost = Object.freeze<PersonaRunRefresherHost>({
      killSwitch: this.killSwitch,
      sessionPool: this.sessionPool,
      runControllers: this.runControllers,
      runTimers: this.runTimers,
      authenticatePersona: (...args) => this.authenticatePersona(...args),
      registerSession: (...args) => this.registerSession(...args),
      stopRunRefreshers: (runId, scope) => this.stopRunRefreshers(runId, scope),
    })
  }

  /** Timer source of the sign-in's quiet window: the process runtime, unless a subclass owns its browser's clock. */
  protected signInTimers(): SignInTimers {
    return liveHostRuntime
  }

  /** Active kill switch enforcing immediate halt on credential & refresher egress. */
  getKillSwitch(): GlobalKillSwitch {
    return this.killSwitch
  }

  /**
   * Credential transport routed exclusively through `EgressGateway.egressFetch`.
   * An injected `fetchImpl` (tests/embedders) keeps the existing mock-fetch contract.
   * Always gated by `killSwitch` (both pre-flight and live abort mid-request).
   */
  private async credentialFetch(
    url: string,
    init: RequestInit,
    target: ValidatedCredentialTarget,
    signal?: AbortSignal,
    timeoutMs = this.timeoutMs,
    tenantId?: string | null,
  ): Promise<Response> {
    this.killSwitch.assertAllowed(tenantId ?? null)
    if (signal?.aborted) {
      throw signal.reason instanceof Error
        ? signal.reason
        : new PersonaAuthError('AUTH_FAILED', 'Authentication request aborted.')
    }
    const baseSignal = signal ?? new AbortController().signal
    const ksBound = this.killSwitch.bindSignal(baseSignal, tenantId ?? null)
    try {
      warnIfEnvProxyEnabled()
      if (this.fetchImpl) {
        const { fetchImpl } = this
        const res = await fetchWithInjectedTransport(
          fetchImpl,
          url,
          init,
          timeoutMs,
          ksBound.signal,
        )
        return keepLabSecureCookiesOf(res, target)
      }
      const hostname = normalizeHostname(target.url.hostname.replace(/^\[|\]$/g, ''))
      const allowLoopback = target.exactAllowlisted
      const labOrigin = target.labOrigin ? target.url.origin : null
      try {
        const res = await this.egress.fetch(
          url,
          { ...init, redirect: 'manual', signal: ksBound.signal },
          {
            pinnedAddresses: target.addresses,
            resolveHost: this.resolveHost,
            timeoutMs,
            maxResponseBytes: MAX_PINNED_RESPONSE_BYTES,
            followRedirects: false,
            allowHttp: labOrigin !== null || (allowLoopback && isLoopbackLiteral(hostname)),
            ...(allowLoopback ? { allowedLoopbackOnlyHosts: [hostname] } : {}),
            // A local-lab credential origin dials its lab-network address (exact origin only, never a sibling).
            ...(labOrigin !== null
              ? {
                  allowLocalLab: true,
                  allowLocalLabOrigin: (origin: string) => origin === labOrigin,
                }
              : {}),
          },
        )
        return keepLabSecureCookiesOf(res, target)
      } catch (err) {
        if (err instanceof KillSwitchTrippedError) throw err
        if (this.killSwitch.isActive(tenantId ?? null))
          this.killSwitch.assertAllowed(tenantId ?? null)
        if (err instanceof EgressDeniedError) {
          throw new PersonaAuthError('AUTH_FAILED', err.message)
        }
        throw err
      }
    } finally {
      ksBound.release()
    }
  }

  /**
   * Validate a credential destination and return the addresses the connection must use.
   *
   * - hostname must be inside the persona allowlist scope;
   * - the host must be a registrable-domain host (or IP literal): shared/private suffixes
   *   (`github.io`, `vercel.app`, `s3.amazonaws.com`, `com.co`, …) and opaque single-label
   *   hosts can never anchor a credential scope;
   * - the scheme must be HTTPS (HTTP only for an explicitly allowlisted loopback, or an exactly allowlisted lab
   *   origin under a `local_lab` grant — `isLabCredentialOrigin`);
   * - resolution must be non-empty and every address public (loopback only for the exact allowlisted origin,
   *   private only for a lab origin). The returned list is the *only* address set the transport uses.
   *
   * `requireResolution: false` is used for the form browser, whose Chromium resolver rules
   * pin the validated hosts and fail closed (`MAP * ~NOTFOUND`) for everything else; an
   * unresolvable login host simply never connects.
   */
  private async assertCredentialTarget(
    rawUrl: string,
    scope: CredentialTargetScope,
    label: string,
    options: { requireResolution?: boolean } = {},
  ): Promise<ValidatedCredentialTarget> {
    let parsed: URL
    try {
      parsed = new URL(rawUrl)
    } catch {
      throw new PersonaAuthError('AUTH_FAILED', `${label} is not a valid URL.`)
    }
    const policy = resolveAuthOriginPolicy({
      profile: 'credential_fetch',
      targetUrl: parsed,
      allowlist: scope.allowlist,
      allowLocalLab: scope.plaintext === 'local_lab',
      idpOrigins: undefined,
      assetOrigins: undefined,
      scopePolicy: undefined,
      custodyManifest: undefined,
    })
    const verdict = policy.evaluateEgress({ origin: parsed.origin, method: 'GET', url: parsed })
    if (!verdict.allowed) throw new PersonaAuthError('ORIGIN_REFUSED', `${label} ${verdict.reason}`)
    const exactAllowlisted = policy.isExactAllowlisted(parsed.origin)
    const labOrigin = isLabCredentialOrigin(policy, parsed.origin)
    // An injected transport without an injected resolver is an embedding/test seam: Kovo
    // cannot observe or pin that transport's DNS, so resolution is the injector's contract.
    // Production (default EgressGateway) always resolves and pins.
    if (
      options.requireResolution === false ||
      (this.fetchImplInjected && !this.resolveHostInjected)
    ) {
      return { url: parsed, addresses: [], exactAllowlisted, labOrigin }
    }
    const addresses = await this.resolveHost(parsed.hostname)
    if (addresses.length === 0) {
      throw new PersonaAuthError(
        'AUTH_FAILED',
        `${label} host ${parsed.hostname} did not resolve; refusing to connect (no re-resolution at connect time).`,
      )
    }
    for (const address of addresses) {
      if (!isCredentialAddressAdmitted(address, { exactAllowlisted, labOrigin })) {
        throw new PersonaAuthError(
          'ORIGIN_REFUSED',
          `${label} host ${parsed.hostname} resolves to a private, loopback, or metadata address.`,
        )
      }
    }
    return { url: parsed, addresses, exactAllowlisted, labOrigin }
  }

  /**
   * Re-check a browser request origin immediately before Chromium is allowed to connect.
   * Empty/unknown resolution is NOT safe (the old `unknown -> safe` branch allowed an
   * NXDOMAIN-then-rebind answer), and the resolution cache is short-lived (5 s) so a rebind between checks is
   * visible. The verdict is recomputed per call under `policy` (loopback: exact allowlisted host; private: an exact
   * local-lab credential origin).
   */
  private async browserHostSafety(
    origin: string,
    policy: AuthOriginPolicy,
  ): Promise<{ safe: boolean; addresses: string[] }> {
    let host: string
    try {
      host = normalizeHostname(new URL(origin).hostname)
    } catch {
      return { safe: false, addresses: [] }
    }
    if (!host) return { safe: false, addresses: [] }
    const cached = this.hostSafety.get(host)
    const addresses =
      cached && Date.now() - cached.at < 5_000
        ? cached.addresses
        : (await this.resolveHost(host)).map(address => address.replace(/^\[|\]$/g, ''))
    if (cached?.addresses !== addresses) this.hostSafety.set(host, { at: Date.now(), addresses })
    const exactAllowlisted = policy.targetOrigins.some(entry => {
      try {
        return normalizeHostname(new URL(entry).hostname) === host
      } catch {
        return false
      }
    })
    const grant = { exactAllowlisted, labOrigin: isLabCredentialOrigin(policy, origin) }
    const safe =
      addresses.length > 0 &&
      addresses.every(address => isCredentialAddressAdmitted(address, grant))
    return { safe, addresses }
  }

  /** Shared per-run/persona session clones. Seeded by startRunRefreshers()/registerSession(). */
  get sessions(): PersonaSessionPool {
    return this.sessionPool
  }

  /**
   * Register a persona's composite session for clone/refresh coordination.
   * `refresh` runs at most once for concurrent 401s across every clone of the handle.
   */
  registerSession(handle: string, registration: PersonaSessionRegistration, runId?: string): void {
    this.sessionPool.register(handle, registration, runId)
  }

  /** Create an independent per-worker session clone (credentials shared, cookie jar local). */
  cloneSession(handle: string, workerId?: string, runId?: string): PersonaSessionClone | null {
    return this.sessionPool.clone(handle, workerId, runId)
  }

  /** Log out one worker clone without invalidating siblings or the shared credential. */
  logoutSession(handle: string, cloneId: string, runId?: string): boolean {
    return this.sessionPool.logoutClone(handle, cloneId, runId)
  }

  /**
   * Invoked on a persona-bound expiry (401, session-expired 403, login redirect, GraphQL/tRPC UNAUTHENTICATED, SPA
   * login shell). Returns a typed {@link ReauthOutcome}: refresh failures, kill-switch trips, and missing pool
   * registrations stay distinguishable instead of erasing into `false`. Pool-backed personas coordinate via
   * generation dedup + per-entry pacing/circuit breaker and are always gated by `killSwitch`.
   */
  async requestReauthOutcome(
    handle: string,
    observedGeneration?: number,
    runId?: string,
    signal?: AbortSignal,
  ): Promise<ReauthOutcome> {
    if (signal?.aborted) return { kind: 'skipped', reason: 'aborted' }
    const normalizedRunId = normalizePoolRunId(runId)
    if (this.sessionPool.has(handle, runId)) {
      if (this.killSwitch.isActive(this.sessionPool.tenantId(handle, runId)))
        return { kind: 'skipped', reason: 'kill_switch' }
      const runSignal = normalizedRunId
        ? this.runControllers.get(normalizedRunId)?.controller.signal
        : undefined
      const effectiveSignal =
        signal && runSignal ? AbortSignal.any([signal, runSignal]) : (signal ?? runSignal)
      if (effectiveSignal?.aborted) return { kind: 'skipped', reason: 'aborted' }
      try {
        return poolRefreshToReauthOutcome(
          await this.sessionPool.refresh(handle, observedGeneration, runId, {
            signal: effectiveSignal,
          }),
        )
      } catch (err) {
        return {
          kind: 'failed',
          reason: err instanceof KillSwitchTrippedError ? 'kill_switch_tripped' : 'refresh_failed',
          errorClass: reauthErrorClass(err),
        }
      }
    }
    return { kind: 'skipped', reason: 'no_handler' }
  }

  private finishSession(
    sessionPath: string | undefined,
    session: MintedPersonaSession,
    persist: boolean,
  ): MintedPersonaSession {
    if (persist && sessionPath) commitPersonaSessionSnapshot(sessionPath, session)
    return session
  }

  /**
   * Mint a fresh, isolated persona session without persisting or rotating `sessionPool`; returns `null` for non-login
   * static personas (unisolatable) and THROWS when a login persona's login aborts or yields no session. A `fork`
   * universe signs in to that lab fork only (`loginHostIn`): not one byte of the login reaches the live target.
   */
  async mintIsolatedPersonaSession(
    personaHandle: string,
    runId: string | undefined,
    options: {
      storage?: Store
      projectId?: string
      personaId?: string
      origin?: string
      signal?: AbortSignal
      universe: LoginUniverse
    },
  ): Promise<IsolatedPersonaSession | null> {
    const runKey = normalizePoolRunId(runId)
    const entry = runKey ? this.runControllers.get(runKey) : undefined
    const target = resolveIsolatedPersonaTarget(
      personaHandle,
      runKey,
      entry?.personas?.get(personaHandle),
      options,
    )
    if (!target) return null
    const persona = [
      ...resolveRunPersonas(target.storage, target.projectId, [target.personaId]).values(),
    ][0]
    if (!persona || persona.authKind !== 'login' || !persona.secretPath || !persona.loginConfig)
      return null
    const runSignal = entry?.controller.signal
    const effectiveSignal =
      options.signal && runSignal
        ? AbortSignal.any([options.signal, runSignal])
        : (options.signal ?? runSignal)
    // A login persona's failed login is `mint_failed` (throws), never `null` = unisolatable (rides shared).
    if (effectiveSignal?.aborted)
      throw new Error(`Isolated login of persona "${personaHandle}" aborted before it ran.`)
    const authRes = await this.loginHostIn(options.universe).authenticatePersona(
      target.storage,
      target.projectId,
      target.personaId,
      effectiveSignal,
      runKey,
      { persist: false },
    )
    if (!authRes.session)
      throw new Error(`Isolated login of persona "${personaHandle}" returned no session.`)
    const origin =
      options.origin && persona.originAllowlist.includes(options.origin)
        ? options.origin
        : persona.originAllowlist[0]
    return origin
      ? mintedSessionToIsolatedResult(
          authRes.session,
          persona.originAllowlist,
          origin,
          persona.headerName,
        )
      : null
  }

  /** The `form_login` loopback proxy: the shared auth proxy, dialing only the launch-validated DNS pins. */
  private async createFormLoopbackProxy(params: {
    policy: AuthOriginPolicy
    pinnedHosts: ReadonlyMap<string, readonly string[]>
    labVendorUpstreams: VirtualUpstreamMap
    onDenied: NonNullable<EgressPolicy['onDenied']>
  }): Promise<EgressLoopbackProxy> {
    const { policy, pinnedHosts, labVendorUpstreams, onDenied } = params
    return await createAuthLoopbackProxy(
      { current: policy },
      {
        egress: this.egress,
        timeoutMs: this.timeoutMs,
        resolveHost: async hostname => {
          const pinned = pinnedHosts.get(normalizeHostname(hostname))
          if (pinned && pinned.length > 0) return [...pinned]
          return await this.resolveHost(hostname)
        },
        labVendorUpstreams,
        onDenied,
      },
    )
  }

  async startRunRefreshers(
    storage: Store,
    runId: string,
    projectId: string,
    approvedPersonaIds: readonly string[],
    signal?: AbortSignal,
  ): Promise<AuthenticateResult[]> {
    return await startPersonaRunRefreshers(
      this.refresherHost,
      storage,
      runId,
      projectId,
      approvedPersonaIds,
      signal,
    )
  }

  /** Stop a run's refreshers; an owner-token `scope` is a no-op unless that start call still owns the run entry. */
  stopRunRefreshers(runId: string, scope: RunRefresherStopScope): void {
    const ctrl = this.runControllers.get(runId)
    if (scope !== 'run' && ctrl?.owner !== scope) return
    const timers = this.runTimers.get(runId)
    if (timers) {
      for (const timer of timers) clearInterval(timer)
      this.runTimers.delete(runId)
    }
    if (ctrl) {
      this.runControllers.delete(runId)
      ctrl.releaseOuterSignal?.()
      ctrl.releaseKillSwitch()
      if (!ctrl.controller.signal.aborted) {
        ctrl.controller.abort(new Error(`Persona refreshers stopped for run ${runId}.`))
      }
    }
    this.sessionPool.unregisterRun(runId)
    // Emitted after teardown completed, so a closed store can never leave refreshers or kill-switch hooks behind.
    const joinedIndependent = drainJoinedIndependentSignalCount(runId)
    const target = ctrl?.personas?.values().next().value
    if (joinedIndependent > 0 && target) {
      target.storage.event(
        runId,
        JOINED_INDEPENDENT_SIGNAL_COUNTER,
        `${joinedIndependent} persona refresh waiter(s) joined a flight with an independent cancellation signal.`,
        { count: joinedIndependent },
      )
    }
  }

  stopAll(): void {
    const allRunIds = new Set<string>([...this.runTimers.keys(), ...this.runControllers.keys()])
    for (const runId of allRunIds) {
      this.stopRunRefreshers(runId, 'run')
    }
    this.runTimers.clear()
    this.runControllers.clear()
  }

  /** Adapter-resolving persona login (facade-owned; dispatched through the `AuthAdapterRegistry`). */
  /** The manager whose egress reaches `universe`: this one for the live target, a fork-confined one for a fork. */
  protected abstract loginHostIn(
    universe: LoginUniverse,
  ): Pick<PersonaAuthManagerBase, 'authenticatePersona'>

  abstract authenticatePersona(
    storage: Store,
    projectId: string,
    personaId: string,
    signal?: AbortSignal,
    runId?: string,
    options?: { persist?: boolean },
  ): Promise<AuthenticateResult>

  protected abstract resolveBrowserRefresherHostInputs(
    ...args: Parameters<PersonaAuthStrategyDeps['resolveBrowserRefresherHostInputs']>
  ): ReturnType<PersonaAuthStrategyDeps['resolveBrowserRefresherHostInputs']>
}
