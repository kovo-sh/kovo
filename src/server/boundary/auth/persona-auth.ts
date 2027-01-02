/**
 * `PersonaAuthManager`: signs a persona in through one of the three universal login adapters (one exhaustive switch),
 * and owns the session pool and the run refreshers. The credential transport is `credential-transport.ts`; strategy
 * and helper bodies live in the `persona-auth-*.ts` sub-modules, whose public names are re-exported here.
 */

import { isLabProject } from '../../../domain/project-inputs.ts'
import type { AuthBrowserDriver } from './auth-browser-driver.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { CLOSE_AFTER_SIGN_IN, PersonaAuthError } from './persona-auth-types.ts'
import type {
  AfterSignIn,
  AuthenticateResult,
  CredentialAuthRequest,
  CredentialPlaintextGrant,
  PersonaAuthStrategyDeps,
  PersonaSessionClone,
  PersonaSessionPoolOptions,
  PersonaSessionRegistration,
  RefreshTrigger,
  RequestAsks,
  RunRefresherControllerEntry,
  RunRefresherStopScope,
} from './persona-auth-types.ts'
import type { BrowserSessionChromiumLaunchOptions } from './browser-session-auth.ts'
import { commitPersonaSessionSnapshot, isBrowserSessionConfig, resolveRunPersonas } from '../custody/vault.ts'
import type { BrowserSessionLoginConfig, MintedPersonaSession, ResolvedPersona } from '../custody/vault.ts'
import { peerHeaderCredentials } from '../custody/vault-peer-credentials.ts'
import { personaSignIn, type PersonaSignIn } from '../custody/lab-sign-in-providers.ts'
import { defaultCustodyVault } from '../custody/spi.ts'
import type { CustodyVault } from '../custody/spi.ts'
import { createEgressBoundary, defaultEgressBoundary } from '../egress/spi.ts'
import type { EgressBoundary } from '../egress/spi.ts'
import { assertForkHopIsolated } from '../transport/broker-contracts.ts'
import { defaultResolveHost } from '../egress/gateway.ts'
import type { EgressPolicy } from '../egress/gateway.ts'
import { createLoopbackTargetDial, type LoopbackBind } from '../../core/ports/universe-dial.ts'
import type { RuntimeForkDial } from '../../core/ports/kovo-scan-runtime-http.ts'
import { DEFAULT_MAX_RESPONSE_BYTES, DEFAULT_TIMEOUT_MS } from '../egress/gateway-headers.ts'
import { KillSwitchTrippedError, globalKillSwitch } from '../../kill-switch.ts'
import type { GlobalKillSwitch } from '../../kill-switch.ts'
import { canonicalPersonaLoginAdapter } from '../../../domain.ts'
import { liveHostRuntime } from '../../core/fx/host-runtime.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { egressUniverseOf, type EgressUniverse } from '../../core/ids/exchange-universe.ts'
import type { BoundaryStore as Store } from '../../core/ports/boundary-storage.ts'
import { mintedSessionToIsolatedResult } from '../../broker-session-isolation.ts'
import type { LoginUniverse } from '../../broker-session-isolation.ts'
import { type IsolatedMintResult, resolveIsolatedLogin } from './isolated-mint-target.ts'
import { resolveBrowserRefresherHostInputs } from './browser-refresher-inputs.ts'
import { CredentialTransport } from './credential-transport.ts'
import type { SignInFactorRun } from './factor-custody.ts'
import { isOk, ok, type Result, unwrapOrThrow } from '../../core/fx/result.ts'
import type { SignInFailure } from './sign-in-failure.ts'
import { signInError } from './sign-in-failure-outcome.ts'
import { runSignInPair } from './sign-in-pair.ts'
import { serverSignInTurns, type SignInTurns } from './sign-in-turns.ts'
import { ASKED_BY_HOST, serverSignInMarks, type SignInAsker } from './sign-in-marks.ts'
import { reportCustodyFailure } from '../browser/browser-custody-failure.ts'
import type { SignInTimers } from './sign-in-page-activity.ts'
import { browserSessionLoginStrategy, launchDefaultChromium } from './persona-auth-browser.ts'
import { jsonLoginStrategy } from './persona-auth-json.ts'
import { importedLoginStrategy } from './persona-auth-imported.ts'
import { PersonaSessionPool, normalizePoolRunId } from './persona-auth-pool.ts'
import type { LoginRequestLog } from './login-request-log.ts'
import type { RunSignInTurns } from '../browser/lab-data-turns.ts'
import { OUTSIDE_SCAN, type ChangeTurns } from '../egress/lab-firestore-turns.ts'
import { startPersonaRunRefreshers } from './persona-auth-refresh.ts'
import type { PersonaRunRefresherHost } from './persona-auth-refresh.ts'
import { JOINED_INDEPENDENT_SIGNAL_COUNTER, drainJoinedIndependentSignalCount } from './persona-refresh-flight.ts'
import { poolRefreshToReauthOutcome, reauthErrorClass } from './session-liveness.ts'
import type { ReauthOutcome } from './session-liveness.ts'
import { custodyTelemetrySnapshot } from './observed-custody-manifest.ts'
import type { CustodyTelemetryCounts } from './observed-custody-manifest.ts'

export {
  PersonaAuthError,
  type AuthenticateResult,
  type PersonaAuthErrorCode,
  type PersonaSessionClone,
  type PersonaSessionPoolOptions,
  type PersonaSessionRefreshOptions,
  type PersonaSessionRefreshOutcome,
  type PersonaSessionRegistration,
} from './persona-auth-types.ts'
export { isHostInScope, isOriginInScope } from './persona-auth-cookies.ts'
export { PersonaSessionCloneImpl, PersonaSessionPool, personaPoolKey } from './persona-auth-pool.ts'
export { launchDefaultChromium } from './persona-auth-browser.ts'
export {
  formatChromiumSandboxError,
  isChromiumSandboxFailure,
  isInsecureNoSandboxEnabled,
  launchPlaywrightChromium,
  type ChromiumPlaywrightLauncher,
  type PlaywrightChromiumLaunchOptions,
} from '../browser/launch.ts'

export { classifyAddress, createPinnedLookup } from '../egress/gateway.ts'
export type { AddressClass } from '../egress/gateway.ts'
export { registrableDomain } from '../../public-suffix.ts'

export interface PersonaAuthManagerOptions {
  /**
   * Transport override for tests/embedders. When supplied without `resolveHost`, Kovo cannot
   * observe or pin that transport's DNS, so the injector owns the pinning contract. Production
   * (default fetch) always resolves and connects to the validated address.
   */
  fetchImpl?: typeof fetch
  launchBrowser?: (pinnedHosts?: ReadonlyMap<string, readonly string[]>) => Promise<AuthBrowserDriver>
  /** Injectable Chromium launcher for universal `browser_session` refresh (deterministic contract tests). */
  launchBrowserSession?: (opts: BrowserSessionChromiumLaunchOptions) => Promise<AuthBrowserDriver>
  timeoutMs?: number
  /** Injectable DNS resolver for deterministic SSRF/rebinding checks in tests. */
  resolveHost?: (hostname: string) => Promise<string[]>
  /** Kill switch checked before every credential/refresh request (defaults to `globalKillSwitch`). */
  killSwitch?: GlobalKillSwitch
  /** Optional pacing/backoff/circuit options for the owned `PersonaSessionPool`. */
  sessionPoolOptions?: PersonaSessionPoolOptions
  /** Boundary SPIs (default: the canonical egress gateway and custody vault). */
  egressBoundary?: EgressBoundary
  custodyVault?: CustodyVault
  /**
   * c57 split-horizon lab resolver (the runtime `LabExtResolverMap`): egress to a bound lab alias (`mock-idp:8080`)
   * dials the host loopback listener directly, keeping the canonical URL / `Host` bytes (byte-identical `iss`)
   * without touching host `/etc/hosts` or DNS. Absent outside a seeded local lab.
   */
  labHosts?: LabHostTransport
}

/** Host-side transport for the lab's external-party aliases (closed allowlist, fail closed on unbound targets). */
export interface LabHostTransport {
  /** Whether `url`'s hostname is a bound lab alias (all such traffic goes to {@link fetch}, never to DNS). */
  handles(url: URL): boolean
  fetch(url: URL, init: RequestInit, limits: { timeoutMs: number; maxResponseBytes: number }): Promise<Response>
}

/** Routes bound lab-alias URLs through `labHosts` (kill-switch bound) and every other URL through `base`. */
function labAwareEgress(base: EgressBoundary, labHosts: LabHostTransport, killSwitch: GlobalKillSwitch): EgressBoundary {
  return createEgressBoundary({
    createLoopbackProxy: base.createLoopbackProxy,
    fetch: async (urlInput, init = {}, policy = {}) => {
      const url = new URL(urlInput)
      if (!labHosts.handles(url)) return await base.fetch(urlInput, init, policy)
      if (policy.followRedirects === true && init.redirect !== 'manual')
        throw new PersonaAuthError('AUTH_FAILED', `Lab alias ${url.host} never follows redirects; use redirect: 'manual'.`)
      const bound = (policy.killSwitch ?? killSwitch).bindSignal(init.signal ?? new AbortController().signal, policy.tenantId ?? null)
      try {
        return await labHosts.fetch(url, { ...init, signal: bound.signal }, {
          timeoutMs: policy.timeoutMs ?? DEFAULT_TIMEOUT_MS,
          maxResponseBytes: policy.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES,
        })
      } finally {
        bound.release()
      }
    },
  })
}

function mfaAbortMessage(email: string): string {
  return `Authentication aborted: Multi-factor authentication (MFA / second factor) is required for ${email}. Kovo cannot bypass MFA — capture a browser session, import a cookie/token (imported adapter), or use a test account without MFA.`
}

export { fingerprintLoginShell } from './session-liveness.ts'
export type { ReauthOutcome, SessionExpiryReason, SessionExpiryResponseInput, SessionExpirySignal } from './session-liveness.ts'

const LOGIN_ADAPTER_LABELS: Readonly<Record<AuthenticateResult['adapterUsed'], string>> = Object.freeze({
  browser_session: 'Browser Session',
  json: 'JSON API',
  imported: 'Imported Cookie/Token',
  import: 'Imported Session State',
})

/** Operator-facing adapter label plus the custody telemetry this authentication produced (counter deltas). */
export function describeLoginAdapter(
  adapterUsed: AuthenticateResult['adapterUsed'],
  before: CustodyTelemetryCounts,
  after: CustodyTelemetryCounts,
): string {
  const enforced = after.custodyManifestEnforced - before.custodyManifestEnforced
  const denied = after.custodyManifestDenied - before.custodyManifestDenied
  const scheduled = after.expRefreshScheduled - before.expRefreshScheduled
  const custody = [
    ...(enforced > 0 ? [`custody manifest enforced ${enforced}× (${denied} denied)`] : []),
    ...(scheduled > 0 ? ['JWT exp refresh scheduled'] : []),
  ]
  return custody.length ? `${LOGIN_ADAPTER_LABELS[adapterUsed]} · ${custody.join(', ')}` : LOGIN_ADAPTER_LABELS[adapterUsed]
}

/** Operator-facing hint of a check that reused the stored session an adapter (`MintedPersonaSession.adapterUsed`) minted. */
export function describeHeldSession(adapterUsed: string): string {
  const label = Object.entries(LOGIN_ADAPTER_LABELS).find(([adapter]) => adapter === adapterUsed)?.[1]
  return [label, 'reused the session Kovo already holds (no new sign-in)'].filter(Boolean).join(' · ')
}

const DEFAULT_LOGIN_TIMEOUT_MS = 15_000

function finishSession(
  sessionPath: string | undefined,
  session: MintedPersonaSession,
  persist: boolean,
): MintedPersonaSession {
  if (persist && sessionPath) commitPersonaSessionSnapshot(sessionPath, session)
  return session
}

/** The configured `verifyOrigin`, only when it is exactly one of the persona's allowlisted origins. */
function preferredVerifyOrigin(persona: ResolvedPersona, config: BrowserSessionLoginConfig): string | null {
  const configured = typeof config.verifyOrigin === 'string' ? URL.parse(config.verifyOrigin.trim()) : null
  if (configured === null) return null
  const allowlisted = persona.originAllowlist.some(allowed => URL.parse(allowed)?.origin === configured.origin)
  return allowlisted ? configured.origin : null
}

/** The copy of the app a login goes to: each counts its own sign-ins. */
const appCopyOf = (universe: LoginUniverse, origin: string): string =>
  universe.kind === 'fork' ? `${origin} in the fork ${universe.dial.forkId}` : origin

/** A sign-in that names a run marks its list (`sign-in-marks.ts`). When the run has none, its events say so. */
function sayWhenUnlisted(storage: Store, runId: string, handle: string): void {
  if (serverSignInMarks().watches(runId)) return
  const said =
    `Persona "${handle}" signs in while this run has no list of requests to mark it on. ` +
    'A proof that starts meanwhile gets the mark; one under way would not know of the sign-in.'
  try {
    storage.event(runId, 'persona.sign_in_unlisted', said, { persona: handle })
  } catch (err) {
    // The run is gone, or the store has closed: no reason to fail the sign-in.
    reportCustodyFailure('event_sink')(err)
  }
}

/** Arguments of an extracted login strategy after its injected `PersonaAuthStrategyDeps`. */
type StrategyArgs<F> = F extends (deps: PersonaAuthStrategyDeps, ...args: infer A) => unknown ? A : never

interface SignInOptions {
  persist?: boolean
  afterSignIn?: AfterSignIn
  requestLog?: LoginRequestLog
  /** Unless told, the sign-in is outside a scan. */
  changeTurns?: ChangeTurns
}

type SignInArgs = [
  storage: Store,
  projectId: string,
  personaId: string,
  signal?: AbortSignal,
  runId?: string,
  options?: SignInOptions,
]

interface IsolatedMintOptions {
  storage?: Store
  projectId?: string
  personaId?: string
  origin?: string
  signal?: AbortSignal
  /** Aborts once nobody waits for the session any more: a sign-in that has not begun, or was throttled, is given up. */
  waiting: AbortSignal
  universe: LoginUniverse
}

export class PersonaAuthManager {
  private readonly options: PersonaAuthManagerOptions
  private readonly runTimers = new Map<string, NodeJS.Timeout[]>()
  private readonly runControllers = new Map<string, RunRefresherControllerEntry>()
  /** By run, from the start of its session to its end ({@link bindRunChangeTurns}). */
  private readonly runChangeTurns = new Map<string, RunSignInTurns>()
  private readonly sessionPool: PersonaSessionPool
  private readonly killSwitch: GlobalKillSwitch
  private readonly custody: CustodyVault
  private readonly refresherHost: PersonaRunRefresherHost
  protected readonly transport: CredentialTransport
  /** What every sign-in shares ({@link strategyDepsFor}). */
  readonly #sharedDeps: Omit<PersonaAuthStrategyDeps, 'beginWrites' | 'credentialFetch'>

  constructor(options: PersonaAuthManagerOptions = {}) {
    this.options = options
    this.killSwitch = options.killSwitch ?? globalKillSwitch
    this.custody = options.custodyVault ?? defaultCustodyVault
    this.sessionPool = new PersonaSessionPool(options.sessionPoolOptions)
    const timeoutMs = options.timeoutMs ?? DEFAULT_LOGIN_TIMEOUT_MS
    const resolveHost = options.resolveHost ?? defaultResolveHost
    const egress = options.egressBoundary ?? defaultEgressBoundary
    const transport = new CredentialTransport({
      fetchImpl: options.fetchImpl,
      resolveHost,
      resolveHostInjected: options.resolveHost !== undefined,
      egress: options.labHosts ? labAwareEgress(egress, options.labHosts, this.killSwitch) : egress,
      killSwitch: this.killSwitch,
      timeoutMs,
    })
    this.transport = transport
    this.#sharedDeps = Object.freeze({
      killSwitch: this.killSwitch,
      timeoutMs,
      signInTimers: { schedule: (...args) => this.signInTimers().schedule(...args) },
      resolveHost,
      launchBrowser: options.launchBrowser ?? launchDefaultChromium,
      launchBrowserSession: options.launchBrowserSession,
      mfaAbortMessage,
      assertCredentialTarget: (...args) => transport.assertCredentialTarget(...args),
      finishSession,
      browserHostSafety: (...args) => transport.browserHostSafety(...args),
      createFormLoopbackProxy: params => transport.createFormLoopbackProxy(params),
      resolveBrowserRefresherHostInputs,
    })
    this.refresherHost = Object.freeze<PersonaRunRefresherHost>({
      killSwitch: this.killSwitch,
      sessionPool: this.sessionPool,
      runControllers: this.runControllers,
      runTimers: this.runTimers,
      authenticatePersona: (...args) => this.authenticatePersona(...args),
      registerSession: (...args) => this.registerSession(...args),
      stopRunRefreshers: (runId, scope) => this.stopRunRefreshers(runId, scope),
      changeTurnsOf: (runId, requestAsks) => this.changeTurnsOf(runId, requestAsks),
    })
  }

  /** The strategy's primitives for one sign-in: every mark it leaves on a scan's list says who asked for it. */
  protected strategyDepsFor(askedBy: SignInAsker): PersonaAuthStrategyDeps {
    const beginWrites = (origins: Iterable<string>) =>
      serverSignInMarks().begin(origins, this.universe(), askedBy)
    return Object.freeze<PersonaAuthStrategyDeps>({
      ...this.#sharedDeps,
      beginWrites,
      credentialFetch: async (url, init, target, _purpose, ...rest) => {
        const mayWrite = !isReplaySafeReadMethod(init.method ?? 'GET')
        const endWrites = beginWrites(mayWrite ? [target.url.origin] : [])
        try {
          const answer = await this.transport.credentialFetch(url, init, target, ...rest)
          if (isOk(answer)) endWrites('answered')
          return answer
        } finally {
          endWrites('unknown')
        }
      },
    })
  }

  /** Timer source of the sign-in's quiet window: the process runtime, unless a subclass owns its browser's clock. */
  protected signInTimers(): SignInTimers {
    return liveHostRuntime
  }

  /** Where this manager's sign-ins write. */
  protected universe(): EgressUniverse {
    return egressUniverseOf(null)
  }

  /** The line of form sign-ins at one provider: the whole server's, unless a subclass owns its clock. */
  protected signInTurns(): SignInTurns {
    return serverSignInTurns()
  }

  /** Active kill switch enforcing immediate halt on credential & refresher egress. */
  getKillSwitch(): GlobalKillSwitch {
    return this.killSwitch
  }

  /** The manager whose egress reaches `universe`: this one for the live target, a fork-confined one for a fork. */
  protected loginHostIn(universe: LoginUniverse): PersonaAuthManager {
    switch (universe.kind) {
      case 'canonical':
        return this
      case 'fork': {
        // The fork serves neither the lab's external parties nor an embedder's own transport: both stay out of it.
        const { fetchImpl: _transport, labHosts: _parties, egressBoundary, ...rest } = this.options
        const egress = forkLoginEgress(egressBoundary ?? defaultEgressBoundary, universe.dial)
        return new ForkPersonaAuthManager({ ...rest, egressBoundary: egress }, universe.dial)
      }
      default:
        return assertNever(universe, 'LoginUniverse')
    }
  }

  /**
   * SE-42-08 live custody telemetry: `auth.custody_manifest.enforced` (unattended-refresh minter decisions) and
   * `auth.exp_refresh.scheduled` (JWT `exp` refresh points) counted by the default custody event sink.
   */
  custodyTelemetry(): CustodyTelemetryCounts {
    return custodyTelemetrySnapshot()
  }

  /** One sign-in that the host starts on its own: no round asked for it, also when it names a run. */
  async authenticatePersona(...args: SignInArgs): Promise<Result<AuthenticateResult, SignInFailure>> {
    return await this.signIn(ASKED_BY_HOST, ...args)
  }

  private async signIn(
    askedBy: SignInAsker,
    storage: Store,
    projectId: string,
    personaId: string,
    signal?: AbortSignal,
    runId?: string,
    options?: SignInOptions,
  ): Promise<Result<AuthenticateResult, SignInFailure>> {
    const persist = options?.persist !== false
    const afterSignIn = options?.afterSignIn ?? CLOSE_AFTER_SIGN_IN
    const changeTurns = options?.changeTurns ?? OUTSIDE_SCAN
    const ownDeps = this.strategyDepsFor(askedBy)
    const deps = options?.requestLog?.observing(ownDeps) ?? ownDeps
    const project = storage.project(projectId)
    const tenantId = project.tenantId ?? null
    this.killSwitch.assertAllowed(tenantId)
    if (signal?.aborted) {
      throw (signal.reason instanceof Error ? signal.reason : new PersonaAuthError('AUTH_FAILED', 'Persona authentication aborted.'))
    }
    const resolve = (): ResolvedPersona => {
      const [found] = this.custody.resolvePersonas(storage, projectId, [personaId]).values()
      if (!found) throw new PersonaAuthError('AUTH_FAILED', 'Persona not found.')
      return found
    }
    const persona = resolve()
    if (persona.authKind !== 'login') {
      throw new PersonaAuthError('UNSUPPORTED_ADAPTER', `Persona "${persona.handle}" uses static ${persona.authKind} auth, not email+password login.`)
    }
    if (!persona.secretPath || (persist && !persona.sessionPath) || !persona.loginConfig) {
      throw new PersonaAuthError('AUTH_FAILED', `Persona "${persona.handle}" is missing login configuration or credential file.`)
    }

    const config = persona.loginConfig
    const targetOrigin = persona.originAllowlist[0]
    if (!targetOrigin) {
      throw new PersonaAuthError('AUTH_FAILED', `Persona "${persona.handle}" has no allowlisted origin configured.`)
    }

    const adapter = canonicalPersonaLoginAdapter(config.adapter)
    if (adapter === null) {
      throw new PersonaAuthError('UNSUPPORTED_ADAPTER', `Unsupported login adapter "${String(config.adapter)}".`)
    }
    if (runId !== undefined && adapter !== 'imported') sayWhenUnlisted(storage, runId, persona.handle)
    // Plaintext credentials only for Kovo's own lab: a local-lab project on a lab-enabled server, and then only to
    // exactly allowlisted lab origins (`isLabCredentialOrigin`); every other project stays HTTPS-only.
    const plaintext: CredentialPlaintextGrant =
      isLabProject(project) ? 'local_lab' : 'https_only'
    const secretPath = persona.secretPath
    const credentialRequest = (current: ResolvedPersona): CredentialAuthRequest => {
      const { email, password } = this.custody.readLoginCredentials(current.secretPath ?? secretPath)
      const signIn = this.signInOf(storage, projectId, config, email)
      return {
        persona: current, config, email, password, targetOrigin, plaintext, signIn, afterSignIn, changeTurns, signal, tenantId, persist,
        peerCredentials: () => peerHeaderCredentials(storage, projectId, persona.id),
      }
    }
    switch (adapter) {
      case 'browser_session': {
        if (isBrowserSessionConfig(config)) {
          const verifyOrigin = preferredVerifyOrigin(persona, config) ?? targetOrigin
          return await this.authenticateBrowserSession(
            deps, storage, projectId, persona, config, verifyOrigin, signal, tenantId, runId, persist,
          )
        }
        const factorRun: SignInFactorRun = runId === undefined ? { kind: 'no_run' } : { kind: 'run', runId }
        const { signIn } = credentialRequest(persona)
        const turn = { providers: signIn.idpOrigins, signal, killSwitch: this.killSwitch, tenantId }
        // Read anew: the password or the session may have changed while the account waited for its turn.
        return await this.signInTurns().take(turn, endedWith =>
          runSignInPair(deps, credentialRequest(resolve()), factorRun, endedWith),
        )
      }
      case 'json': {
        const { email, password } = credentialRequest(persona)
        return await jsonLoginStrategy(
          deps, persona, config, email, password, targetOrigin, plaintext, signal, tenantId, persist, runId,
        )
      }
      case 'imported': {
        // Every (re)mint re-resolves the persona: an operator re-import writes a new credential file and deletes the old.
        const readCustody = () => {
          const current = [...this.custody.resolvePersonas(storage, projectId, [persona.id]).values()][0]
          if (!current?.secretPath) {
            throw new PersonaAuthError('AUTH_FAILED', `Persona "${persona.handle}" has no imported credential file.`)
          }
          const secret = this.custody.readLoginCredentials(current.secretPath, { allowEmptyEmail: true }).password
          return { secret, sessionPath: current.sessionPath }
        }
        return await importedLoginStrategy(
          deps, persona, config, readCustody, targetOrigin, signal, tenantId, persist,
        )
      }
      default:
        return assertNever(adapter, 'PersonaLoginAdapter')
    }
  }

  /** From here on, what a page of the run's sign-ins changes at the lab's Firestore takes its turn there. Returns the unbind. */
  bindRunChangeTurns(runId: string, turns: RunSignInTurns): () => void {
    this.runChangeTurns.set(runId, turns)
    return () => {
      if (this.runChangeTurns.get(runId) === turns) this.runChangeTurns.delete(runId)
    }
  }

  private changeTurnsOf(runId: string | undefined, requestAsks: RequestAsks): ChangeTurns {
    const turns = runId === undefined ? undefined : this.runChangeTurns.get(runId)
    return turns?.(requestAsks) ?? OUTSIDE_SCAN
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

  /**
   * Invoked on a persona-bound expiry (401, session-expired 403, login redirect, GraphQL/tRPC UNAUTHENTICATED, SPA
   * login shell). Returns a typed {@link ReauthOutcome}: refresh failures, kill-switch trips, and missing pool
   * registrations stay distinguishable instead of erasing into `false`. Pool-backed personas coordinate via
   * generation dedup + per-entry pacing/circuit breaker and are always gated by `killSwitch`.
   */
  async requestReauthOutcome(
    handle: string,
    trigger: RefreshTrigger,
    runId?: string,
    signal?: AbortSignal,
  ): Promise<ReauthOutcome> {
    if (signal?.aborted) return { kind: 'skipped', reason: 'aborted' }
    const normalizedRunId = normalizePoolRunId(runId)
    if (this.sessionPool.has(handle, runId)) {
      if (this.killSwitch.isActive(this.sessionPool.tenantId(handle, runId)))
        return { kind: 'skipped', reason: 'kill_switch' }
      // `signal` detaches this caller only; the run's own stop cancels the renewal, which then settles after teardown.
      const run = normalizedRunId ? this.runControllers.get(normalizedRunId) : undefined
      if (run?.controller.signal.aborted) return { kind: 'skipped', reason: 'aborted' }
      try {
        const outcome = await this.sessionPool.refresh(handle, trigger, runId, { signal })
        const waits = outcome === 'failed' || outcome === 'paced'
        if (waits && this.sessionPool.isThrottled(handle, runId))
          return { kind: 'skipped', reason: 'throttled' }
        return poolRefreshToReauthOutcome(outcome)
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

  /** {@link mintIsolatedPersonaSession} for the proof round whose script asked for it (`user.loginAs`). */
  async mintRoundPersonaSession(
    askedBy: SignInAsker & { readonly kind: 'round' },
    personaHandle: string,
    runId: string | undefined,
    options: IsolatedMintOptions,
  ): Promise<IsolatedMintResult> {
    return await this.mintIsolated(askedBy, personaHandle, runId, options)
  }

  /**
   * Mint a fresh, isolated persona session without persisting or rotating `sessionPool`: `unisolatable` for a static,
   * imported or captured credential, `fault` when the store or config names no login to run. The sign-ins of one account take turns,
   * and one the app throttled is tried again after the wait it named, as long as somebody is `waiting`.
   * THROWS when the login itself aborts or yields no session. A `fork` universe signs in
   * to that lab fork only (`loginHostIn`): not one byte reaches the live target.
   */
  async mintIsolatedPersonaSession(
    personaHandle: string,
    runId: string | undefined,
    options: IsolatedMintOptions,
  ): Promise<IsolatedMintResult> {
    return await this.mintIsolated(ASKED_BY_HOST, personaHandle, runId, options)
  }

  private async mintIsolated(
    askedBy: SignInAsker,
    personaHandle: string,
    runId: string | undefined,
    options: IsolatedMintOptions,
  ): Promise<IsolatedMintResult> {
    const runKey = normalizePoolRunId(runId)
    const entry = runKey ? this.runControllers.get(runKey) : undefined
    const registered = entry?.personas?.get(personaHandle)
    const login = resolveIsolatedLogin(personaHandle, runKey, registered, options)
    if (login.kind !== 'login') return login
    const { target, originAllowlist, headerName, gateway } = login
    const runSignal = entry?.controller.signal
    const effectiveSignal =
      options.signal && runSignal
        ? AbortSignal.any([options.signal, runSignal])
        : (options.signal ?? runSignal)
    // A scripted login that fails is `mint_failed` (throws), never `unisolatable` (rides shared).
    if (effectiveSignal?.aborted)
      throw new Error(`Isolated login of persona "${personaHandle}" aborted before it ran.`)
    const app = appCopyOf(options.universe, originAllowlist[0] ?? target.projectId)
    const signal = AbortSignal.any([options.waiting, ...(effectiveSignal ? [effectiveSignal] : [])])
    const tenantId = target.storage.project(target.projectId).tenantId ?? null
    const signedIn = await this.signInTurns().takeUntilLetIn(
      { account: `${app} ${target.personaId}`, app, signal, killSwitch: this.killSwitch, tenantId },
      () =>
        this.loginHostIn(options.universe).signIn(
          askedBy,
          target.storage,
          target.projectId,
          target.personaId,
          effectiveSignal,
          runKey,
          // A round asks for it, and waits.
          { persist: false, changeTurns: this.changeTurnsOf(runKey, AbortSignal.abort()) },
        ),
    )
    const authRes = unwrapOrThrow(signedIn, signInError)
    if (!authRes.session)
      throw new Error(`Isolated login of persona "${personaHandle}" returned no session.`)
    const origin =
      options.origin && originAllowlist.includes(options.origin)
        ? options.origin
        : originAllowlist[0]
    const session =
      origin &&
      mintedSessionToIsolatedResult(authRes.session, originAllowlist, origin, gateway, headerName)
    if (!session)
      return {
        ...{ kind: 'fault', why: 'no_credential_for_origin' },
        detail: `isolated login of persona "${personaHandle}" holds no credential for ${origin ?? 'any origin'}`,
      }
    return { kind: 'minted', session }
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

  /** What the lab offers this account's sign-in (`lab-sign-in-providers.ts`). */
  protected signInOf(...args: Parameters<typeof personaSignIn>): PersonaSignIn {
    return personaSignIn(...args)
  }

  protected async authenticateBrowserSession(
    deps: PersonaAuthStrategyDeps,
    ...args: StrategyArgs<typeof browserSessionLoginStrategy>
  ): ReturnType<typeof browserSessionLoginStrategy> {
    return await browserSessionLoginStrategy(deps, ...args)
  }
}

/** The login host of ONE lab fork (`loginHostIn`): every sign-in transport it owns is confined to the fork's egress. */
class ForkPersonaAuthManager extends PersonaAuthManager {
  readonly #dial: RuntimeForkDial

  constructor(options: PersonaAuthManagerOptions, dial: RuntimeForkDial) {
    super(options)
    this.#dial = dial
  }

  protected override universe(): EgressUniverse {
    return egressUniverseOf(this.#dial)
  }

  /** A fork reaches none of the lab's external parties, the mail catcher included: no mail of its app ever comes. */
  protected override signInOf(...args: Parameters<typeof personaSignIn>): PersonaSignIn {
    const signIn = super.signInOf(...args)
    if (signIn.emailCode.kind !== 'lab_mail') return signIn
    const reason = 'An account that signs in by a mailed link or code cannot sign in inside a lab fork.'
    throw new PersonaAuthError('UNSUPPORTED_ADAPTER', reason)
  }

  /** A captured browser session refreshes through a pooled browser context whose egress no fork confines. */
  protected override authenticateBrowserSession(): ReturnType<typeof browserSessionLoginStrategy> {
    const reason = 'A captured browser session cannot be refreshed inside a lab fork.'
    return Promise.reject(new PersonaAuthError('UNSUPPORTED_ADAPTER', reason))
  }
}

const notServed = (origin: string): string =>
  `${origin} is not served by the lab fork this login runs in; no request was sent.`

/**
 * Credential egress of a persona login inside ONE lab fork (`LoginUniverse` `fork`): the login keeps the canonical
 * target URL and `Host` bytes, and only the socket dials the fork's host loopback forwarder (as the broker's
 * `preserve_logical` fork remap does for the hop itself). Fail closed: any other origin, the live target's sibling
 * ports and third-party sign-in hosts included, is refused before a byte is sent, since no fork serves it.
 */
export function forkLoginEgress(base: EgressBoundary, dial: RuntimeForkDial): EgressBoundary {
  const fork = createLoopbackTargetDial(dial)
  if (fork === null)
    throw new PersonaAuthError('ORIGIN_REFUSED', 'The lab fork has no loopback forwarder to dial.')
  assertForkHopIsolated(dial, null)
  const forwarder = new URL(fork.forwarderOrigin)
  return createEgressBoundary({
    fetch: async (urlInput, init = {}, policy = {}) => {
      const url = new URL(urlInput)
      if (url.origin !== fork.canonicalOrigin)
        throw new PersonaAuthError('ORIGIN_REFUSED', notServed(url.origin))
      const physical = new URL(url.href)
      physical.host = forwarder.host
      const headers = new Headers(init.headers)
      headers.set('host', url.host)
      const sent = { ...init, headers, redirect: 'manual' } as const
      return base.fetch(physical.href, sent, forwarderPolicy(policy, forwarder.hostname, fork.physicalHost))
    },
    // The sign-in browser's proxy: the gateway serves the fork's canonical origin and refuses all else.
    createLoopbackProxy: policy =>
      base.createLoopbackProxy({ ...policy, targetDial: fork, virtualUpstreams: new Map() }),
  })
}

/** The login's own limits and audit hooks on the ONE forwarder address (its scope was judged on the canonical URL). */
function forwarderPolicy(
  policy: EgressPolicy,
  forwarderHost: string,
  bind: LoopbackBind,
): EgressPolicy {
  const { timeoutMs, maxResponseBytes, tenantId, killSwitch, onDenied, onAllow } = policy
  return {
    ...(timeoutMs !== undefined ? { timeoutMs } : {}),
    ...(maxResponseBytes !== undefined ? { maxResponseBytes } : {}),
    ...(tenantId !== undefined ? { tenantId } : {}),
    ...(killSwitch !== undefined ? { killSwitch } : {}),
    ...(onDenied !== undefined ? { onDenied } : {}),
    ...(onAllow !== undefined ? { onAllow } : {}),
    pinnedAddresses: [bind],
    allowedLoopbackOnlyHosts: [forwarderHost],
    allowHttp: true,
    followRedirects: false,
  }
}
