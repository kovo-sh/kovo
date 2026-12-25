/**
 * Persona authentication facade: `PersonaAuthManager` (adapter resolution + dispatch,
 * drizzle-backed refresher scope inputs) over `PersonaAuthManagerBase` (credential transport, target validation,
 * session pool + run refresher lifecycle), plus the provider-specific pieces that stay beside it.
 * Strategy and helper bodies live in the `persona-auth-*.ts` sub-modules; every historical export of this
 * module is re-exported here unchanged.
 */

import type { AuthAdapterContext, AuthAdapterRegistry, AuthStrategyHost, CredentialAuthRequest, ImportedAuthRequest } from './spi.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { CLOSE_AFTER_SIGN_IN, PersonaAuthError } from './persona-auth-types.ts'
import type {
  AfterSignIn,
  AuthenticateResult,
  CredentialPlaintextGrant,
  PersonaAuthStrategyDeps,
  PersonaSessionPoolOptions,
  PlaywrightFormBrowserLike,
} from './persona-auth-types.ts'
import type { BrowserSessionChromiumLaunchOptions, PlaywrightBrowserLike } from './browser-session-auth.ts'
import { isBrowserSessionConfig } from '../custody/vault.ts'
import { peerHeaderCredentials } from '../custody/vault-peer-credentials.ts'
import { personaSignIn, type PersonaSignIn } from '../custody/lab-sign-in-providers.ts'
import type { ResolvedPersona } from '../custody/vault.ts'
import type { CustodyVault } from '../custody/spi.ts'
import { createEgressBoundary, defaultEgressBoundary } from '../egress/spi.ts'
import type { EgressBoundary } from '../egress/spi.ts'
import type { EgressPolicy } from '../egress/gateway.ts'
import { forkDialContextOf, forkVirtualUpstreamsOf } from '../egress/wire-target.ts'
import type { RuntimeForkDial } from '../../core/ports/kovo-scan-runtime-http.ts'
import { DEFAULT_MAX_RESPONSE_BYTES, DEFAULT_TIMEOUT_MS } from '../egress/gateway-headers.ts'
import { globalKillSwitch } from '../../kill-switch.ts'
import type { GlobalKillSwitch } from '../../kill-switch.ts'
import { canonicalPersonaLoginAdapter, isLocalLabEnvEnabled } from '../../../domain.ts'
import { classifyAuthState, reauthSucceeded } from './session-liveness.ts'
import type { SessionExpiryResponseInput, SessionExpirySignal } from './session-liveness.ts'
import type { ScopeEvaluator } from '../../core/scope/spi.ts'
import { normalizeScopeOrigin } from '../../core/scope/policy.ts'
import type { ScopePolicy } from '../../core/scope/policy.ts'
import type { BoundaryStore as Store } from '../../core/ports/boundary-storage.ts'
import { isJwtTokenCharCode } from './auth-credential-codec.ts'
import { runSignInPair } from './sign-in-pair.ts'
import { collectRunModifiedPaths } from './run-modified-paths.ts'
import { browserSessionLoginStrategy } from './persona-auth-browser.ts'
import { PersonaAuthManagerBase } from './persona-auth-manager-base.ts'
import type { LoginUniverse } from '../../broker-session-isolation.ts'
import { jsonLoginStrategy } from './persona-auth-json.ts'
import { importedLoginStrategy } from './persona-auth-imported.ts'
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
  type PlaywrightFormBrowserLike,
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
  launchBrowser?: (pinnedHosts?: ReadonlyMap<string, readonly string[]>) => Promise<PlaywrightFormBrowserLike>
  /** Injectable Chromium launcher for universal `browser_session` refresh (deterministic contract tests). */
  launchBrowserSession?: (opts: BrowserSessionChromiumLaunchOptions) => Promise<PlaywrightBrowserLike>
  timeoutMs?: number
  /** Injectable DNS resolver for deterministic SSRF/rebinding checks in tests. */
  resolveHost?: (hostname: string) => Promise<string[]>
  /** Kill switch checked before every credential/refresh request (defaults to `globalKillSwitch`). */
  killSwitch?: GlobalKillSwitch
  /** Optional pacing/backoff/circuit options for the owned `PersonaSessionPool`. */
  sessionPoolOptions?: PersonaSessionPoolOptions
  /** Auth strategy registry (defaults to `defaultAuthAdapterRegistry`; override for custom adapters/tests). */
  authAdapters?: AuthAdapterRegistry
  /** Boundary SPIs exposed to adapters (default: canonical egress gateway / custody vault / scope evaluator). */
  egressBoundary?: EgressBoundary
  custodyVault?: CustodyVault
  scopeEvaluator?: ScopeEvaluator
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

function withLabHosts(options: PersonaAuthManagerOptions): PersonaAuthManagerOptions {
  if (options.labHosts === undefined) return options
  const egress = options.egressBoundary ?? defaultEgressBoundary
  return { ...options, egressBoundary: labAwareEgress(egress, options.labHosts, options.killSwitch ?? globalKillSwitch) }
}

function mfaAbortMessage(email: string): string {
  return `Authentication aborted: Multi-factor authentication (MFA / second factor) is required for ${email}. Kovo cannot bypass MFA — capture a browser session, import a cookie/token (imported adapter), or use a test account without MFA.`
}

const MAX_JWT_SCAN_CHARS = 256 * 1024
const MAX_LINEAR_JWT_LENGTH = 4_096

/**
 * Strictly linear O(N) single-pass JWT candidate scanner (R2-H-23).
 * Visits every character at most once by partitioning input into disjoint `[A-Za-z0-9_.-]+` runs,
 * eliminating quadratic backtracking on crafted `-eyJ...` or dotted inputs.
 */
export function scanJwtCandidatesLinear(
  text: string,
  options: { maxInputChars?: number; maxTokenChars?: number; maxCandidates?: number } = {},
): string[] {
  const limit = Math.min(text.length, Math.max(0, options.maxInputChars ?? MAX_JWT_SCAN_CHARS))
  const maxTokenChars = Math.max(64, options.maxTokenChars ?? MAX_LINEAR_JWT_LENGTH)
  const maxCandidates = Math.max(1, options.maxCandidates ?? 24)
  const out: string[] = []
  let i = 0
  while (i < limit) {
    if (!isJwtTokenCharCode(text.charCodeAt(i))) {
      i += 1
      continue
    }
    const start = i
    let dot1 = -1
    let dot2 = -1
    let extraDot = false
    while (i < limit && isJwtTokenCharCode(text.charCodeAt(i))) {
      if (text.charCodeAt(i) === 46) {
        if (dot1 === -1) dot1 = i
        else if (dot2 === -1) dot2 = i
        else extraDot = true
      }
      i += 1
    }
    const len = i - start
    if (extraDot || dot1 === -1 || dot2 === -1) continue
    if (len < 38 || len > maxTokenChars) continue
    const seg1Len = dot1 - start
    const seg2Len = dot2 - (dot1 + 1)
    const seg3Len = i - (dot2 + 1)
    if (seg1Len < 13 || seg2Len < 13 || seg3Len < 10) continue
    if (!text.startsWith('eyJ', start) || !text.startsWith('eyJ', dot1 + 1)) continue
    out.push(text.slice(start, i))
    if (out.length >= maxCandidates) break
  }
  return out
}

export { fingerprintLoginShell } from './session-liveness.ts'
export { reauthSucceeded }
export type { ReauthOutcome, SessionExpiryReason, SessionExpiryResponseInput, SessionExpirySignal } from './session-liveness.ts'

/** Report actionable expiry from the same response classifier used during browser refresh. */
export function detectSessionExpiry(input: SessionExpiryResponseInput): SessionExpirySignal {
  const verdict = classifyAuthState(input)
  if (verdict.status === 'blocked') return { expired: false, reason: null, blocked: verdict.reason }
  if (verdict.status === 'inconclusive') return { expired: false, reason: null, inconclusive: verdict.reason }
  if (verdict.status !== 'dead') return { expired: false, reason: null }
  const { reason, redirectTarget } = verdict
  return { expired: true, reason, ...(redirectTarget !== undefined ? { redirectTarget } : {}) }
}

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

/** Arguments of an extracted login strategy after its injected `PersonaAuthStrategyDeps`. */
type StrategyArgs<F> = F extends (deps: PersonaAuthStrategyDeps, ...args: infer A) => unknown ? A : never

export class PersonaAuthManager extends PersonaAuthManagerBase {
  private readonly options: PersonaAuthManagerOptions

  constructor(options: PersonaAuthManagerOptions = {}) {
    super(withLabHosts(options), mfaAbortMessage)
    this.options = options
  }

  protected loginHostIn(universe: LoginUniverse): Pick<PersonaAuthManager, 'authenticatePersona'> {
    switch (universe.kind) {
      case 'canonical':
        return this
      case 'fork': {
        // The fork serves neither the lab's external parties nor an embedder's own transport: both stay out of it.
        const { fetchImpl: _transport, labHosts: _parties, egressBoundary, ...rest } = this.options
        const egress = forkLoginEgress(egressBoundary ?? defaultEgressBoundary, universe.dial)
        return new ForkPersonaAuthManager({ ...rest, egressBoundary: egress })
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

  async authenticatePersona(
    storage: Store,
    projectId: string,
    personaId: string,
    signal?: AbortSignal,
    runId?: string,
    options?: { persist?: boolean; afterSignIn?: AfterSignIn },
  ): Promise<AuthenticateResult> {
    const persist = options?.persist !== false
    const afterSignIn = options?.afterSignIn ?? CLOSE_AFTER_SIGN_IN
    const project = storage.project(projectId)
    const tenantId = project.tenantId ?? null
    this.killSwitch.assertAllowed(tenantId)
    if (signal?.aborted) {
      throw (signal.reason instanceof Error ? signal.reason : new PersonaAuthError('AUTH_FAILED', 'Persona authentication aborted.'))
    }
    const resolved = this.custody.resolvePersonas(storage, projectId, [personaId])
    const persona = [...resolved.values()][0]
    if (!persona) throw new PersonaAuthError('AUTH_FAILED', 'Persona not found.')
    if (persona.authKind !== 'login') {
      throw new PersonaAuthError('UNSUPPORTED_ADAPTER', `Persona "${persona.handle}" uses static ${persona.authKind} auth, not email+password login.`)
    }
    if (!persona.secretPath || (persist && !persona.sessionPath) || !persona.loginConfig) {
      throw new PersonaAuthError('AUTH_FAILED', `Persona "${persona.handle}" is missing login configuration or credential file.`)
    }

    const config = persona.loginConfig
    const defaultTargetOrigin = persona.originAllowlist[0]
    if (!defaultTargetOrigin) {
      throw new PersonaAuthError('AUTH_FAILED', `Persona "${persona.handle}" has no allowlisted origin configured.`)
    }

    const adapterId = canonicalPersonaLoginAdapter(config.adapter)
    const adapter = adapterId ? this.authAdapters.get(adapterId) : undefined
    if (!adapterId || !adapter) {
      throw new PersonaAuthError('UNSUPPORTED_ADAPTER', `No auth adapter is registered for "${String(config.adapter)}".`)
    }
    const adapterContext = this.authAdapterContext(storage, projectId, runId)
    const targetOrigin = defaultTargetOrigin
    // Plaintext credentials only for Kovo's own lab: a local-lab project on a lab-enabled server, and then only to
    // exactly allowlisted lab origins (`isLabCredentialOrigin`); every other project stays HTTPS-only.
    const plaintext: CredentialPlaintextGrant =
      project.environment === 'local-lab' && isLocalLabEnvEnabled() ? 'local_lab' : 'https_only'
    const secretPath = persona.secretPath
    const credentialRequest = (): CredentialAuthRequest => {
      const { email, password } = this.custody.readLoginCredentials(secretPath)
      const signIn = this.signInOf(storage, projectId, config, email)
      return {
        kind: 'credential', persona, config, email, password, targetOrigin, plaintext, signIn, afterSignIn, signal, tenantId, persist,
        peerCredentials: () => peerHeaderCredentials(storage, projectId, persona.id),
      }
    }
    switch (adapter.requestKind) {
      case 'browser_session':
        return isBrowserSessionConfig(config)
          ? await adapter.authenticate(
            { kind: 'browser_session', persona, config, defaultTargetOrigin, signal, tenantId, runId, persist },
            adapterContext,
          )
          : await adapter.authenticate(credentialRequest(), adapterContext)
      case 'credential':
        return await adapter.authenticate(credentialRequest(), adapterContext)
      case 'imported':
        return await adapter.authenticate({ kind: 'imported', persona, config, targetOrigin, signal, tenantId, persist }, adapterContext)
      default:
        return assertNever(adapter, 'Unhandled auth adapter request kind')
    }
  }

  /** What the lab offers this account's sign-in (`lab-sign-in-providers.ts`). */
  protected signInOf(...args: Parameters<typeof personaSignIn>): PersonaSignIn {
    return personaSignIn(...args)
  }

  /** Per-call adapter context: built-in strategy primitives bound to this manager + boundary SPIs. */
  private authAdapterContext(storage: Store, projectId: string, runId?: string): AuthAdapterContext {
    const host: AuthStrategyHost = {
      authenticateBrowserLogin: r =>
        runSignInPair(
          this.strategyDeps,
          r,
          runId === undefined ? { kind: 'no_run' } : { kind: 'run', runId },
        ),
      authenticateJson: r =>
        this.authenticateJson(
          r.persona, r.config, r.email, r.password, r.targetOrigin, r.plaintext, r.signal, r.tenantId, r.persist, runId,
        ),
      authenticateImported: r => this.authenticateImported(storage, projectId, r),
      authenticateBrowserSession: (r, targetOrigin) => this.authenticateBrowserSession(storage, projectId, r.persona, r.config, targetOrigin, r.signal, r.tenantId, r.runId, r.persist),
    }
    return Object.freeze({ host: Object.freeze(host), egress: this.egress, custody: this.custody, scope: this.scope })
  }

  /**
   * R4-H-3: Derive mandatory host-side `ScopePolicy` and run-mutated paths (from `broker_exchanges`
   * write exchanges) for unattended `refreshBrowserSession` invocations.
   */
  protected resolveBrowserRefresherHostInputs(
    storage: Store,
    projectId: string,
    persona: ResolvedPersona,
    approvedIdpOrigins?: readonly string[],
    explicitRunId?: string,
  ): { scopePolicy: ScopePolicy; modifiedPaths: string[] } {
    try {
      storage.flushNow()
    } catch {
      // Best-effort flush before reading broker write exchanges.
    }

    const project = storage.project(projectId)
    let scopedRunId = explicitRunId ? storage.boundaryRows.projectRunId(project.id, explicitRunId) : null
    const activeRunIds = storage.boundaryRows.nonTerminalProjectRunIds(project.id)
    if (!scopedRunId && activeRunIds.length > 0) scopedRunId = activeRunIds[0]!

    const collectProjectTargetOrigins = (): string[] => {
      const targetOriginSet = new Set<string>()
      const addTarget = (raw: string | undefined) => {
        if (!raw) return
        const norm = normalizeScopeOrigin(raw)
        if (norm) targetOriginSet.add(norm)
      }
      for (const seed of project.seeds ?? []) addTarget(seed)
      for (const def of project.defaultScope ?? []) addTarget(def)
      for (const asset of storage.boundaryRows.projectAssetOrigins(project.id)) {
        if (!asset.thirdParty) addTarget(asset.origin)
      }
      for (const allowed of persona.originAllowlist) addTarget(allowed)
      return [...targetOriginSet]
    }

    let scopePolicy: ScopePolicy
    if (scopedRunId) {
      const runPolicy = storage.scopePolicy(scopedRunId)
      scopePolicy = runPolicy.targetOrigins.length > 0
        ? runPolicy
        : { ...runPolicy, targetOrigins: collectProjectTargetOrigins() }
    } else {
      scopePolicy = {
        mode: project.environment === 'local-lab' ? 'ephemeral_lab' : 'prod_readonly',
        targetOrigins: collectProjectTargetOrigins(),
        authOrigins: [...(approvedIdpOrigins ?? [])],
        routeDenylist: [],
      }
    }

    // C7-B: origin-scoped, 2xx/3xx-only write set (see collectRunModifiedPaths).
    const writeRows = storage.boundaryRows.runWriteExchanges(scopedRunId ? [scopedRunId] : activeRunIds)
    return { scopePolicy, modifiedPaths: collectRunModifiedPaths(writeRows) }
  }

  protected async authenticateBrowserSession(...args: StrategyArgs<typeof browserSessionLoginStrategy>): Promise<AuthenticateResult> {
    return await browserSessionLoginStrategy(this.strategyDeps, ...args)
  }

  private async authenticateJson(...args: StrategyArgs<typeof jsonLoginStrategy>): Promise<AuthenticateResult> {
    return await jsonLoginStrategy(this.strategyDeps, ...args)
  }

  /** `imported` custody: each (re)mint re-reads the persona credential file, so an operator re-import is picked up. */
  /**
   * `imported` custody: each (re)mint re-resolves the persona, so an operator re-import (which writes a new
   * credential file and deletes the old one) is picked up by the very next refresh.
   */
  private async authenticateImported(storage: Store, projectId: string, request: ImportedAuthRequest): Promise<AuthenticateResult> {
    const { persona, config, targetOrigin, signal, tenantId, persist } = request
    const readCustody = () => {
      const current = [...this.custody.resolvePersonas(storage, projectId, [persona.id]).values()][0]
      if (!current?.secretPath) {
        throw new PersonaAuthError('AUTH_FAILED', `Persona "${persona.handle}" has no imported credential file.`)
      }
      const secret = this.custody.readLoginCredentials(current.secretPath, { allowEmptyEmail: true }).password
      return { secret, sessionPath: current.sessionPath }
    }
    return await importedLoginStrategy(this.strategyDeps, persona, config, readCustody, targetOrigin, signal, tenantId, persist)
  }
}

/** The login host of ONE lab fork (`loginHostIn`): every sign-in transport it owns is confined to the fork's egress. */
class ForkPersonaAuthManager extends PersonaAuthManager {
  /** A fork reaches none of the lab's external parties, the mail catcher included: no mail of its app ever comes. */
  protected override signInOf(...args: Parameters<typeof personaSignIn>): PersonaSignIn {
    const signIn = super.signInOf(...args)
    if (signIn.emailCode.kind !== 'lab_mail') return signIn
    const reason = 'An account that signs in by a mailed link or code cannot sign in inside a lab fork.'
    throw new PersonaAuthError('UNSUPPORTED_ADAPTER', reason)
  }

  /** A captured browser session refreshes through a pooled browser context whose egress no fork confines. */
  protected override authenticateBrowserSession(): Promise<AuthenticateResult> {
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
  const fork = forkDialContextOf(dial)
  if (fork === null)
    throw new PersonaAuthError('ORIGIN_REFUSED', 'The lab fork has no loopback forwarder to dial.')
  return createEgressBoundary({
    fetch: async (urlInput, init = {}, policy = {}) => {
      const url = new URL(urlInput)
      if (url.origin !== fork.canonical.origin)
        throw new PersonaAuthError('ORIGIN_REFUSED', notServed(url.origin))
      const physical = new URL(url.href)
      physical.protocol = 'http:'
      physical.host = `${fork.physicalHost}:${fork.physicalPort}`
      const headers = new Headers(init.headers)
      headers.set('host', url.host)
      const sent = { ...init, headers, redirect: 'manual' } as const
      return base.fetch(physical.href, sent, forwarderPolicy(policy, fork.physicalHost))
    },
    // The sign-in browser's proxy: the gateway serves the fork's canonical origin and refuses all else.
    createLoopbackProxy: policy =>
      base.createLoopbackProxy({ ...policy, virtualUpstreams: forkVirtualUpstreamsOf(fork) }),
  })
}

/** The login's own limits and audit hooks on the ONE forwarder address (its scope was judged on the canonical URL). */
function forwarderPolicy(policy: EgressPolicy, forwarderHost: string): EgressPolicy {
  const { timeoutMs, maxResponseBytes, tenantId, killSwitch, onDenied, onAllow } = policy
  return {
    ...(timeoutMs !== undefined ? { timeoutMs } : {}),
    ...(maxResponseBytes !== undefined ? { maxResponseBytes } : {}),
    ...(tenantId !== undefined ? { tenantId } : {}),
    ...(killSwitch !== undefined ? { killSwitch } : {}),
    ...(onDenied !== undefined ? { onDenied } : {}),
    ...(onAllow !== undefined ? { onAllow } : {}),
    pinnedAddresses: [forwarderHost],
    allowedLoopbackOnlyHosts: [forwarderHost],
    allowHttp: true,
    followRedirects: false,
  }
}
