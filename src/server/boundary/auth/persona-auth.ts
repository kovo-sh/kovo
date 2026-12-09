/**
 * Persona authentication facade: `PersonaAuthManager` (adapter resolution + dispatch, operator session import,
 * drizzle-backed refresher scope inputs) over `PersonaAuthManagerBase` (credential transport, target validation,
 * session pool + run refresher lifecycle), plus the provider-specific pieces that stay beside it.
 * Strategy and helper bodies live in the `persona-auth-*.ts` sub-modules; every historical export of this
 * module is re-exported here unchanged.
 */

import type { AuthAdapterContext, AuthAdapterRegistry, AuthStrategyHost, CredentialAuthRequest, ImportedAuthRequest } from './spi.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { PersonaAuthError } from './persona-auth-types.ts'
import type { AuthenticateResult, PersonaAuthStrategyDeps, PersonaSessionPoolOptions, PlaywrightFormBrowserLike } from './persona-auth-types.ts'
import type { BrowserSessionChromiumLaunchOptions, PlaywrightBrowserLike } from './browser-session-auth.ts'
import { isBrowserSessionConfig, resolveRunPersonas, writePersonaSessionFile } from '../custody/vault.ts'
import type { BrowserSessionLoginConfig, MintedPersonaSession, PersonaCookieRecord, PersonaStorageSnapshot, ResolvedPersona } from '../custody/vault.ts'
import type { CustodyVault } from '../custody/spi.ts'
import type { EgressBoundary } from '../egress/spi.ts'
import type { GlobalKillSwitch } from '../../kill-switch.ts'
import { canonicalPersonaLoginAdapter } from '../../../domain.ts'
import { classifyAuthState, reauthSucceeded } from './session-liveness.ts'
import type { SessionExpiryResponseInput, SessionExpirySignal } from './session-liveness.ts'
import type { ScopeEvaluator } from '../../core/scope/spi.ts'
import { normalizeScopeOrigin } from '../../core/scope/policy.ts'
import type { ScopePolicy } from '../../core/scope/policy.ts'
import type { BoundaryStore as Store } from '../../core/ports/boundary-storage.ts'
import { buildImportedBundle, isOriginInScope, storageStateCookieToRecord } from './persona-auth-cookies.ts'
import { isJwtTokenCharCode } from './persona-auth-tokens.ts'
import { browserLoginStrategy } from './persona-auth-login.ts'
import { collectRunModifiedPaths } from './run-modified-paths.ts'
import { browserSessionLoginStrategy } from './persona-auth-browser.ts'
import { PersonaAuthManagerBase } from './persona-auth-manager-base.ts'
import { jsonLoginStrategy } from './persona-auth-json.ts'
import { importedLoginStrategy } from './persona-auth-imported.ts'
import { custodyTelemetrySnapshot } from './observed-custody-manifest.ts'
import type { CustodyTelemetryCounts } from './observed-custody-manifest.ts'

export {
  PersonaAuthError,
  type AuthenticateResult,
  type EphemeralPersonaSessionHandle,
  type EphemeralSessionBootstrapOptions,
  type FormChromiumLaunchOptions,
  type PersonaAuthErrorCode,
  type PersonaSessionClone,
  type PersonaSessionPoolOptions,
  type PersonaSessionRefreshOptions,
  type PersonaSessionRefreshOutcome,
  type PersonaSessionRegistration,
  type PlaywrightFormBrowserLike,
} from './persona-auth-types.ts'
export { generateTotp, normalizeTotpSeed } from './persona-auth-tokens.ts'
export { isHostInScope, isOriginInScope } from './persona-auth-cookies.ts'
export { PersonaSessionCloneImpl, PersonaSessionPool, personaPoolKey } from './persona-auth-pool.ts'
export { buildFormChromiumLaunchOptions, formChromiumLaunchArgs, launchDefaultChromium } from './persona-auth-browser.ts'
export { cookieRecordsFromHeader } from './persona-cookie-jar.ts'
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
  /** Minimum interval between broker-invoked 401 re-auths per persona (default 60s). */
  reauthMinIntervalMs?: number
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
}

function mfaAbortMessage(email: string): string {
  return `Authentication aborted: Multi-factor authentication (MFA / second factor) is required for ${email}. Kovo cannot bypass MFA — capture a browser session, import a cookie/token (imported adapter), or use a test account without MFA.`
}

/** Import a Playwright `storageState` object (passkey / hardware-MFA apps). */
export function importStorageState(input: unknown, allowlist: readonly string[]): { session: MintedPersonaSession; origins: string[] } {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new PersonaAuthError('AUTH_FAILED', 'storageState must be a JSON object.')
  }
  const rec = input as { cookies?: unknown; origins?: unknown }
  const cookies = Array.isArray(rec.cookies)
    ? rec.cookies.map(storageStateCookieToRecord).filter((cookie): cookie is PersonaCookieRecord => Boolean(cookie))
    : []
  const storageByOrigin = new Map<string, PersonaStorageSnapshot>()
  if (Array.isArray(rec.origins)) {
    for (const entry of rec.origins.slice(0, 64)) {
      if (!entry || typeof entry !== 'object') continue
      const originRec = entry as { origin?: unknown; localStorage?: unknown }
      if (typeof originRec.origin !== 'string') continue
      let origin: string
      try { origin = new URL(originRec.origin).origin } catch { continue }
      const local: Record<string, string> = {}
      if (Array.isArray(originRec.localStorage)) {
        for (const item of originRec.localStorage.slice(0, 256)) {
          if (!item || typeof item !== 'object') continue
          const pair = item as { name?: unknown; value?: unknown }
          if (typeof pair.name === 'string' && typeof pair.value === 'string') local[pair.name] = pair.value
        }
      }
      if (Object.keys(local).length) storageByOrigin.set(origin, { localStorage: local })
    }
  }
  return buildImportedBundle({ cookies, headersByOrigin: new Map(), storageByOrigin, allowlist })
}

const HAR_HEADER_ALLOW = /^(authorization|cookie|x-[a-z0-9-]*csrf[a-z0-9-]*|x-xsrf-token|x-tenant-id|x-org-id|x-organization-id)$/i

/** Import a HAR capture: cookies, Authorization/Cookie, tenant/org/CSRF headers per origin. */
export function importHar(input: unknown, allowlist: readonly string[]): { session: MintedPersonaSession; origins: string[] } {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new PersonaAuthError('AUTH_FAILED', 'HAR must be a JSON object.')
  }
  const log = (input as { log?: unknown }).log
  const entries = log && typeof log === 'object' ? (log as { entries?: unknown }).entries : undefined
  if (!Array.isArray(entries)) {
    throw new PersonaAuthError('AUTH_FAILED', 'HAR is missing log.entries.')
  }
  const headersByOrigin = new Map<string, Record<string, string>>()
  const cookies: PersonaCookieRecord[] = []
  for (const entry of entries.slice(0, 5_000)) {
    if (!entry || typeof entry !== 'object') continue
    const request = (entry as { request?: unknown }).request
    if (!request || typeof request !== 'object') continue
    const req = request as { url?: unknown; headers?: unknown; cookies?: unknown }
    if (typeof req.url !== 'string') continue
    let origin: string
    let parsed: URL
    try {
      parsed = new URL(req.url)
      origin = parsed.origin
    } catch {
      continue
    }
    if (isOriginInScope(origin, allowlist)) {
      const headers = headersByOrigin.get(origin) ?? {}
      if (Array.isArray(req.headers)) {
        for (const header of req.headers) {
          if (!header || typeof header !== 'object') continue
          const pair = header as { name?: unknown; value?: unknown }
          if (typeof pair.name !== 'string' || typeof pair.value !== 'string') continue
          if (!HAR_HEADER_ALLOW.test(pair.name)) continue
          headers[pair.name] = pair.value
        }
      }
      if (Object.keys(headers).length) headersByOrigin.set(origin, headers)
    }
    if (Array.isArray(req.cookies)) {
      for (const rawCookie of req.cookies.slice(0, 64)) {
        const cookie = storageStateCookieToRecord({
          ...(rawCookie && typeof rawCookie === 'object' ? rawCookie : {}),
          domain: (rawCookie && typeof rawCookie === 'object' && typeof (rawCookie as { domain?: unknown }).domain === 'string'
            ? (rawCookie as { domain: string }).domain
            : parsed.hostname),
        })
        if (cookie) cookies.push(cookie)
      }
    }
  }
  return buildImportedBundle({ cookies, headersByOrigin, storageByOrigin: new Map(), allowlist })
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

/** Arguments of an extracted login strategy after its injected `PersonaAuthStrategyDeps`. */
type StrategyArgs<F> = F extends (deps: PersonaAuthStrategyDeps, ...args: infer A) => unknown ? A : never

export class PersonaAuthManager extends PersonaAuthManagerBase {
  constructor(options: PersonaAuthManagerOptions = {}) {
    super(options, mfaAbortMessage)
  }

  /**
   * SE-42-08 live custody telemetry: `auth.custody_manifest.enforced` (unattended-refresh minter decisions) and
   * `auth.exp_refresh.scheduled` (JWT `exp` refresh points) counted by the default custody event sink.
   */
  custodyTelemetry(): CustodyTelemetryCounts {
    return custodyTelemetrySnapshot()
  }

  /** Import operator-captured session state (Playwright storageState or HAR) for MFA-hardened apps. */
  async importSession(
    storage: Store,
    projectId: string,
    personaId: string,
    input: unknown,
    format: 'storage-state' | 'har' | 'auto' = 'auto',
  ): Promise<AuthenticateResult> {
    const resolved = resolveRunPersonas(storage, projectId, [personaId])
    const persona = [...resolved.values()][0]
    if (!persona) throw new PersonaAuthError('AUTH_FAILED', 'Persona not found.')
    if (persona.authKind !== 'login' || !persona.sessionPath) {
      throw new PersonaAuthError('UNSUPPORTED_ADAPTER', `Persona "${persona.handle}" is not a login persona.`)
    }
    const looksLikeHar = Boolean(input && typeof input === 'object' && 'log' in (input as Record<string, unknown>))
    const resolvedFormat = format === 'auto' ? (looksLikeHar ? 'har' : 'storage-state') : format
    const imported = resolvedFormat === 'har'
      ? importHar(input, persona.originAllowlist)
      : importStorageState(input, persona.originAllowlist)
    const session: MintedPersonaSession = {
      ...imported.session,
      adapterUsed: 'import',
      scrubTokens: [...new Set([...(imported.session.scrubTokens ?? []), ...(persona.secretHistory ?? [])])],
    }
    writePersonaSessionFile(persona.sessionPath, session)
    return {
      personaId: persona.id,
      handle: persona.handle,
      adapterUsed: 'import',
      headerType: session.headerType,
      ...(session.expiresAt ? { expiresAt: session.expiresAt } : {}),
      session,
    }
  }

  async authenticatePersona(
    storage: Store,
    projectId: string,
    personaId: string,
    signal?: AbortSignal,
    runId?: string,
    options?: { persist?: boolean },
  ): Promise<AuthenticateResult> {
    const persist = options?.persist !== false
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
    const secretPath = persona.secretPath
    const credentialRequest = (): CredentialAuthRequest => {
      const { email, password } = this.custody.readLoginCredentials(secretPath)
      return { kind: 'credential', persona, config, email, password, targetOrigin, signal, tenantId, persist }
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

  /** Per-call adapter context: built-in strategy primitives bound to this manager + boundary SPIs. */
  private authAdapterContext(storage: Store, projectId: string, runId?: string): AuthAdapterContext {
    const host: AuthStrategyHost = {
      authenticateBrowserLogin: r =>
        this.authenticateBrowserLogin(r.persona, r.config, r.email, r.password, r.targetOrigin, r.signal, r.tenantId, r.persist),
      authenticateJson: r => this.authenticateJson(r.persona, r.config, r.email, r.password, r.targetOrigin, r.signal, r.tenantId, r.persist, runId),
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

  private async authenticateBrowserSession(...args: StrategyArgs<typeof browserSessionLoginStrategy>): Promise<AuthenticateResult> {
    return await browserSessionLoginStrategy(this.strategyDeps, ...args)
  }

  private async authenticateJson(...args: StrategyArgs<typeof jsonLoginStrategy>): Promise<AuthenticateResult> {
    return await jsonLoginStrategy(this.strategyDeps, ...args)
  }

  private async authenticateBrowserLogin(...args: StrategyArgs<typeof browserLoginStrategy>): Promise<AuthenticateResult> {
    return await browserLoginStrategy(this.strategyDeps, ...args)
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
