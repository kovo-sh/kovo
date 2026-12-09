/**
 * Persona-auth browser-driven primitives: the hardened login Chromium launch, SSRF-validated host pinning and
 * context egress guards (shared with `browserLoginStrategy`), and universal `browser_session`
 * (operator-recorded storageState) authentication with auto-refresh.
 */

import { PersonaAuthError } from './persona-auth-types.ts'
import type {
  AuthenticateResult,
  FormChromiumLaunchOptions,
  PersonaAuthStore,
  PersonaAuthStrategyDeps,
  PlaywrightFormBrowserLike,
  PlaywrightFormContext,
} from './persona-auth-types.ts'
import { BrowserRefreshAbortedError, isBrowserRefreshAbortedError } from './refresh-abort.ts'
import {
  isPersonaRevoked,
  personaRevocationEpoch,
  readBrowserSessionCredentialFile,
  revokePersona,
} from '../custody/vault.ts'
import type { BrowserSessionLoginConfig, ResolvedPersona } from '../custody/vault.ts'
import {
  BrowserSessionRefreshBlockedError,
  isVerifyPathModifiedByRun,
  refreshBrowserSession,
} from './browser-session-auth.ts'
import { CAPTCHA_PATTERN } from './persona-auth-tokens.ts'
import {
  buildChromiumLaunchArgs,
  buildPlaywrightChromiumLaunchOptions,
  installBrowserContextEgressGuards,
  launchPlaywrightChromium,
} from '../browser/launch.ts'
import type {
  ChromiumPlaywrightLauncher,
  PlaywrightChromiumLaunchOptions,
} from '../browser/launch.ts'
import { classifyDetailedAddress, isLoopbackLiteral } from '../egress/gateway.ts'
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import { isLocalLabEnvEnabled } from '../../../domain.ts'
import { SessionLivenessError, observeWireBearer } from './session-liveness.ts'
import { isOriginInScope } from './persona-auth-cookies.ts'
import { normalizeHostname } from '../../public-suffix.ts'
import { personaRefreshFlightKey, runPersonaRefreshFlight } from './persona-refresh-flight.ts'

export function formChromiumLaunchArgs(options: FormChromiumLaunchOptions = {}): string[] {
  return buildChromiumLaunchArgs({
    insecureNoSandbox: options.insecureNoSandbox,
    pinnedHosts: options.pinnedHosts,
  })
}

/**
 * Build the authoritative Playwright `chromium.launch(...)` options for form/SSO persona logins.
 * Explicitly sets `chromiumSandbox: true` by default so Playwright never silently appends `--no-sandbox`.
 */
export function buildFormChromiumLaunchOptions(
  options: FormChromiumLaunchOptions & { env?: NodeJS.ProcessEnv | undefined } = {},
): PlaywrightChromiumLaunchOptions {
  const base = buildPlaywrightChromiumLaunchOptions({
    insecureNoSandbox: options.insecureNoSandbox,
    env: options.env,
    pinnedHosts: options.pinnedHosts,
  })
  return {
    ...base,
    args: formChromiumLaunchArgs({
      insecureNoSandbox: !base.chromiumSandbox,
      pinnedHosts: options.pinnedHosts,
    }),
  }
}

export async function launchDefaultChromium(
  pinnedHosts?: ReadonlyMap<string, readonly string[]>,
  deps?: {
    launch?: ChromiumPlaywrightLauncher<PlaywrightFormBrowserLike>['launch']
    env?: NodeJS.ProcessEnv
  },
): Promise<PlaywrightFormBrowserLike> {
  const launchOptions = buildFormChromiumLaunchOptions({ pinnedHosts, env: deps?.env })
  return await launchPlaywrightChromium(launchOptions, deps?.launch)
}

/**
 * Resolve form/OIDC browser candidate hosts ONCE and strip any unsafe SSRF/metadata/private/unlisted-loopback
 * addresses before pinning them into Chromium's `--host-resolver-rules` and loopback proxy.
 */
export async function resolveValidatedFormHosts(
  deps: PersonaAuthStrategyDeps,
  candidates: Iterable<string>,
  allowedOrigins: ReadonlySet<string>,
): Promise<Map<string, string[]>> {
  const allowedLoopbackHosts = new Set<string>()
  for (const origin of allowedOrigins) {
    try {
      const parsed = new URL(origin)
      const norm = normalizeHostname(parsed.hostname)
      if (norm && isLoopbackLiteral(norm)) allowedLoopbackHosts.add(norm)
    } catch {
      // Ignore malformed origins.
    }
  }
  const pinnedHosts = new Map<string, string[]>()
  const uniqueCandidates = new Set<string>()
  for (const c of candidates) {
    const norm = normalizeHostname(c)
    if (norm) uniqueCandidates.add(norm)
  }
  await Promise.all(
    [...uniqueCandidates].map(async host => {
      try {
        const addresses = await deps.resolveHost(host)
        if (!addresses.length) return
        const allowLoopback = allowedLoopbackHosts.has(host)
        const safe: string[] = []
        for (const addr of addresses) {
          const kind = classifyDetailedAddress(addr)
          if (kind === 'public') safe.push(addr)
          else if (kind === 'loopback' && allowLoopback) safe.push(addr)
          else return // Fail closed on any mixed/rebound private/metadata/loopback resolution!
        }
        if (safe.length > 0) pinnedHosts.set(host, safe)
      } catch {
        // Unresolvable hosts get no MAP rule and therefore cannot connect.
      }
    }),
  )
  return pinnedHosts
}

/**
 * Per-login authenticated host-loopback proxy for `persona-auth.ts` Chromium contexts.
 * Ensures zero unproxied browser egress, enforces SSRF/metadata/CONNECT-port/scope rules,
 * and dials only validated pinned IP addresses.
 */
/** Form/OIDC login context egress guard: exact allowed origins, loopback-only `ws:`, host SSRF safety. */
export async function installFormContextEgressGuards(
  deps: PersonaAuthStrategyDeps,
  context: PlaywrightFormContext,
  allowedOrigins: ReadonlySet<string>,
  scopeForSubresources: readonly string[],
): Promise<void> {
  await installBrowserContextEgressGuards(context, {
    blockedReason: 'Blocked by Kovo scope.',
    allowPlaintextWebSocket: url => isLoopbackLiteral(url.hostname),
    allowWebSocket: async url =>
      allowedOrigins.has(url.origin) &&
      (await deps.browserHostSafety(url.origin, scopeForSubresources)).safe,
  })
}

/** Scope, pinning, and wire-bearer state shared by the form/OIDC login request router. */
export interface FormLoginRouteGuard {
  originAllowlist: readonly string[]
  allowedOrigins: ReadonlySet<string>
  scopeForSubresources: readonly string[]
  pinnedHosts: ReadonlyMap<string, readonly string[]>
  wireBearers: Map<string, Record<string, string>>
  interceptedBearer: Set<string>
  onCaptchaRoute: () => void
}

/**
 * Form/OIDC login request router: records in-scope wire bearers, aborts CAPTCHA endpoints, and only
 * continues exact-allowed (or read-only in-scope subresource) requests whose DNS still matches the pins.
 */
export async function installFormLoginRouteGuard(
  deps: PersonaAuthStrategyDeps,
  context: PlaywrightFormContext,
  guard: FormLoginRouteGuard,
): Promise<void> {
  await context.route('**/*', async route => {
    const reqUrl = route.request().url()
    const bearer = observeWireBearer(
      guard.wireBearers,
      reqUrl,
      route.request().headers?.(),
      origin => isOriginInScope(origin, guard.originAllowlist),
    )
    if (bearer) guard.interceptedBearer.add(bearer)
    if (CAPTCHA_PATTERN.test(reqUrl)) {
      guard.onCaptchaRoute()
      await route.abort('blockedbyclient')
      return
    }
    let parsed: URL
    try {
      parsed = new URL(reqUrl)
    } catch {
      await route.abort('blockedbyclient')
      return
    }
    // Non-HTTP(S) schemes are never credential or subresource channels. Inert local
    // schemes are fulfilled empty; `file:` (and anything else) is aborted.
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      if (
        parsed.protocol === 'about:' ||
        parsed.protocol === 'data:' ||
        parsed.protocol === 'blob:'
      ) {
        if (route.fulfill) await route.fulfill({ status: 200, contentType: 'text/plain', body: '' })
        else await route.abort('blockedbyclient')
      } else {
        await route.abort('blockedbyclient')
      }
      return
    }
    try {
      const origin = parsed.origin
      const method = (route.request().method?.() ?? 'GET').toUpperCase()
      const resourceType = route.request().resourceType?.() ?? 'document'
      const isReadOnly = method === 'GET' || method === 'HEAD'
      const exactAllowed = guard.allowedOrigins.has(origin)
      const inScopeSubresource =
        isReadOnly &&
        resourceType !== 'document' &&
        isOriginInScope(origin, guard.scopeForSubresources)
      // Plaintext HTTP is only reachable for an exact allowlisted origin (loopback lab).
      if (parsed.protocol === 'http:' && !exactAllowed) {
        await route.abort('blockedbyclient')
        return
      }
      if (!exactAllowed && !inScopeSubresource) {
        await route.abort('blockedbyclient')
        return
      }
      // Re-check DNS immediately before connect: empty/unknown resolution is refused, and a
      // host pinned at launch must still resolve to the pinned address set.
      const safety = await deps.browserHostSafety(origin, guard.scopeForSubresources)
      if (!safety.safe) {
        await route.abort('blockedbyclient')
        return
      }
      const pinned = guard.pinnedHosts.get(normalizeHostname(parsed.hostname))
      if (pinned && !safety.addresses.some(address => pinned.includes(address))) {
        await route.abort('blockedbyclient')
        return
      }
      await route.continue()
      return
    } catch {
      await route.abort('blockedbyclient')
      return
    }
  })
}

/**
 * Universal, IdP-agnostic browser session authentication & auto-refresh.
 * Loads the persona's persisted Playwright `storageState` bundle into a headless Chromium
 * context routed through `EgressGateway.createLoopbackProxy`, visits `targetOrigin + verifyPath`
 * so the app's own client JS SDK refreshes short-lived JWTs/cookies, persists the updated
 * `storageState` back to disk (`0600`), and wires both TTL & on-demand 401 refresh.
 */
export async function browserSessionLoginStrategy(
  deps: PersonaAuthStrategyDeps,
  storage: PersonaAuthStore,
  projectId: string,
  persona: ResolvedPersona,
  config: BrowserSessionLoginConfig,
  targetOrigin: string,
  signal?: AbortSignal,
  tenantId?: string | null,
  runId?: string,
  persist = true,
): Promise<AuthenticateResult> {
  const project = storage.project(projectId)
  const effectiveTenantId = tenantId !== undefined ? tenantId : (project.tenantId ?? null)
  const allowLocalLab = project.environment === 'local-lab' && isLocalLabEnvEnabled()
  const verifyPath = (() => {
    if (
      typeof config.verifyPath === 'string' &&
      config.verifyPath.startsWith('/') &&
      !config.verifyPath.startsWith('//')
    ) {
      return config.verifyPath
    }
    if (config.loginUrl) {
      try {
        const u = new URL(config.loginUrl)
        if (u.origin === targetOrigin && u.pathname.startsWith('/')) {
          return `${u.pathname}${u.search}`
        }
      } catch {
        // Ignore malformed loginUrl.
      }
    }
    return '/'
  })()

  const approvedIdpOrigins = Array.isArray(config.idpOrigins)
    ? [
        ...new Set(
          config.idpOrigins.filter(
            (entry): entry is string => typeof entry === 'string' && entry.trim().length > 0,
          ),
        ),
      ]
    : undefined

  const flightKey = personaRefreshFlightKey('browser_session', persona)
  const revocationRunKey = runId ?? `project:${projectId}`
  const runRefreshOnce = (innerSignal?: AbortSignal) => {
    deps.killSwitch.assertAllowed(effectiveTenantId)
    if (innerSignal?.aborted) {
      return Promise.reject(
        innerSignal.reason instanceof Error
          ? innerSignal.reason
          : new BrowserRefreshAbortedError('Browser session refresh aborted.', {
              cause: innerSignal.reason,
            }),
      )
    }
    // Process-wide per-persona single-flight: an isolation mint and a run refresher never replay
    // the same stored storageState (rotating refresh cookies) concurrently.
    return runPersonaRefreshFlight(
      flightKey,
      async () => {
        const ksBound = deps.killSwitch.bindSignal(
          innerSignal ?? new AbortController().signal,
          effectiveTenantId,
        )
        try {
          const { bundle } = readBrowserSessionCredentialFile(persona.secretPath!)
          const { scopePolicy, modifiedPaths } = deps.resolveBrowserRefresherHostInputs(
            storage,
            projectId,
            persona,
            approvedIdpOrigins,
            runId,
          )
          const verifyPathModifiedByRun = isVerifyPathModifiedByRun(
            verifyPath,
            targetOrigin,
            modifiedPaths,
          )
          const revocationEpoch = personaRevocationEpoch(revocationRunKey, persona.id)
          const refreshed = await refreshBrowserSession({
            storageState: bundle.storageState,
            targetOrigin,
            originAllowlist: persona.originAllowlist,
            ...(approvedIdpOrigins && approvedIdpOrigins.length > 0
              ? { idpOrigins: approvedIdpOrigins }
              : {}),
            scopePolicy,
            requireScopePolicy: true,
            modifiedPaths,
            verifyPathModifiedByRun,
            verifyPath,
            loginUrl: config.loginUrl,
            livenessCalibration: bundle.livenessCalibration,
            custodyManifest: bundle.custodyManifest,
            allowLocalLab,
            priorObservedHeaders: bundle.observedHeaders,
            priorObservedHeadersByOrigin: bundle.observedHeadersByOrigin,
            ...(persist ? { persistBundlePath: persona.secretPath! } : {}),
            isRevoked: () => isPersonaRevoked(revocationRunKey, persona.id, revocationEpoch),
            signal: ksBound.signal,
            ...(deps.launchBrowserSession ? { launchBrowser: deps.launchBrowserSession } : {}),
            resolveHost: deps.resolveHost,
          })
          deps.finishSession(persona.sessionPath, refreshed.session, persist)
          return refreshed
        } catch (err) {
          if (err instanceof KillSwitchTrippedError) throw err
          if (err instanceof BrowserSessionRefreshBlockedError) throw err
          // Proven-dead session: bump the vault epoch so concurrent holders fail closed; typed verdict is never relabelled.
          if (err instanceof SessionLivenessError) {
            if (err.verdict.status === 'dead') revokePersona(revocationRunKey, persona.id)
            throw err
          }
          if (deps.killSwitch.isActive(effectiveTenantId))
            deps.killSwitch.assertAllowed(effectiveTenantId)
          if (isBrowserRefreshAbortedError(err) || err instanceof PersonaAuthError) throw err // never re-labelled AUTH_FAILED
          throw new PersonaAuthError(
            'AUTH_FAILED',
            err instanceof Error ? err.message : 'Browser session refresh failed.',
          )
        } finally {
          ksBound.release()
        }
      },
      { persist, runId },
    )
  }

  const initial = await runRefreshOnce(signal)

  // Refresh cadence: explicit config, else the refreshed JWT credential's own `iat`/`exp` refresh point, kept within
  // the existing 30s..240s cadence band (a non-rotating JWT never turns into a Chromium relaunch storm).
  const refreshIntervalSec =
    config.refreshIntervalSec ??
    (initial.expRefresh
      ? Math.max(30, Math.min(240, Math.ceil(initial.expRefresh.intervalMs / 1000)))
      : 240)

  return {
    personaId: persona.id,
    handle: persona.handle,
    adapterUsed: 'browser_session',
    headerType: initial.session.headerType,
    ...(initial.expiresAt ? { expiresAt: initial.expiresAt } : {}),
    refreshIntervalSec,
    refresh: async (refreshSignal?: AbortSignal) => {
      await runRefreshOnce(refreshSignal)
    },
    session: initial.session,
  }
}
