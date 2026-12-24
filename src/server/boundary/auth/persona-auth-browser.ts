/**
 * Persona-auth browser-driven primitives: the hardened login Chromium launch, SSRF-validated host pinning and
 * context egress guards (shared with `browserLoginStrategy`), and universal `browser_session`
 * (operator-recorded storageState) authentication with auto-refresh.
 */

import { PersonaAuthError } from './persona-auth-types.ts'
import type {
  AuthenticateResult,
  PersonaAuthStore,
  PersonaAuthStrategyDeps,
  PlaywrightFormBrowserLike,
  PlaywrightFormContext,
  PlaywrightFormRoute,
} from './persona-auth-types.ts'
import {
  BrowserRefreshAbortedError,
  isBrowserRefreshAbortedError,
  throwIfRefreshAborted,
} from './refresh-abort.ts'
import {
  isPersonaRevoked,
  personaRevocationEpoch,
  readBrowserSessionCredentialFile,
  revokePersona,
} from '../custody/vault.ts'
import type { BrowserSessionLoginConfig, ResolvedPersona } from '../custody/vault.ts'
import { BrowserSessionRefreshBlockedError, refreshBrowserSession } from './browser-session-auth.ts'
import { labVendorRelayPin } from '../browser/lab-vendor-relay.ts'
import {
  buildLabVendorRelayPlaywrightChromiumLaunchOptions,
  installBrowserContextEgressGuards,
  launchPlaywrightChromium,
} from '../browser/launch.ts'
import type { ChromiumPlaywrightLauncher } from '../browser/launch.ts'
import { isLoopbackLiteral } from '../egress/gateway.ts'
import { answerLabVendorHop, matchLabVendorHost } from '../egress/lab-vendor-route.ts'
import { asRawCallerHeaders, type LosslessHeaderList } from '../../core/http/header-planes.ts'
import type { LabVendorSession } from '../egress/lab-vendor-route.ts'
import type { LabVendorRoutes } from '../../../domain.ts'
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import { isLocalLabEnvEnabled } from '../../../domain.ts'
import { SessionLivenessError } from './session-liveness.ts'
import { sanitizedOriginPath } from './session-liveness-refusal.ts'
import type { SignInHostFetch } from './sign-in-host-fetch.ts'
import { readApiResponseMints } from './sign-in-response-mints.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { authWsRelayOf } from './auth-loopback-proxy.ts'
import type {
  HostSentAnswer,
  RoutedSignInRequest,
  SignInWriteVerdict,
} from './form-login-write-guard.ts'
import { isCredentialAddressAdmitted, isLabCredentialOrigin } from './auth-origin-policy.ts'
import type { AuthOriginPolicy } from './auth-origin-policy.ts'
import type { AuthWireObserver } from './auth-wire-observer.ts'
import type { SignInBlockRecorder } from './sign-in-blocked-requests.ts'
import { normalizeHostname } from '../../public-suffix.ts'
import {
  joinRunRefreshFlight,
  personaRefreshFlightKey,
  refreshIntervalSecOf,
  resolveRefreshCadence,
} from './persona-refresh-flight.ts'

export async function launchDefaultChromium(
  pinnedHosts?: ReadonlyMap<string, readonly string[]>,
  deps?: {
    launch?: ChromiumPlaywrightLauncher<PlaywrightFormBrowserLike>['launch']
    env?: NodeJS.ProcessEnv
  },
): Promise<PlaywrightFormBrowserLike> {
  // A lab sign-in may pass a faked vendor page, served by the lab vendor relay (`lab-vendor-relay.ts`).
  const launchOptions = buildLabVendorRelayPlaywrightChromiumLaunchOptions(labVendorRelayPin(), {
    pinnedHosts,
    env: deps?.env,
  })
  return await launchPlaywrightChromium(launchOptions, deps?.launch)
}

/**
 * Resolve form/OIDC browser candidate hosts ONCE and strip any unsafe SSRF/metadata/private/unlisted-loopback
 * addresses before pinning them into Chromium's `--host-resolver-rules` and loopback proxy. A host keeps loopback
 * only when an exact policy origin names it as a loopback literal, and loopback/private only when an exact policy
 * origin on it is a local-lab credential origin (`isLabCredentialOrigin`).
 */
export async function resolveValidatedFormHosts(
  deps: PersonaAuthStrategyDeps,
  candidates: Iterable<string>,
  policy: AuthOriginPolicy,
): Promise<Map<string, string[]>> {
  const allowedLoopbackHosts = new Set<string>()
  const labHosts = new Set<string>()
  for (const origin of policy.personaOrigins) {
    if (!URL.canParse(origin)) continue
    const norm = normalizeHostname(new URL(origin).hostname)
    if (norm && isLoopbackLiteral(norm)) allowedLoopbackHosts.add(norm)
    if (norm && isLabCredentialOrigin(policy, origin)) labHosts.add(norm)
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
        const grant = {
          exactAllowlisted: allowedLoopbackHosts.has(host),
          labOrigin: labHosts.has(host),
        }
        // Fail closed on any mixed/rebound private/metadata/loopback resolution!
        if (!addresses.every(addr => isCredentialAddressAdmitted(addr, grant))) return
        pinnedHosts.set(host, [...addresses])
      } catch {
        // Unresolvable hosts get no MAP rule and therefore cannot connect.
      }
    }),
  )
  return pinnedHosts
}

/** Form/OIDC login context egress guard: exact allowed origins, loopback-only `ws:` judged per message, host SSRF safety. */
export async function installFormContextEgressGuards(
  deps: PersonaAuthStrategyDeps,
  context: PlaywrightFormContext,
  policy: AuthOriginPolicy,
): Promise<void> {
  await installBrowserContextEgressGuards(context, {
    blockedReason: 'Blocked by Kovo scope.',
    allowPlaintextWebSocket: url => isLoopbackLiteral(url.hostname),
    allowWebSocket: async url =>
      policy.isExactAllowlisted(url.origin) &&
      (await deps.browserHostSafety(url.origin, policy)).safe,
    wsRelay: authWsRelayOf({ current: policy }),
  })
}

/** `form_login` policy, DNS pins, and the wire observer shared by the form/OIDC login request router. */
export interface FormLoginRouteGuard {
  readonly policy: AuthOriginPolicy
  readonly pinnedHosts: ReadonlyMap<string, readonly string[]>
  readonly observer: AuthWireObserver
  /** The project's faked vendor routes and this context's credentialless vendor session (`lab-vendor-route.ts`). */
  readonly vendor: {
    readonly routes: LabVendorRoutes
    readonly session: LabVendorSession
    readonly secrets: readonly string[]
  }
  /** Sends a page's own request for it, so that the host reads the answer first. */
  readonly hostFetch: SignInHostFetch
  /** A refused write that may have been the sign-in itself: its step had ended without the page going elsewhere. */
  readonly onRefusedWrite: SignInBlockRecorder['onDenied']
}

/** As `route.fulfill` takes them: one line per name, except that it sets a cookie for each line of `Set-Cookie`. */
function fulfillHeaders(lines: LosslessHeaderList): Record<string, string> {
  const joined = new Map<string, string>()
  for (const [name, value] of lines) {
    const before = joined.get(name)
    const separator = name === 'set-cookie' ? '\n' : ', '
    joined.set(name, before === undefined ? value : `${before}${separator}${value}`)
  }
  return Object.fromEntries(joined)
}

/** Send the page's request for it and hand it the answer, once `answer` knows what that gives; a failure fails it. */
async function answerFromHost(
  route: PlaywrightFormRoute,
  answer: HostSentAnswer,
  { hostFetch, observer }: Pick<FormLoginRouteGuard, 'hostFetch' | 'observer'>,
  { method, url }: { readonly method: string; readonly url: URL },
): Promise<void> {
  const request = route.request()
  try {
    if (!route.fulfill || !request.allHeaders || !request.postDataBuffer)
      throw new Error('The sign-in browser cannot be answered by the host.')
    const sent = {
      headers: asRawCallerHeaders(await request.allHeaders()),
      body: request.postDataBuffer(),
    }
    const { status, headers, body } = await hostFetch({ url, method, ...sent })
    const resourceType = request.resourceType?.()
    answer.gave(
      readApiResponseMints({ method, url: url.href, status, resourceType, headers, body }),
    )
    const handed = fulfillHeaders(headers)
    observer.observeHostAnswer(request, handed)
    await route.fulfill({ status, headers: handed, body })
  } catch {
    // The error text of a request holds its headers, so only the request is named.
    console.info(
      JSON.stringify({
        type: 'auth.sign_in_fetch.failed',
        request: `${method} ${sanitizedOriginPath(url.href) ?? url.origin}`,
      }),
    )
    // The page it was for may be gone, and its request with it.
    await route.abort('failed').catch(() => undefined)
  } finally {
    answer.done()
  }
}

/**
 * Form/OIDC login request router: records wire bearers through the auth wire observer and only continues
 * requests the `form_login` policy admits (exact-allowed, or a read-only in-scope non-document subresource)
 * whose DNS still matches the pins. A write to an exact origin must be the sign-in's own (`form-login-write-guard.ts`).
 */
export async function installFormLoginRouteGuard(
  deps: Pick<PersonaAuthStrategyDeps, 'timeoutMs' | 'browserHostSafety'>,
  context: PlaywrightFormContext,
  guard: FormLoginRouteGuard,
): Promise<void> {
  const writes = guard.policy.signInWrites
  const refusedWrites = new Set<string>()
  // Without these events nothing tells when a step signed the page in: then no write passes.
  const observesWire = context.on !== undefined
  writes?.attachJar(url => context.cookies(url))
  context.on?.('request', request => writes?.observeRequest(request))
  context.on?.('response', response => writes?.observeResponse(response))
  context.on?.('requestfailed', request => writes?.abandon(request))
  const judgeExact = async (
    request: RoutedSignInRequest,
    canAnswer: boolean,
  ): Promise<SignInWriteVerdict> => {
    const judged = observesWire && canAnswer
    return writes === null || (!judged && !isReplaySafeReadMethod(request.method?.()))
      ? { kind: 'refuse', lostSignIn: null }
      : await writes.judge(request)
  }
  await context.route('**/*', async route => {
    const reqUrl = route.request().url()
    guard.observer.observeRouted(route.request())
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
    // A request whose method the driver does not tell may be a write.
    const rawMethod = route.request().method?.()
    if (!rawMethod) {
      await route.abort('blockedbyclient')
      return
    }
    const method = rawMethod.toUpperCase()
    // A faked vendor page of this project's lab: answered through the lab's egress gate (credentialless, lab-CA
    // TLS), never through the browser's own network and never a credential origin.
    const vendor = matchLabVendorHost(guard.vendor.routes, parsed)
    if (vendor.kind === 'vendor') {
      const fulfill = route.fulfill?.bind(route)
      if (fulfill === undefined) {
        await route.abort('blockedbyclient')
        return
      }
      const request = route.request()
      await answerLabVendorHop(
        { fulfill, abort: code => route.abort(code) },
        guard.vendor.session,
        vendor,
        {
          method,
          url: parsed,
          headers: asRawCallerHeaders(request.headers?.() ?? {}),
          body: request.postDataBuffer?.() ?? null,
        },
        guard.vendor.secrets,
        AbortSignal.timeout(deps.timeoutMs),
      )
      return
    }
    try {
      const origin = parsed.origin
      const resourceType = route.request().resourceType?.() ?? 'document'
      const exact = guard.policy.isExactAllowlisted(origin)
      // The policy admits exact origins (any method; plaintext only exactly) and read-only in-scope origins; a
      // routed in-scope (non-exact) request must additionally be a subresource, never a document navigation.
      const verdict = guard.policy.evaluateEgress({ origin, method, url: parsed })
      if (!verdict.allowed || (!exact && resourceType === 'document')) {
        await route.abort('blockedbyclient')
        return
      }
      // Re-check DNS immediately before connect: empty/unknown resolution is refused, and a
      // host pinned at launch must still resolve to the pinned address set.
      const safety = await deps.browserHostSafety(origin, guard.policy)
      if (!safety.safe) {
        await route.abort('blockedbyclient')
        return
      }
      const pinned = guard.pinnedHosts.get(normalizeHostname(parsed.hostname))
      if (pinned && !safety.addresses.some(address => pinned.includes(address))) {
        await route.abort('blockedbyclient')
        return
      }
      // Judged last: what ends a step while the checks above run ends it for this write too.
      const judged = exact ? await judgeExact(route.request(), route.fulfill !== undefined) : null
      if (judged?.kind === 'refuse') {
        // Said once per method and origin: a refused long-polling fallback retries for as long as the page is open.
        const refused = `${method} ${origin}`
        if (!refusedWrites.has(refused))
          console.info(
            JSON.stringify({
              type: 'auth.sign_in_write.refused',
              request: `${method} ${sanitizedOriginPath(reqUrl) ?? origin}`,
            }),
          )
        refusedWrites.add(refused)
        if (judged.lostSignIn !== null)
          guard.onRefusedWrite({
            ...{ url: reqUrl, origin, code: 'scope_denied' },
            reason: `${judged.lostSignIn}, so the ${method} was not sent`,
          })
        // `ERR_ABORTED` leaves the page as it is; any other failure of its own form submit replaces it with an error page.
        await route.abort('aborted')
        return
      }
      if (judged?.kind === 'host')
        return await answerFromHost(route, judged.answer, guard, { method, url: parsed })
      writes?.release(route.request(), method, parsed)
      await route.continue()
      return
    } catch {
      writes?.abandon(route.request())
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
  // Resolved per refresh by the refresher from this or the bundle's same-origin calibration URL — never `loginUrl`.
  const explicitVerifyPath = typeof config.verifyPath === 'string' ? config.verifyPath : undefined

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
    return joinRunRefreshFlight(
      flightKey,
      async flight => {
        // The flight signal aborts once every same-run waiter detached. A browser re-mint never commits a send: run
        // stop must still tear Chromium down (page -> context -> browser) instead of leaving a navigation running.
        const ksBound = deps.killSwitch.bindSignal(flight.signal, effectiveTenantId)
        try {
          const { bundle } = readBrowserSessionCredentialFile(persona.secretPath!)
          const { scopePolicy, modifiedPaths } = deps.resolveBrowserRefresherHostInputs(
            storage,
            projectId,
            persona,
            approvedIdpOrigins,
            runId,
          )
          const revocationEpoch = personaRevocationEpoch(revocationRunKey, persona.id)
          throwIfRefreshAborted(flight.signal, 'before replaying the stored storageState')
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
            // R3-08: `refreshBrowserSessionWith` is the single verify-path owner — it resolves the path (explicit or
            // same-origin calibration) and matches it against `modifiedPaths`; this caller has no extra signal.
            verifyPathModifiedByRun: false,
            ...(explicitVerifyPath !== undefined ? { verifyPath: explicitVerifyPath } : {}),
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
      { persist, runId, signal: innerSignal },
    )
  }

  const initial = await runRefreshOnce(signal)

  // Refresh cadence: explicit config, else the refreshed JWT credential's own `iat`/`exp` refresh point (over the same
  // wire headers + jar cookies the refresh read), clamped into the browser band.
  const refreshIntervalSec = refreshIntervalSecOf(
    'browser_session',
    resolveRefreshCadence('browser_session', {
      credentials: [
        ...Object.values(initial.observedHeaders),
        ...initial.bundle.storageState.cookies.map(cookie => cookie.value),
      ],
      configuredSec: config.refreshIntervalSec,
      nowMs: Date.now(),
    }),
  )

  return {
    personaId: persona.id,
    handle: persona.handle,
    adapterUsed: 'browser_session',
    headerType: initial.session.headerType,
    ...(initial.expiresAt ? { expiresAt: initial.expiresAt } : {}),
    refreshIntervalSec,
    // The refresh IS this strategy's login (same stored storageState re-mint): no distinct re-login to fall back to.
    refresh: Object.assign(
      async (refreshSignal?: AbortSignal) => {
        await runRefreshOnce(refreshSignal)
      },
      { recovery: 'none' as const },
    ),
    pageGets: [],
    session: initial.session,
  }
}
