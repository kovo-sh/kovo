/**
 * Persona-auth browser-driven primitives: the hardened login Chromium launch, SSRF-validated host pinning and
 * context egress guards (shared with `browserLoginStrategy`), and universal `browser_session`
 * (operator-recorded storageState) authentication with auto-refresh.
 */

import { playwrightStorageStateOf } from '../custody/session-snapshot-codec.ts'
import { PersonaAuthError } from './persona-auth-types.ts'
import type {
  AuthenticateResult,
  PersonaAuthStore,
  PersonaAuthStrategyDeps,
  PlaywrightFormBrowserLike,
  PlaywrightFormContext,
  PlaywrightFormPage,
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
  readPersonaCapture,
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
import { asRawCallerHeaders, toLosslessHeaderList } from '../../core/http/header-planes.ts'
import type { LabVendorSession } from '../egress/lab-vendor-route.ts'
import type { LabVendorRoutes } from '../../../domain.ts'
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import { isLocalLabEnvEnabled } from '../../../domain.ts'
import { SessionLivenessError } from './session-liveness.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { authWsRelayOf } from './auth-loopback-proxy.ts'
import { attachSignInCdpGate } from './sign-in-cdp-gate.ts'
import { navigatedPage } from './sign-in-page-activity.ts'
import {
  deliveredValues,
  readSignInRequest,
  redirectTargetOf,
  type DeclaredSignInHeaders,
  type SignInDestination,
  type SignInRequest,
} from './sign-in-write-surface.ts'
import { isCredentialAddressAdmitted, isLabCredentialOrigin } from './auth-origin-policy.ts'
import type { AuthOriginPolicy } from './auth-origin-policy.ts'
import type { AuthWireObserver } from './auth-wire-observer.ts'
import type { RefusedHop, SignInBlockRecorder } from './sign-in-blocked-requests.ts'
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

type PlaywrightRequest = ReturnType<PlaywrightFormRoute['request']>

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
  readonly declaredHeaders: DeclaredSignInHeaders
  /** Every refused write, and a redirect that would have repeated one. */
  readonly onRefusedWrite: SignInBlockRecorder['onRefusedWrite']
  /** A request the policy or the DNS pins stopped here, before the proxy could report it. */
  readonly onRefusedHop: SignInBlockRecorder['onRefusedHop']
}

export interface InstalledFormLoginGuard {
  readonly attachPage: (page: PlaywrightFormPage) => Promise<void>
  readonly dispose: () => Promise<void>
}

/**
 * Form/OIDC login request router: records wire bearers through the auth wire observer and only continues
 * requests the `form_login` policy admits (exact-allowed, or a read-only in-scope non-document subresource)
 * whose DNS still matches the pins. What it continues, and every redirect hop after it, the CDP gate judges next
 * (`sign-in-cdp-gate.ts`): a write to an exact origin must be the sign-in's own. Attach the sign-in's page before it goes
 * anywhere, and dispose once the context is closed.
 */
export async function installFormLoginRouteGuard(
  deps: Pick<PersonaAuthStrategyDeps, 'timeoutMs' | 'browserHostSafety'>,
  context: PlaywrightFormContext,
  guard: FormLoginRouteGuard,
): Promise<InstalledFormLoginGuard> {
  const writes = guard.policy.signInWrites
  if (writes === null) throw new Error('Only a form_login policy has a sign-in route guard.')
  const isVendor = (url: URL): boolean =>
    matchLabVendorHost(guard.vendor.routes, url).kind === 'vendor'
  const destinationOf = (url: URL): SignInDestination => {
    if (guard.policy.isExactAllowlisted(url.origin)) return 'exact'
    return guard.policy.idpOrigins.has(url.origin) || isVendor(url) ? 'idp' : 'other'
  }
  /** Why the policy or the DNS pins refuse a hop, or null. */
  const refusesHop = async (hop: {
    readonly url: URL
    readonly method: string
    readonly document: boolean
    readonly redirected: boolean
  }): Promise<Pick<RefusedHop, 'reason' | 'refusedBy'> | null> => {
    const { url, method, document, redirected } = hop
    const refused = (refusedBy: RefusedHop['refusedBy'], reason: string) => ({ refusedBy, reason })
    const { origin } = url
    // The policy admits exact origins (any method; plaintext only exactly) and read-only in-scope origins; a routed
    // in-scope (non-exact) request must additionally be a subresource, never a document navigation. The app itself may
    // redirect to an identity provider.
    const verdict = guard.policy.evaluateEgress({ origin, method, url })
    if (!verdict.allowed) return refused('origin_limit', verdict.reason)
    const redirectedToIdp = redirected && guard.policy.idpOrigins.has(origin)
    if (document && !guard.policy.isExactAllowlisted(origin) && !redirectedToIdp)
      return refused('origin_limit', `"${origin}" is no origin the sign-in may navigate to`)
    // Re-check DNS immediately before connect: empty/unknown resolution is refused, and a
    // host pinned at launch must still resolve to the pinned address set.
    const safety = await deps.browserHostSafety(origin, guard.policy)
    if (!safety.safe)
      return refused('kovo', `"${origin}" does not resolve to an address the sign-in may reach`)
    const pinned = guard.pinnedHosts.get(normalizeHostname(url.hostname))
    return pinned && !safety.addresses.some(address => pinned.includes(address))
      ? refused('kovo', `"${origin}" no longer resolves to its pinned address`)
      : null
  }
  const gate = await attachSignInCdpGate(context, {
    ...{ writes, destinationOf, timeoutMs: deps.timeoutMs },
    // The lab vendor relay answers a vendor host's hops, not that host.
    refusesHop: async hop =>
      isVendor(hop.url) ? null : ((await refusesHop({ ...hop, redirected: true }))?.reason ?? null),
    declaredHeaders: guard.declaredHeaders,
    observeRefusedWrite: guard.observer.observeRefusedWrite,
    onRefusedWrite: guard.onRefusedWrite,
  })
  let routedHops = 0
  let signInPage: PlaywrightFormPage | null = null
  /** A request Playwright routed here, as the CDP gate reads the ones that get past this router. */
  const readRouted = async (
    request: PlaywrightRequest,
    method: string,
    url: URL,
    destination: SignInDestination,
  ): Promise<SignInRequest> => {
    const body = request.postDataBuffer?.() ?? null
    return await readSignInRequest({
      ...{ id: `routed-${++routedHops}`, method, url, destination },
      target:
        request.isNavigationRequest?.() !== true
          ? 'subresource'
          : signInPage !== null && navigatedPage(request)?.page === signInPage
            ? 'page_navigation'
            : 'foreign_navigation',
      headers: asRawCallerHeaders(request.headers?.() ?? {}),
      body: body === null ? { kind: 'none' } : { kind: 'bytes', bytes: body },
      declaredHeaders: guard.declaredHeaders,
    })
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
      const headers = asRawCallerHeaders(request.headers?.() ?? {})
      const body = request.postDataBuffer?.() ?? null
      const navigates = request.isNavigationRequest?.() === true
      const abort = (code: string) => route.abort(code)
      let asked: SignInRequest
      // Answered here, this hop never comes to the CDP gate: the write gate rules on it, and is told what the provider
      // gives the page, from here.
      try {
        asked = await readRouted(request, method, parsed, 'idp')
        const asking = await writes.onBeforeRequest(asked)
        if (asking.kind === 'refuse') {
          guard.onRefusedWrite({
            ...{ url: parsed.href, origin: parsed.origin, code: 'scope_denied' },
            reason: `${asking.reason}, so the ${method} was not sent`,
            lostSignIn: asking.lostSignIn !== null,
          })
          await abort('aborted')
          return
        }
      } catch {
        await abort('blockedbyclient')
        return
      }
      const outcome = await answerLabVendorHop(
        {
          abort,
          fulfill: async answer => {
            const { status } = answer
            const lines = toLosslessHeaderList(answer.headers)
            const to = redirectTargetOf(status, lines, parsed)
            const text = navigates ? '' : new TextDecoder().decode(answer.body)
            const values = deliveredValues({ url: parsed, status, headers: lines, body: text })
            const ruling = writes.onBeforeResponse(asked, {
              ...{ kind: 'answered', status },
              redirect: to === null ? null : { url: to, destination: destinationOf(to) },
              delivery: { kind: 'read', setsCookie: false, values },
            })
            if (ruling.kind === 'continue') return await fulfill(answer)
            const { href, origin } = parsed
            guard.onRefusedWrite({
              ...{ url: href, origin, code: 'redirect_blocked', reason: ruling.reason },
              lostSignIn: true,
            })
            await abort('aborted')
          },
        },
        guard.vendor.session,
        vendor,
        { method, url: parsed, headers, body },
        guard.vendor.secrets,
        AbortSignal.timeout(deps.timeoutMs),
      )
      if (outcome.kind !== 'answered') writes.onBeforeResponse(asked, { kind: 'lost' })
      return
    }
    try {
      const resourceType = route.request().resourceType?.() ?? 'document'
      const document = resourceType === 'document'
      const unjudged =
        gate.kind === 'unavailable' &&
        guard.policy.isExactAllowlisted(parsed.origin) &&
        !isReplaySafeReadMethod(method)
      const why = await refusesHop({ url: parsed, method, document, redirected: false })
      if (unjudged)
        guard.onRefusedWrite({
          ...{ url: reqUrl, origin: parsed.origin, code: 'scope_denied' },
          reason: `this browser lets nobody judge its writes, so the ${method} was not sent`,
          lostSignIn: true,
        })
      if (why !== null) {
        const asked = await readRouted(route.request(), method, parsed, destinationOf(parsed))
        const carriesSecret = writes.carriesSecret(asked)
        guard.onRefusedHop({ ...why, url: parsed, resourceType, carriesSecret })
      }
      if (unjudged || why !== null) {
        await route.abort('blockedbyclient')
        return
      }
      await route.continue()
    } catch {
      await route.abort('blockedbyclient')
    }
  })
  return {
    async attachPage(page) {
      signInPage = page
      if (gate.kind === 'attached') await gate.attachPage(page)
    },
    async dispose() {
      if (gate.kind === 'attached') await gate.dispose()
    },
  }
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
          const { capture } = readPersonaCapture(persona.secretPath!)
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
            storageState: playwrightStorageStateOf(capture),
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
            livenessCalibration: capture.livenessCalibration ?? undefined,
            custodyManifest: capture.custodyManifest ?? undefined,
            allowLocalLab,
            priorObservedHeaders: capture.observedHeaders,
            priorObservedHeadersByOrigin: capture.observedHeadersByOrigin,
            ...(persist ? { persistCredentialPath: persona.secretPath! } : {}),
            isRevoked: () => isPersonaRevoked(revocationRunKey, persona.id, revocationEpoch),
            signal: ksBound.signal,
            ...(deps.launchBrowserSession ? { launchBrowser: deps.launchBrowserSession } : {}),
            resolveHost: deps.resolveHost,
          })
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
        ...initial.capture.cookies.map(cookie => cookie.value),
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
