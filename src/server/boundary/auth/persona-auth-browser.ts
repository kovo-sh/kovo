/**
 * Persona-auth browser-driven primitives: the hardened login Chromium launch and context egress guards (shared with `browserLoginStrategy`), and universal `browser_session`
 * (operator-recorded storageState) authentication with auto-refresh.
 */

import { isLabProject } from '../../../domain/project-inputs.ts'
import type {
  AuthBrowserContext,
  AuthBrowserDriver,
  AuthBrowserPage,
  AuthBrowserRoute,
} from './auth-browser-driver.ts'
import { playwrightStorageStateOf } from '../custody/session-snapshot-codec.ts'
import { PersonaAuthError } from './persona-auth-types.ts'
import type {
  AuthenticateResult,
  PersonaAuthStore,
  PersonaAuthStrategyDeps,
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
import { admitRefreshTarget, refreshBrowserSession } from './browser-session-auth-refresh.ts'
import { BrowserSessionRefreshBlockedError } from './browser-session-auth-types.ts'
import { labVendorRelayPin } from '../browser/lab-vendor-relay.ts'
import {
  buildLabVendorRelayPlaywrightChromiumLaunchOptions,
  installBrowserContextEgressGuards,
  launchPlaywrightChromium,
} from '../browser/launch.ts'
import type { ChromiumPlaywrightLauncher } from '../browser/launch.ts'
import { isLoopbackLiteral } from '../egress/gateway.ts'
import { asksLabFirebase, firebaseTokensOf } from '../egress/lab-firebase-service.ts'
import { waitsForNews } from '../egress/lab-firestore-service.ts'
import { answerLabVendorHop } from '../egress/lab-vendor-hop.ts'
import { matchLabVendorHost } from '../egress/lab-vendor-route.ts'
import { isErr, mapResult, ok, type Result } from '../../core/fx/result.ts'
import {
  asRawCallerHeaders,
  singleHeaderValue,
  toLosslessHeaderList,
} from '../../core/http/header-planes.ts'
import type { LabVendorSession, VendorSecret } from '../egress/lab-vendor-route.ts'
import type { LabVendorRoutes } from '../../../domain.ts'
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import { httpsAskedOfLab, metaTagHttpsRule } from './sign-in-lab-reachability.ts'
import type { FailedSessionRefresh } from './session-liveness-refusal.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { authWsRelayOf } from './auth-loopback-proxy.ts'
import { attachSignInCdpGate } from './sign-in-cdp-gate.ts'
import { ListedHostGate } from './sign-in-listed-hosts.ts'
import { navigatedPage } from './sign-in-page-activity.ts'
import {
  deliveredValues,
  readSignInRequest,
  redirectTargetOf,
  type DeclaredSignInHeaders,
  type SignInDelivery,
  type SignInDestination,
  type SignInRequest,
} from './sign-in-write-surface.ts'
import type { AuthContextGuard } from './auth-browser-session.ts'
import type { AuthOriginPolicy } from './auth-origin-policy.ts'
import type { AuthWireObserver } from './auth-wire-observer.ts'
import type {
  RefusedHop,
  SignInBlockRecorder,
  SignInGateRefusal,
} from './sign-in-blocked-requests.ts'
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
    launch?: ChromiumPlaywrightLauncher<AuthBrowserDriver>['launch']
    env?: NodeJS.ProcessEnv
  },
): Promise<AuthBrowserDriver> {
  // A lab sign-in may pass a faked vendor page, served by the lab vendor relay (`lab-vendor-relay.ts`).
  const launchOptions = buildLabVendorRelayPlaywrightChromiumLaunchOptions(labVendorRelayPin(), {
    pinnedHosts,
    env: deps?.env,
    // A provider's window may open while its helper frame loads.
    processes: 'per_site',
  })
  return await launchPlaywrightChromium(launchOptions, deps?.launch)
}

/** How long an answer of the lab may take. One that waits for news comes when there are any: the server ends it, or the session does. */
const timeLimitOf = (method: string, { href }: URL, timeoutMs: number): readonly AbortSignal[] =>
  waitsForNews(method, href) ? [] : [AbortSignal.timeout(timeoutMs)]

/** Form/OIDC login context egress guard: exact allowed origins, loopback-only `ws:` judged per message, host SSRF safety. */
export async function installFormContextEgressGuards(
  deps: PersonaAuthStrategyDeps,
  context: AuthBrowserContext,
  policy: AuthOriginPolicy,
): Promise<void> {
  await installBrowserContextEgressGuards(context, {
    blockedReason: 'Blocked by Kovo scope.',
    allowPlaintextWebSocket: url => isLoopbackLiteral(url.hostname),
    allowWebSocket: async url => {
      if (!policy.isExactAllowlisted(url.origin)) return false
      const safety = await deps.browserHostSafety(url.origin, policy)
      // The guard closes the socket on an error, as on a refusal.
      if (isErr(safety)) throw new PersonaAuthError('AUTH_FAILED', safety.error.reason)
      return safety.value.safe
    },
    wsRelay: authWsRelayOf({ current: policy }),
  })
}

type PlaywrightRequest = ReturnType<AuthBrowserRoute['request']>

/** `form_login` policy, DNS pins, and the wire observer shared by the form/OIDC login request router. */
export interface FormLoginRouteGuard {
  readonly policy: AuthOriginPolicy
  readonly pinnedHosts: ReadonlyMap<string, readonly string[]>
  readonly observer: AuthWireObserver
  /** The project's faked vendor routes and this context's credentialless vendor session (`lab-vendor-route.ts`). */
  readonly vendor: {
    readonly routes: LabVendorRoutes
    readonly session: LabVendorSession
    /** What no vendor host may be sent, as of now. */
    readonly secrets: () => readonly VendorSecret[]
  }
  readonly declaredHeaders: DeclaredSignInHeaders
  /** What no log may show of an address, as of now. */
  readonly hidden: () => readonly string[]
  /** Outside hosts the lab lists (`sign-in-listed-hosts.ts`), which the policy admits as asset origins. */
  readonly listedOrigins: ReadonlySet<string>
  /** Whatever the CDP gate refused, and each refused write of this router. */
  readonly onRefusedWrite: (refusal: SignInGateRefusal) => void
  /** A request the policy or the DNS pins stopped here, before the proxy could report it. */
  readonly onRefusedHop: SignInBlockRecorder['onRefusedHop']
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
  context: AuthBrowserContext,
  guard: FormLoginRouteGuard,
): Promise<AuthContextGuard> {
  const writes = guard.policy.signInWrites
  if (writes === null) throw new Error('Only a form_login policy has a sign-in route guard.')
  /** What a routed vendor host is to the sign-in; null for any other host. */
  const vendorDestinationOf = (url: URL): 'idp' | 'account_service' | null => {
    const vendor = matchLabVendorHost(guard.vendor.routes, url)
    if (vendor.kind !== 'vendor') return null
    return asksLabFirebase(vendor, url) ? 'account_service' : 'idp'
  }
  const destinationOf = (url: URL): SignInDestination => {
    if (guard.policy.isExactAllowlisted(url.origin)) return 'exact'
    return vendorDestinationOf(url) ?? (guard.policy.idpOrigins.has(url.origin) ? 'idp' : 'other')
  }
  let signInPage: AuthBrowserPage | null = null
  /** Whether a `<meta>` tag of the sign-in's page makes its browser ask for https. */
  let metaTagAsks: () => Promise<boolean> = async () => false
  /** Not a popup's request, nor one whose frame nobody tells. */
  const isOfSignInPage = (request: PlaywrightRequest): boolean => {
    try {
      return signInPage !== null && request.frame?.().page?.() === signInPage
    } catch {
      return false
    }
  }
  /** Why the policy or the DNS pins refuse a hop, or null. */
  const refusesHop = async (hop: {
    readonly url: URL
    readonly method: string
    readonly document: boolean
    readonly redirected: boolean
    /** The sign-in's page asked for this very address: a redirect may be the app's own choice. */
    readonly askedByPage: boolean
  }): Promise<
    (Pick<RefusedHop, 'reason' | 'refusedBy' | 'overHttps'> & { unresolved: boolean }) | null
  > => {
    const { url, method, document, redirected, askedByPage } = hop
    const refused = async (
      refusedBy: RefusedHop['refusedBy'],
      reason: string,
      unresolved = false,
    ) => {
      // Whichever check stops it, https at the lab's own address is the cause.
      const https = await httpsAskedOfLab(
        url,
        guard.policy,
        async () => askedByPage && (await metaTagAsks()),
      )
      return https === null
        ? { refusedBy, reason, unresolved, overHttps: false }
        : { refusedBy: 'kovo' as const, reason: https, unresolved: false, overHttps: true }
    }
    const { origin } = url
    // The policy admits exact origins (any method; plaintext only exactly) and read-only in-scope origins; a routed
    // in-scope (non-exact) request must additionally be a subresource, never a document navigation. The app itself may
    // redirect to an identity provider.
    const verdict = guard.policy.evaluateEgress({ origin, method, url })
    if (!verdict.allowed) return await refused('origin_limit', verdict.reason)
    if (gate.kind === 'unavailable' && guard.listedOrigins.has(origin))
      return await refused(
        'kovo',
        'this browser lets nobody judge what it loads from a host the lab lists',
      )
    const redirectedToIdp = redirected && guard.policy.idpOrigins.has(origin)
    if (document && !guard.policy.isExactAllowlisted(origin) && !redirectedToIdp)
      return await refused('origin_limit', `"${origin}" is no origin the sign-in may navigate to`)
    // Re-check DNS immediately before connect: empty/unknown resolution is refused, and a
    // host pinned at launch must still resolve to the pinned address set.
    const looked = await deps.browserHostSafety(origin, guard.policy)
    if (isErr(looked)) return await refused('kovo', looked.error.reason)
    const safety = looked.value
    if (!safety.safe)
      return await refused(
        'kovo',
        safety.addresses.length === 0
          ? `"${origin}" does not resolve to an address the sign-in may reach`
          : `"${origin}" is at an address the sign-in may not reach`,
        safety.addresses.length === 0,
      )
    const pinned = guard.pinnedHosts.get(normalizeHostname(url.hostname))
    return pinned && !safety.addresses.some(address => pinned.includes(address))
      ? await refused('kovo', `"${origin}" no longer resolves to its pinned address`)
      : null
  }
  const gate = await attachSignInCdpGate(context, {
    ...{ writes, destinationOf, timeoutMs: deps.timeoutMs },
    refusesHop: async hop => {
      const vendor = vendorDestinationOf(hop.url)
      if (vendor === null) return await refusesHop({ ...hop, redirected: true, askedByPage: false })
      // The lab vendor relay answers a vendor host's hops, not that host.
      if (vendor === 'idp') return null
      const reason = "nothing is redirected to the lab's own sign-in service"
      return { refusedBy: 'kovo', reason, overHttps: false }
    },
    ...{ declaredHeaders: guard.declaredHeaders, hidden: guard.hidden },
    observeRefusedWrite: guard.observer.observeRefusedWrite,
    onRefusedWrite: guard.onRefusedWrite,
    listedHosts: new ListedHostGate(guard.listedOrigins, deps.timeoutMs),
  })
  let routedHops = 0
  /** A request Playwright routed here, as the CDP gate reads the ones that get past this router. */
  const readRouted = async (
    request: PlaywrightRequest,
    method: string,
    url: URL,
    destination: SignInDestination,
  ): Promise<SignInRequest> => {
    const body = request.postDataBuffer?.() ?? null
    const headers = asRawCallerHeaders(request.headers?.() ?? {})
    // Chromium writes the `Origin` of what a page asks of another site; the page's script cannot.
    const origin = singleHeaderValue(toLosslessHeaderList(headers), 'origin')
    const asker = origin.kind === 'unique' ? URL.parse(origin.value) : null
    const ofApp = asker !== null && guard.policy.isExactAllowlisted(asker.origin)
    return await readSignInRequest({
      ...{ id: `routed-${++routedHops}`, method, url, destination },
      target:
        request.isNavigationRequest?.() !== true
          ? destination !== 'account_service' || ofApp
            ? 'subresource'
            : 'foreign_script'
          : signInPage !== null && navigatedPage(request)?.page === signInPage
            ? 'page_navigation'
            : 'foreign_navigation',
      sentBy: ofApp ? 'app_page' : 'unknown',
      headers,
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
    // A faked vendor page of this project's lab: answered through the lab's egress gate (credentialless but for what the
    // lab's Firebase sign-in service and its Firestore get, lab-CA TLS), never through the browser's own network.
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
      const destination = vendorDestinationOf(parsed) ?? 'idp'
      const refusedWrite = (reason: string, lostSignIn: boolean): void =>
        guard.onRefusedWrite({
          ...{ kind: 'at_service', method, url: parsed.href, origin: parsed.origin },
          code: 'scope_denied',
          ...{ reason: `${reason}, so the ${method} was not sent`, lostSignIn, gotPast },
          makesNothing: false,
        })
      let gotPast = (): boolean => false
      let asked: SignInRequest
      // Answered here, this hop never comes to the CDP gate: the write gate rules on it, and is told what the provider
      // gives the page, from here.
      try {
        asked = await readRouted(request, method, parsed, destination)
        const asking = await writes.onBeforeRequest(asked)
        // From here on: a request that itself carries what was typed is not past its own refusal.
        gotPast = writes.typedLeavesLater()
        if (asking.kind === 'refuse') {
          refusedWrite(asking.reason, asking.lostSignIn !== null)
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
            const delivery: SignInDelivery =
              destination === 'account_service'
                ? { kind: 'tokens', ...firebaseTokensOf(text) }
                : {
                    ...{ kind: 'read', setsCookie: false },
                    values: deliveredValues({ url: parsed, status, headers: lines, body: text }),
                  }
            const ruling = writes.onBeforeResponse(asked, {
              ...{ kind: 'answered', status },
              redirect: to === null ? null : { url: to, destination: destinationOf(to) },
              delivery,
            })
            if (ruling.kind === 'continue') return await fulfill(answer)
            const { href, origin } = parsed
            guard.onRefusedWrite({
              ...{ kind: 'write', method, url: href, origin, code: 'redirect_blocked' },
              reason: ruling.reason,
              ...{ lostSignIn: true, makesNothing: false },
            })
            await abort('aborted')
          },
        },
        guard.vendor.session,
        vendor,
        { method, url: parsed, headers, body },
        guard.vendor.secrets(),
        AbortSignal.any([
          ...timeLimitOf(method, parsed, deps.timeoutMs),
          ...writes.endsWith(asked),
        ]),
      )
      if (outcome.kind === 'answered') return
      writes.onBeforeResponse(asked, { kind: 'lost' })
      if (outcome.code === 'sign_in_service_refused') refusedWrite(outcome.reason, true)
      return
    }
    try {
      const resourceType = route.request().resourceType?.() ?? 'document'
      const document = resourceType === 'document'
      const unjudged =
        gate.kind === 'unavailable' &&
        guard.policy.isExactAllowlisted(parsed.origin) &&
        !isReplaySafeReadMethod(method)
      const why = await refusesHop({
        ...{ url: parsed, method, document, redirected: false },
        askedByPage: isOfSignInPage(route.request()),
      })
      if (unjudged)
        guard.onRefusedWrite({
          ...{ kind: 'write', method, url: reqUrl, origin: parsed.origin, code: 'scope_denied' },
          reason: `this browser lets nobody judge its writes, so the ${method} was not sent`,
          ...{ lostSignIn: true, makesNothing: false },
        })
      if (why !== null) {
        const asked = await readRouted(route.request(), method, parsed, destinationOf(parsed))
        const carriesSecret = writes.carriesSecret(asked)
        const { reason, refusedBy, unresolved, overHttps } = why
        const unresolvedNavigation = unresolved && asked.target === 'page_navigation'
        guard.onRefusedHop({
          ...{ reason, refusedBy, url: parsed, resourceType, carriesSecret },
          ...{ unresolvedNavigation, overHttps },
        })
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
      metaTagAsks = metaTagHttpsRule(context, page)
      if (gate.kind === 'attached') await gate.attachPage(page)
    },
    async dispose() {
      if (gate.kind === 'attached') await gate.dispose()
    },
  }
}

/** Whether `failure` proves the session over; a check that could not tell, or that nobody answered, does not. */
function provesEnd(failure: FailedSessionRefresh): boolean {
  switch (failure.kind) {
    case 'session_ended':
      return true
    case 'session_undecided':
    case 'session_unchecked':
    case 'origin_refused':
      return false
    default:
      return assertNever(failure)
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
): Promise<Result<AuthenticateResult, FailedSessionRefresh>> {
  const project = storage.project(projectId)
  const effectiveTenantId = tenantId !== undefined ? tenantId : (project.tenantId ?? null)
  const allowLocalLab = isLabProject(project)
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
            // Run-modified paths are read right before this refresh, so its verify path is judged against the run as it is.
            target: admitRefreshTarget({
              ...{ targetOrigin, allowLocalLab, scopePolicy, modifiedPaths },
              verifyPath: explicitVerifyPath,
              livenessCalibration: capture.livenessCalibration ?? undefined,
            }),
            containment: { killSwitch: deps.killSwitch, tenantId: effectiveTenantId },
            timers: deps.signInTimers,
            beginWrites: deps.beginWrites,
            storageState: playwrightStorageStateOf(capture),
            originAllowlist: persona.originAllowlist,
            ...(approvedIdpOrigins && approvedIdpOrigins.length > 0
              ? { idpOrigins: approvedIdpOrigins }
              : {}),
            loginUrl: config.loginUrl,
            custodyManifest: capture.custodyManifest ?? undefined,
            refreshUrl: config.refreshUrl,
            headerCustody: capture.headerCustody,
            priorObservedHeaders: capture.observedHeaders,
            priorObservedHeadersByOrigin: capture.observedHeadersByOrigin,
            ...(persist ? { persistCredentialPath: persona.secretPath! } : {}),
            isRevoked: () => isPersonaRevoked(revocationRunKey, persona.id, revocationEpoch),
            signal: ksBound.signal,
            ...(deps.launchBrowserSession ? { launchBrowser: deps.launchBrowserSession } : {}),
            resolveHost: deps.resolveHost,
          })
          // Proven-dead session: bump the vault epoch so concurrent holders fail closed.
          if (isErr(refreshed) && provesEnd(refreshed.error))
            revokePersona(revocationRunKey, persona.id)
          return refreshed
        } catch (err) {
          if (err instanceof KillSwitchTrippedError) throw err
          if (err instanceof BrowserSessionRefreshBlockedError) throw err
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

  const first = await runRefreshOnce(signal)
  if (isErr(first)) return first
  const initial = first.value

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

  return ok({
    personaId: persona.id,
    handle: persona.handle,
    adapterUsed: 'browser_session',
    headerType: initial.session.headerType,
    ...(initial.expiresAt ? { expiresAt: initial.expiresAt } : {}),
    refreshIntervalSec,
    // The refresh IS this strategy's login (same stored storageState re-mint): no distinct re-login to fall back to.
    refresh: Object.assign(
      async (refreshSignal?: AbortSignal) =>
        mapResult(await runRefreshOnce(refreshSignal), () => 'renewed' as const),
      { recovery: 'none' as const },
    ),
    ...{ pageGets: [], accountAnswers: [], heldBack: [], unopenedPage: null },
    session: initial.session,
  })
}
