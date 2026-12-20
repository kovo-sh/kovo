/**
 * Generic headless `storageState` auto-refresh (split from `browser-session-auth.ts`; ZERO IdP-specific code).
 *
 * The unattended refresher fails closed without a host-derived ScopePolicy or the run-modification guard
 * inputs, then loads the persisted `storageState` into a fresh headless context and lets the app's own JS
 * SDK rotate its short-lived session material. Every egress hop is admitted by the facade-owned strict
 * browser-session guards passed in as {@link BrowserSessionRefreshHost} (scope/egress policy, loopback
 * proxy, context guards, Chromium launcher, and the hardened refresher context).
 */
import {
  buildSessionFromBrowserBundle,
  normalizeBrowserStorageBundle,
  normalizePlaywrightStorageState,
  writeBrowserSessionCredentialFile,
} from '../custody/vault.ts'
import type { PlaywrightStorageState } from '../custody/vault.ts'
import type { BrowserLivenessCalibration } from '../custody/vault-types.ts'
import type { EgressLoopbackProxy } from '../egress/gateway.ts'
import type {
  createBrowserSessionProxy,
  resolveBrowserSessionEgressPolicy,
} from './browser-session-auth.ts'
import { buildPlaywrightChromiumLaunchOptions } from '../browser/launch.ts'
import {
  filterStorageStateForRefresh,
  isVerifyPathModifiedByRun,
  livenessEvidenceOrigin,
  admitBrowserHttpUrl,
} from './browser-session-auth-origins.ts'
import type {
  BrowserSessionChromiumLaunchOptions,
  PlaywrightBrowserLike,
  PlaywrightContextLike,
  PlaywrightPageLike,
  RefreshBrowserSessionOptions,
  RefreshedBrowserSession,
} from './browser-session-auth-types.ts'
import { BrowserSessionRefreshBlockedError } from './browser-session-auth-types.ts'
import {
  createTargetRequestObserver,
  mergeRefreshObservedHeaders,
} from './browser-session-headers.ts'
import {
  createOrderedRefreshTeardown,
  normalizeRefreshAbortError,
  throwIfRefreshAborted,
} from './refresh-abort.ts'
import { deriveExpRefreshSchedule } from './observed-custody-manifest.ts'
import {
  calibrationForRequest,
  normalizeVerifyPath,
  SessionLivenessError,
  wireTruthStorageBearer,
} from './session-liveness.ts'
import {
  assertBrowserSessionLive,
  mainFrameNavigationResponse,
  type BrowserDocumentResponse,
} from './browser-session-auth-document.ts'
import { sanitizedOriginPath, sessionLivenessEvidence } from './session-liveness-refusal.ts'

/** Both URLs are http(s) with the same `origin + pathname` (query and fragment ignored). */
function sameOriginPath(a: string, b: string): boolean {
  const left = sanitizedOriginPath(a)
  return left !== null && left === sanitizedOriginPath(b)
}

/** Status of the main-frame document only when its response URL is the settled page URL (fragment ignored). */
function boundDocumentStatus(document: unknown, settledUrl: string): number | undefined {
  const response = document as { url?(): string; status?(): number } | null | undefined
  const responseUrl = response?.url?.()
  if (!responseUrl || !URL.canParse(responseUrl) || !URL.canParse(settledUrl)) return undefined
  const [bound, settled] = [new URL(responseUrl), new URL(settledUrl)]
  bound.hash = ''
  settled.hash = ''
  return bound.href === settled.href ? response?.status?.() : undefined
}

/** Facade-owned strict egress/scope guards and tunables the unattended refresher routes through. */
export interface BrowserSessionRefreshHost {
  readonly resolveBrowserSessionEgressPolicy: typeof resolveBrowserSessionEgressPolicy
  readonly createBrowserSessionProxy: typeof createBrowserSessionProxy
  readonly installBrowserSessionContextGuards: (
    context: PlaywrightContextLike,
    egressPolicy: ReturnType<typeof resolveBrowserSessionEgressPolicy>,
  ) => Promise<void>
  readonly launchDefaultBrowserSessionChromium: (
    opts: BrowserSessionChromiumLaunchOptions,
  ) => Promise<PlaywrightBrowserLike>
  /** Hardened refresher context (service workers blocked, CSP/TLS never bypassed, loopback proxy only). */
  readonly newRefreshBrowserContext: (
    browser: PlaywrightBrowserLike,
    storageState: PlaywrightStorageState,
    proxy: EgressLoopbackProxy,
  ) => Promise<PlaywrightContextLike>
  readonly DEFAULT_REFRESH_SETTLE_MS: number
  readonly DEFAULT_REFRESH_TIMEOUT_MS: number
}

/**
 * The ONE refresh verify-path resolver: an explicit operator `verifyPath`, else the path of a same-origin captured
 * liveness calibration URL. It never falls back to `loginUrl` (a login page renders `2xx` for a dead session) or `/`:
 * with neither, the refresh fails closed with a typed `VERIFY_PATH_REQUIRED` refusal.
 */
export function resolveRefreshVerifyPath(
  explicit: string | undefined,
  calibration: BrowserLivenessCalibration | undefined,
  targetOrigin: string,
): string {
  if (explicit !== undefined && explicit.trim()) return normalizeVerifyPath(explicit)
  const calibrated = calibration && URL.canParse(calibration.url) ? new URL(calibration.url) : null
  if (calibrated && calibrated.origin === new URL(targetOrigin).origin) {
    return normalizeVerifyPath(`${calibrated.pathname}${calibrated.search}`)
  }
  throw new BrowserSessionRefreshBlockedError(
    'Refusing browser session refresh: no explicit verifyPath and no same-origin liveness calibration URL.',
    'VERIFY_PATH_REQUIRED',
  )
}

/**
 * Load a persisted Playwright `storageState` into a fresh headless Chromium context routed
 * through `EgressGateway.createLoopbackProxy`, navigate to `targetOrigin + verifyPath`, wait
 * briefly so the app's own JS SDK rotates any short-lived JWT/session cookies, persist the
 * refreshed `storageState` back to disk (`0600`), and return fresh `MintedPersonaSession` material.
 */
export async function refreshBrowserSessionWith(
  host: BrowserSessionRefreshHost,
  options: RefreshBrowserSessionOptions,
): Promise<RefreshedBrowserSession> {
  const {
    resolveBrowserSessionEgressPolicy,
    createBrowserSessionProxy,
    installBrowserSessionContextGuards,
    launchDefaultBrowserSessionChromium,
    newRefreshBrowserContext,
    DEFAULT_REFRESH_SETTLE_MS,
    DEFAULT_REFRESH_TIMEOUT_MS,
  } = host
  const { signal } = options
  throwIfRefreshAborted(signal, 'before start')
  const allowLocalLab = Boolean(options.allowLocalLab)
  const targetUrl = admitBrowserHttpUrl(options.targetOrigin, allowLocalLab, 'targetOrigin')
  // R3-08 / R4-H-3: ScopePolicy is ALWAYS required unconditionally (zero test-only bypass flags).
  const effectiveScopePolicy = options.scopePolicy
  if (
    options.requireScopePolicy !== true ||
    !effectiveScopePolicy ||
    typeof effectiveScopePolicy !== 'object'
  ) {
    throw new BrowserSessionRefreshBlockedError(
      'Refusing unattended browser session refresh without a host-derived ScopePolicy.',
      'SCOPE_POLICY_REQUIRED',
    )
  }
  // R3-08: Fail closed unconditionally when required run-modification guard inputs are absent.
  if (options.modifiedPaths == null || typeof options.verifyPathModifiedByRun !== 'boolean') {
    throw new BrowserSessionRefreshBlockedError(
      'Refusing automated browser session refresh: modifiedPaths and verifyPathModifiedByRun are required.',
      'VERIFY_PATH_MODIFIED',
    )
  }
  const verifyPath = resolveRefreshVerifyPath(
    options.verifyPath,
    options.livenessCalibration,
    targetUrl.origin,
  )
  if (
    options.verifyPathModifiedByRun ||
    isVerifyPathModifiedByRun(verifyPath, targetUrl.origin, options.modifiedPaths)
  ) {
    throw new BrowserSessionRefreshBlockedError(
      `Refusing automated browser session refresh on "${verifyPath}": path was modified by the active run.`,
    )
  }

  const verifyUrl = new URL(verifyPath, targetUrl.origin)
  const livenessCalibration =
    options.livenessCalibration?.url === verifyUrl.href ? options.livenessCalibration : undefined
  const settleMs = Math.max(
    200,
    Math.min(10_000, Math.floor(options.settleMs ?? DEFAULT_REFRESH_SETTLE_MS)),
  )
  const timeoutMs = Math.max(
    2_000,
    Math.min(60_000, Math.floor(options.timeoutMs ?? DEFAULT_REFRESH_TIMEOUT_MS)),
  )
  const originAllowlist =
    options.originAllowlist && options.originAllowlist.length > 0
      ? [...new Set(options.originAllowlist)]
      : [targetUrl.origin]

  const egressPolicy = resolveBrowserSessionEgressPolicy({
    targetUrl,
    allowLocalLab,
    allowedOrigins: originAllowlist,
    idpOrigins: options.idpOrigins,
    scopePolicy: effectiveScopePolicy,
    custodyManifest: options.custodyManifest,
  })
  const inputStorageState = normalizePlaywrightStorageState(options.storageState)
  const { storageState: filteredInputStorageState } = filterStorageStateForRefresh(
    inputStorageState,
    {
      allowedOrigins: egressPolicy.allowedOrigins,
      allowThirdPartyCookies: options.allowThirdPartyCookies,
    },
  )
  // H-8 credential isolation: observe and extract target auth headers strictly on persona origins
  // (never on external IdP origins).
  const observedOrigins = new Set<string>(egressPolicy.personaOrigins)
  const { observedHeaders, observedHeadersByOrigin, onRequest } = createTargetRequestObserver(
    observedOrigins,
    targetUrl.origin,
  )

  let proxy: EgressLoopbackProxy | undefined
  let browser: PlaywrightBrowserLike | undefined
  let context: PlaywrightContextLike | undefined
  let page: PlaywrightPageLike | undefined

  const launch = options.launchBrowser ?? launchDefaultBrowserSessionChromium
  const teardown = createOrderedRefreshTeardown(() => ({
    chromium: [page, context, browser],
    proxy,
  }))
  const onAbort = () => void teardown.close({ includeProxy: false }) // Chromium only; proxy closes in `finally`
  signal?.addEventListener('abort', onAbort, { once: true })

  try {
    proxy = await createBrowserSessionProxy({
      targetUrl,
      allowLocalLab,
      egressPolicy,
      resolveHost: options.resolveHost,
      timeoutMs,
    })
    throwIfRefreshAborted(signal, 'during proxy setup')
    browser = await launch(buildPlaywrightChromiumLaunchOptions())
    throwIfRefreshAborted(signal, 'during browser launch')
    context = await newRefreshBrowserContext(browser, filteredInputStorageState, proxy)
    throwIfRefreshAborted(signal, 'during context setup')
    await installBrowserSessionContextGuards(context, egressPolicy)
    page = await context.newPage()
    throwIfRefreshAborted(signal, 'during page setup')
    page.on?.('request', onRequest)
    const verifyPage = page
    const tracksDocuments = Boolean(verifyPage.on && verifyPage.mainFrame)
    let latestDocument: BrowserDocumentResponse | undefined
    verifyPage.on?.('response', value => {
      const document = mainFrameNavigationResponse(verifyPage, value)
      if (document) latestDocument = document
    })
    let navigationEpoch = 0
    verifyPage.on?.('framenavigated', frame => {
      if (frame === verifyPage.mainFrame?.()) navigationEpoch += 1
    })

    const navResponse = await page.goto(verifyUrl.href, {
      waitUntil: 'domcontentloaded',
      timeout: timeoutMs,
    })
    const verifyEpoch = navigationEpoch
    const landedUrl = page.url()
    // Attested only with main-frame document tracking: no newer document response replaced the verified one.
    const isTrackedSameDocument = () => tracksDocuments && latestDocument === navResponse
    const isSameDocument = () => !tracksDocuments || isTrackedSameDocument()
    const isNavigationCurrent = () =>
      navigationEpoch === verifyEpoch && verifyPage.url() === landedUrl && isSameDocument()
    throwIfRefreshAborted(signal, 'during navigation')

    // Wait briefly for networkidle + client-side JS SDK background token refresh (e.g. Clerk/Auth0/Supabase/NextAuth).
    if (typeof page.waitForLoadState === 'function') {
      await page
        .waitForLoadState('networkidle', { timeout: Math.min(settleMs, 4_000) })
        .catch(() => undefined)
    }
    await page.waitForTimeout(Math.min(settleMs, 1_500))
    throwIfRefreshAborted(signal, 'while settling')
    // Behavioral liveness: login redirect / login shell / 401 / GraphQL UNAUTHENTICATED / MFA never yield `refreshed`.
    await assertBrowserSessionLive({
      page,
      navResponse,
      verifyPath,
      isRevoked: options.isRevoked,
      isNavigationCurrent,
      isSameDocument: isTrackedSameDocument,
      signature: {
        ...calibrationForRequest(livenessCalibration, 'GET', verifyUrl),
        requestOrigin: livenessEvidenceOrigin(
          targetUrl.origin,
          landedUrl,
          egressPolicy.personaOrigins,
        ),
        loginUrl: options.loginUrl,
      },
    })

    const rawFreshState = await context.storageState()
    throwIfRefreshAborted(signal, 'while reading storage state')
    // A post-liveness same-document history update on the verified origin + pathname (an SDK stripping handshake
    // query params via `replaceState`) keeps the verified document; any new document or route change refuses.
    // Without main-frame document tracking the same document cannot be attested, so only an unchanged URL passes.
    const settledUrl = verifyPage.url()
    // Anchored on the verified document's own response URL (the tracked document IS `navResponse` here).
    const sameDocumentHistoryUpdate =
      isTrackedSameDocument() &&
      latestDocument !== undefined &&
      sameOriginPath(settledUrl, latestDocument.url())
    if (!isNavigationCurrent() && !sameDocumentHistoryUpdate) {
      throw new SessionLivenessError(
        { status: 'inconclusive', reason: 'unexpected_status' },
        sessionLivenessEvidence({
          status: boundDocumentStatus(latestDocument ?? navResponse, settledUrl),
          finalUrl: settledUrl,
          verifyPath,
          requestOrigin: targetUrl.origin,
          loginUrl: options.loginUrl,
        }),
      )
    }
    const normalizedFreshState = normalizePlaywrightStorageState(rawFreshState)
    const { storageState: freshStorageState } = filterStorageStateForRefresh(normalizedFreshState, {
      allowedOrigins: egressPolicy.allowedOrigins,
      allowThirdPartyCookies: options.allowThirdPartyCookies,
    })

    // Merge newly observed headers over prior headers (fresh wins), per origin and flat.
    // Prior bearers already expired at `nowMs` and un-re-observed CSRF headers never shadow fresh storage tokens.
    const nowMs = Date.now()
    const { observedHeaders: mergedHeaders, observedHeadersByOrigin: mergedByOrigin } =
      mergeRefreshObservedHeaders({
        targetOrigin: targetUrl.origin,
        nowMs,
        priorObservedHeaders: options.priorObservedHeaders,
        priorObservedHeadersByOrigin: options.priorObservedHeadersByOrigin,
        freshObservedHeaders: observedHeaders,
        freshObservedHeadersByOrigin: observedHeadersByOrigin,
        storageJwt: priorTargetHeaders =>
          wireTruthStorageBearer({
            targetOrigin: targetUrl.origin,
            origins: observedOrigins,
            freshStorage: freshStorageState,
            priorStorage: filteredInputStorageState,
            freshHeaders: observedHeadersByOrigin[targetUrl.origin] ?? {},
            priorHeaders: priorTargetHeaders,
          }),
      })

    // The capture-time minter allowlist carries forward; the `exp` refresh point follows the rotated credential,
    // whether the app sends it as a header or holds it in a (scope-filtered) cookie. With no live JWT observed
    // this time, the previously captured refresh point stands. Persistence only: the refresher cadence (and its
    // `auth.exp_refresh.scheduled` event) is `resolveRefreshCadence` over the same credentials.
    const expRefresh = deriveExpRefreshSchedule(
      [...Object.values(mergedHeaders), ...freshStorageState.cookies.map(cookie => cookie.value)],
      nowMs,
      () => undefined,
    )
    const custodyManifest =
      options.custodyManifest && expRefresh
        ? {
            ...options.custodyManifest,
            expRefresh: {
              issuedAtMs: expRefresh.issuedAtMs,
              expiresAtMs: expRefresh.expiresAtMs,
              refreshAtMs: expRefresh.refreshAtMs,
            },
          }
        : options.custodyManifest
    const updatedBundle = normalizeBrowserStorageBundle(
      {
        v: 1,
        kind: 'browser_session',
        targetOrigin: targetUrl.origin,
        capturedAt: nowMs,
        storageState: freshStorageState,
        ...(livenessCalibration ? { livenessCalibration } : {}),
        ...(Object.keys(mergedHeaders).length ? { observedHeaders: mergedHeaders } : {}),
        ...(mergedByOrigin ? { observedHeadersByOrigin: mergedByOrigin } : {}),
        ...(custodyManifest ? { custodyManifest } : {}),
      },
      targetUrl.origin,
    )

    // Collect old + new cookie values for scrubbing after rotation.
    const priorSecrets = inputStorageState.cookies.map(c => c.value).filter(v => v.length >= 4)
    const session = buildSessionFromBrowserBundle(
      updatedBundle,
      [...egressPolicy.personaOrigins],
      priorSecrets,
    )

    if (options.persistBundlePath) {
      writeBrowserSessionCredentialFile(options.persistBundlePath, updatedBundle)
    }

    return {
      session,
      bundle: updatedBundle,
      cookiesCount: updatedBundle.storageState.cookies.length,
      observedHeaders: mergedHeaders,
      ...(session.expiresAt ? { expiresAt: session.expiresAt } : {}),
    }
  } catch (err) {
    throw normalizeRefreshAbortError(err, signal) // abort-racing teardown noise -> typed cancellation
  } finally {
    signal?.removeEventListener('abort', onAbort)
    await teardown.close({ includeProxy: true })
  }
}
