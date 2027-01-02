/**
 * Generic headless `storageState` auto-refresh (split from `browser-session-auth.ts`; ZERO IdP-specific code).
 *
 * The unattended refresher takes only an {@link AdmittedRefreshTarget}, which exists once a host-derived ScopePolicy and
 * the run's modified paths admitted its verify path. It loads the persisted `storageState` into a fresh headless context
 * (`auth-browser-session.ts`) and lets the app's own JS SDK rotate its short-lived session material.
 */
import { requireCanonicalOrigin, whenCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import {
  commitCapturedSession,
  captureSecrets,
  decodeCapture,
  normalizePlaywrightStorageState,
  scopeToPersona,
} from '../custody/vault.ts'
import type { PlaywrightStorageState } from '../custody/vault.ts'
import { heldSameSite } from '../custody/lab-cookie-origin.ts'
import { custodyScopeOf } from '../custody/session-snapshot-codec.ts'
import { schemefulSite } from '../../public-suffix.ts'
import {
  carryUnreadPlanes,
  readContextStorageState,
  seedContextSessionStorage,
} from './context-storage-state.ts'
import type { BrowserLivenessCalibration } from '../custody/vault-types.ts'
import { canonicalPathAndQuery, normalizeScopeOrigin } from '../../core/scope/policy.ts'
import type { ScopePolicy } from '../../core/scope/policy.ts'
import { BROWSER_REFRESH_BUDGET } from '../../core/budgets/run-safety-budgets-auth.ts'
import { browserSessionPorts, openAuthBrowserSession } from './auth-browser-session.ts'
import type { AuthBrowserSession } from './auth-browser-session.ts'
import {
  admitBrowserHttpUrl,
  isLabCredentialOrigin,
  livenessEvidenceOrigin,
  resolveAuthOriginPolicy,
} from './auth-origin-policy.ts'
import type { AuthPolicyCell } from './auth-loopback-proxy.ts'
import type { AuthOriginPolicy } from './auth-origin-policy.ts'
import { headerCI } from '../../core/http/header-read.ts'
import { createAuthWireObserver, mergeRefreshObservedHeaders } from './auth-wire-observer.ts'
import type {
  RefreshBrowserSessionOptions,
  RefreshedBrowserSession,
} from './browser-session-auth-types.ts'
import { BrowserSessionRefreshBlockedError } from './browser-session-auth-types.ts'
import { normalizeRefreshAbortError, throwIfRefreshAborted } from './refresh-abort.ts'
import { attestIssuedSameSite, cookiesIssuedBy } from './issued-same-site.ts'
import { droppedSecureCookieReason } from './lab-secure-cookie.ts'
import { deriveExpRefreshSchedule } from './observed-custody-manifest.ts'
import {
  calibrationForRequest,
  normalizeVerifyPath,
  wireTruthStorageBearer,
} from './session-liveness.ts'
import { checkBrowserSessionLive } from './browser-session-auth-document.ts'
import {
  sanitizedOriginPath,
  sessionLivenessEvidence,
  unprovenSession,
  type FailedSessionRefresh,
  type UnprovenSession,
} from './session-liveness-refusal.ts'
import { err, isErr, ok, type Err, type Result } from '../../core/fx/result.ts'
import { unansweredSignInMessage } from './login-observation.ts'
import {
  refusedNavigation,
  unansweredNavigation,
  type UnansweredNavigation,
} from './sign-in-lab-reachability.ts'
import { failedOpening } from './sign-in-observation.ts'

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

/** What `admitRefreshTarget` judges: every field is required, so an absent guard input is a compile error. */
export interface RefreshTargetCandidate {
  readonly targetOrigin: string
  readonly allowLocalLab: boolean
  /** Host-derived project/run ScopePolicy, enforced on the refresher's proxy and browser routes. */
  readonly scopePolicy: ScopePolicy
  /** Paths or URLs the active run is known to have modified. */
  readonly modifiedPaths: readonly string[] | ReadonlySet<string>
  /** Path the client JS SDK refreshes tokens on; when absent, the same-origin calibration URL's. */
  readonly verifyPath: string | undefined
  readonly livenessCalibration: BrowserLivenessCalibration | undefined
}

const admittedTargets = new WeakSet<object>()
declare const admittedRefreshTargetBrand: unique symbol

/** A refresh destination: only {@link admitRefreshTarget} mints one, and a look-alike object is refused at run time. */
export interface AdmittedRefreshTarget {
  readonly [admittedRefreshTargetBrand]: true
  readonly targetUrl: URL
  readonly verifyUrl: URL
  readonly verifyPath: string
  readonly allowLocalLab: boolean
  readonly scopePolicy: ScopePolicy
  /** The captured calibration, when it was taken on exactly this verify URL. */
  readonly livenessCalibration: BrowserLivenessCalibration | undefined
}

function assertAdmittedRefreshTarget(target: AdmittedRefreshTarget): void {
  if (target !== null && typeof target === 'object' && admittedTargets.has(target)) return
  throw new BrowserSessionRefreshBlockedError(
    'Refusing browser session refresh: its target was not admitted by admitRefreshTarget.',
    'TARGET_NOT_ADMITTED',
  )
}

/** Admit a refresh destination, or throw a typed refusal. The inputs may come from untyped callers, so both are checked. */
export function admitRefreshTarget(candidate: RefreshTargetCandidate): AdmittedRefreshTarget {
  const { allowLocalLab, scopePolicy, modifiedPaths } = candidate
  const targetUrl = admitBrowserHttpUrl(candidate.targetOrigin, allowLocalLab, 'targetOrigin')
  if (!scopePolicy || typeof scopePolicy !== 'object') {
    throw new BrowserSessionRefreshBlockedError(
      'Refusing unattended browser session refresh without a host-derived ScopePolicy.',
      'SCOPE_POLICY_REQUIRED',
    )
  }
  if (modifiedPaths == null) {
    throw new BrowserSessionRefreshBlockedError(
      'Refusing automated browser session refresh: modifiedPaths is required.',
      'VERIFY_PATH_MODIFIED',
    )
  }
  const verifyPath = resolveRefreshVerifyPath(
    candidate.verifyPath,
    candidate.livenessCalibration,
    targetUrl.origin,
  )
  if (isVerifyPathModifiedByRun(verifyPath, targetUrl.origin, modifiedPaths)) {
    throw new BrowserSessionRefreshBlockedError(
      `Refusing automated browser session refresh on "${verifyPath}": path was modified by the active run.`,
    )
  }
  const verifyUrl = new URL(verifyPath, targetUrl.origin)
  const calibration = candidate.livenessCalibration
  const target = Object.freeze({
    ...{ targetUrl, verifyUrl, verifyPath, allowLocalLab, scopePolicy },
    livenessCalibration: calibration?.url === verifyUrl.href ? calibration : undefined,
  }) as AdmittedRefreshTarget
  admittedTargets.add(target)
  return target
}

/** A refresh seed cookie; `_crHasCrossSiteAncestor` is Playwright's spelling of the CHIPS key's ancestor bit. */
type RefreshSeedCookie = PlaywrightStorageState['cookies'][number] & {
  readonly _crHasCrossSiteAncestor?: false
}

/**
 * `cookie` as the refresh context is seeded with it. A CHIPS cookie keyed to its own site was set first-party, and
 * Playwright defaults the ancestor bit to `true`: a partition the top-level verify page never reads, so the session would
 * look signed out. One keyed to another (embedding) site keeps that default. Chromium refuses the whole seed for one
 * `SameSite=None` cookie without `Secure`, as custody records a lab cookie the app sent as `None; Secure`: it is seeded
 * as the `Lax` one the sign-in browser held.
 */
function refreshSeedCookie(recorded: PlaywrightStorageState['cookies'][number]): RefreshSeedCookie {
  const cookie = { ...recorded, sameSite: heldSameSite(recorded.sameSite, recorded.secure) }
  const site = cookie.partitionKey === undefined ? null : URL.parse(cookie.partitionKey)
  if (site === null) return cookie
  const scope = custodyScopeOf(cookie.domain)
  const hostname = scope.kind === 'domain' ? scope.domain : scope.host
  const own = schemefulSite({ protocol: site.protocol, hostname })
  return own === cookie.partitionKey ? { ...cookie, _crHasCrossSiteAncestor: false } : cookie
}

/** Nobody answered the navigation of the check. */
function unchecked(
  { url, observed }: UnansweredNavigation,
  { personaOrigins }: AuthOriginPolicy,
): FailedSessionRefresh {
  const page = sanitizedOriginPath(url.href)
  const askedOf = personaOrigins.has(url.origin) ? 'app' : 'identity_provider'
  const why =
    observed === 'host_unresolved'
      ? `The host name of ${page} does not resolve.`
      : unansweredSignInMessage({ askedOf, method: 'GET', url: page, why: observed })
  const message = `${why} So nobody judged the session.`
  return { kind: 'session_unchecked', message, observation: null }
}

/** The failure of a check whose page Kovo's own proxy made, or null when the app answered. */
function notAsked(response: unknown, policy: AuthOriginPolicy): FailedSessionRefresh | null {
  const unanswered = unansweredNavigation(response)
  if (unanswered !== null) return unchecked(unanswered, policy)
  const refused = refusedNavigation(response)
  if (refused === null) return null
  const message =
    `Kovo refused to open ${sanitizedOriginPath(refused.href)} for the session check, because no session may go to that ` +
    'address. So nobody judged the session.'
  return { kind: 'origin_refused', message, observation: null }
}

/**
 * Load a persisted Playwright `storageState` into a fresh headless Chromium context routed
 * through `EgressGateway.createLoopbackProxy`, navigate to the admitted verify URL, wait until the app's own JS SDK has
 * rotated any short-lived JWT/session cookies and fallen silent, persist the refreshed `storageState` back to disk
 * (`0600`), and return fresh `MintedPersonaSession` material. A page load that failed for a reason the browser does not tell
 * throws.
 */
export async function refreshBrowserSession(
  options: RefreshBrowserSessionOptions,
): Promise<Result<RefreshedBrowserSession, FailedSessionRefresh>> {
  const { signal, target } = options
  throwIfRefreshAborted(signal, 'before start')
  assertAdmittedRefreshTarget(target)
  const { targetUrl, verifyUrl, verifyPath, allowLocalLab, livenessCalibration } = target
  const settleMs = Math.max(
    200,
    Math.min(10_000, Math.floor(options.settleMs ?? BROWSER_REFRESH_BUDGET.settleDeadlineMs)),
  )
  const timeoutMs = Math.max(
    2_000,
    Math.min(60_000, Math.floor(options.timeoutMs ?? BROWSER_REFRESH_BUDGET.navigationTimeoutMs)),
  )
  const originAllowlist =
    options.originAllowlist && options.originAllowlist.length > 0
      ? [...new Set(options.originAllowlist)]
      : [targetUrl.origin]

  const egressPolicy: AuthOriginPolicy = resolveAuthOriginPolicy({
    profile: 'headless_refresh',
    targetUrl,
    allowLocalLab,
    allowlist: originAllowlist,
    idpOrigins: options.idpOrigins,
    assetOrigins: undefined,
    scopePolicy: target.scopePolicy,
    custodyManifest: options.custodyManifest,
    declaredRefreshUrl: options.refreshUrl,
  })
  const thirdParty = { allowThirdPartyCookies: options.allowThirdPartyCookies }
  const inputStorageState = normalizePlaywrightStorageState(options.storageState)
  const { storageState: filteredInputStorageState } = egressPolicy.filterStorageState(
    inputStorageState,
    thirdParty,
  )
  // H-8 credential isolation: observe and extract target auth headers strictly on the exact persona origins
  // (never on external IdP origins).
  const observer = createAuthWireObserver({
    policy: egressPolicy,
    exactOriginHeadersOnly: true,
    recordCustody: true,
    onNavigationOrigin: undefined,
    publicHeaders: [],
    provenHeaderNames: new Set(
      Object.values(options.headerCustody?.minted ?? {}).flatMap(names =>
        names.map(name => name.toLowerCase()),
      ),
    ),
  })

  const cell: AuthPolicyCell = { current: egressPolicy }
  const ports = browserSessionPorts({
    ...{ containment: options.containment, beginWrites: options.beginWrites },
    ...{ cell, timeoutMs, launchBrowser: options.launchBrowser, resolveHost: options.resolveHost },
  })
  let browserSession: AuthBrowserSession | undefined
  try {
    browserSession = await openAuthBrowserSession({
      ...ports,
      guard: async (opened, pins) => {
        const guard = await ports.guard(opened, pins)
        await seedContextSessionStorage(opened, filteredInputStorageState)
        return guard
      },
      ...{ policy: egressPolicy, extraHosts: [], observer, timers: options.timers, signal },
      contextOptions: {
        storageState: {
          ...filteredInputStorageState,
          cookies: filteredInputStorageState.cookies.map(refreshSeedCookie),
        },
      },
    })
    const { context, page, activity } = browserSession
    const verifyPage = page
    const tracksDocuments = Boolean(verifyPage.on && verifyPage.mainFrame)
    const latestDocumentNow = () => observer.snapshot().latestDocument
    const navigationEpochNow = () => observer.snapshot().navigationEpoch

    /** A session whose replacement cookie the browser dropped names that cookie; the verdict stays what it was. */
    const refuse = async (failure: UnprovenSession): Promise<Err<UnprovenSession>> => {
      throwIfRefreshAborted(signal, 'while checking the session')
      const { exchanges } = await observer.settleCustody()
      throwIfRefreshAborted(signal, 'while settling the wire record')
      const droppedSecureCookie = droppedSecureCookieReason(
        `Session refresh on ${targetUrl.origin}${verifyUrl.pathname}`,
        exchanges,
        whenCanonicalOrigin(origin => isLabCredentialOrigin(egressPolicy, origin)),
      )
      if (!droppedSecureCookie) return err(failure)
      const message = `${failure.message} ${droppedSecureCookie}`
      return err({ ...failure, message, evidence: { ...failure.evidence, droppedSecureCookie } })
    }

    const opened = await page
      .goto(verifyUrl.href, { waitUntil: 'domcontentloaded', timeout: timeoutMs })
      .then(ok, (error: unknown) => {
        if (failedOpening(error).kind !== 'timed_out') throw error
        return err(unchecked({ url: verifyUrl, observed: 'time_limit' }, egressPolicy))
      })
    throwIfRefreshAborted(signal, 'during navigation')
    if (isErr(opened)) return opened
    const navResponse = opened.value
    const unasked = notAsked(navResponse, egressPolicy)
    if (unasked !== null) {
      // The proxy of a tripped kill switch refuses every address.
      options.containment.killSwitch.assertAllowed(options.containment.tenantId)
      return err(unasked)
    }
    const verifyEpoch = navigationEpochNow()
    const landedUrl = page.url()
    // Attested only with main-frame document tracking: no newer document response replaced the verified one.
    const isTrackedSameDocument = () => tracksDocuments && latestDocumentNow() === navResponse
    const isSameDocument = () => !tracksDocuments || isTrackedSameDocument()
    const isNavigationCurrent = () =>
      navigationEpochNow() === verifyEpoch && verifyPage.url() === landedUrl && isSameDocument()

    // The app's own JS SDK refreshes its tokens in the background, often on a timer some time after the load: go on once
    // the loaded page has stayed silent for the refresh's own, longer window.
    await activity.quiet(
      signal ?? new AbortController().signal,
      settleMs,
      BROWSER_REFRESH_BUDGET.quietSettleMs,
    )
    throwIfRefreshAborted(signal, 'while settling')
    // Behavioral liveness: login redirect / login shell / 401 / GraphQL UNAUTHENTICATED / MFA never yield `refreshed`.
    const live = await checkBrowserSessionLive({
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
    if (isErr(live)) return await refuse(live.error)

    const freshRead = await readContextStorageState(context, page)
    throwIfRefreshAborted(signal, 'while reading storage state')
    // A post-liveness same-document history update on the verified origin + pathname (an SDK stripping handshake
    // query params via `replaceState`) keeps the verified document; any new document or route change refuses.
    // Without main-frame document tracking the same document cannot be attested, so only an unchanged URL passes.
    const settledUrl = verifyPage.url()
    // Anchored on the verified document's own response URL (the tracked document IS `navResponse` here).
    const latestDocument = latestDocumentNow()
    const sameDocumentHistoryUpdate =
      isTrackedSameDocument() &&
      latestDocument !== undefined &&
      sameOriginPath(settledUrl, latestDocument.url())
    if (!isNavigationCurrent() && !sameDocumentHistoryUpdate) {
      const evidence = sessionLivenessEvidence({
        status: boundDocumentStatus(latestDocument ?? navResponse, settledUrl),
        finalUrl: settledUrl,
        verifyPath,
        requestOrigin: targetUrl.origin,
        loginUrl: options.loginUrl,
      })
      const verdict = { status: 'inconclusive', reason: 'unexpected_status' } as const
      return await refuse(unprovenSession(verdict, evidence))
    }
    const freshJar = normalizePlaywrightStorageState(
      carryUnreadPlanes(freshRead, inputStorageState, requireCanonicalOrigin(settledUrl)),
    )
    const { exchanges } = await observer.settleCustody()
    throwIfRefreshAborted(signal, 'while settling the wire record')
    const normalizedFreshState = {
      ...freshJar,
      cookies: attestIssuedSameSite(
        freshJar.cookies,
        cookiesIssuedBy(exchanges),
        inputStorageState.cookies,
      ),
    }
    const { storageState: freshStorageState } = egressPolicy.filterStorageState(
      normalizedFreshState,
      thirdParty,
    )
    const observed = observer.snapshot()
    const targetOrigin = requireCanonicalOrigin(targetUrl.origin)

    // Merge newly observed headers over prior headers (fresh wins), per origin and flat.
    // Prior bearers already expired at `nowMs` and un-re-observed CSRF headers never shadow fresh storage tokens.
    const nowMs = Date.now()
    const priorByOrigin = options.priorObservedHeadersByOrigin ?? {}
    const priorAtTarget =
      Object.keys(priorByOrigin).length > 0
        ? priorByOrigin[targetOrigin]
        : options.priorObservedHeaders
    // A session of proven headers that had no bearer gains none from storage: the app never sent that token.
    const isProvenWithoutBearer =
      Object.values(options.headerCustody?.minted ?? {}).some(names => names.length > 0) &&
      headerCI(priorAtTarget, 'authorization') === ''
    const { observedHeaders: mergedHeaders, observedHeadersByOrigin: mergedByOrigin } =
      mergeRefreshObservedHeaders({
        targetOrigin,
        nowMs,
        priorObservedHeaders: options.priorObservedHeaders,
        priorObservedHeadersByOrigin: options.priorObservedHeadersByOrigin,
        freshByOrigin: observed.headersByOrigin,
        storageJwt: priorTargetHeaders =>
          isProvenWithoutBearer
            ? null
            : wireTruthStorageBearer({
                targetOrigin,
                origins: egressPolicy.personaOrigins,
                freshStorage: freshStorageState,
                priorStorage: filteredInputStorageState,
                freshHeaders: observed.headersByOrigin.get(targetOrigin),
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
    const capture = decodeCapture(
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
        ...(options.headerCustody ? { headerCustody: options.headerCustody } : {}),
      },
      targetUrl.origin,
    )

    // The state this refresh replaced is retired whole: every plane's secrets stay needles after the rotation.
    const replaced = decodeCapture(
      {
        kind: 'browser_session',
        targetOrigin: targetUrl.origin,
        storageState: inputStorageState,
        observedHeaders: options.priorObservedHeaders,
        observedHeadersByOrigin: options.priorObservedHeadersByOrigin,
      },
      targetUrl.origin,
    )
    const priorSecrets = inputStorageState.cookies.map(c => c.value).filter(v => v.length >= 4)
    const minted = scopeToPersona(
      capture,
      [...egressPolicy.personaOrigins],
      [...priorSecrets, ...captureSecrets(replaced)],
    )
    // Synchronous, after Chromium's last read: a run stop aborts before the rotated state is stored or after, never in it.
    const session =
      options.persistCredentialPath === undefined
        ? minted
        : commitCapturedSession(options.persistCredentialPath, { capture, session: minted })

    return ok({
      session,
      capture,
      cookiesCount: capture.cookies.length,
      observedHeaders: capture.observedHeaders,
      ...(session.expiresAt ? { expiresAt: session.expiresAt } : {}),
    })
  } catch (error) {
    throw normalizeRefreshAbortError(error, signal) // abort-racing teardown noise -> typed cancellation
  } finally {
    await browserSession?.close()
  }
}

function normalizePathnameForMatch(pathname: string): string {
  const trimmed = pathname.trim()
  if (!trimmed || trimmed === '/') return '/'
  return trimmed.endsWith('/') ? trimmed.slice(0, -1) : trimmed
}

/**
 * R3-H-3: Check whether `verifyPath` on `targetOrigin` matches any path or URL known to have
 * been modified by the active run (preventing automated JS refresh on stored-XSS / mutated routes).
 */
export function isVerifyPathModifiedByRun(
  verifyPath: string,
  targetOrigin: string,
  modifiedPaths: readonly string[] | ReadonlySet<string>,
): boolean {
  if (modifiedPaths == null) {
    throw new BrowserSessionRefreshBlockedError(
      'Refusing automated browser session refresh: modifiedPaths is required.',
      'VERIFY_PATH_MODIFIED',
    )
  }
  const entries = Array.isArray(modifiedPaths) ? modifiedPaths : [...modifiedPaths]
  if (entries.length === 0) return false
  const canonicalVerify = canonicalPathAndQuery(verifyPath) ?? verifyPath
  const verifyPathname = normalizePathnameForMatch(canonicalVerify.split('?', 1)[0] ?? '/')
  const normalizedTargetOrigin = normalizeScopeOrigin(targetOrigin)

  for (const rawEntry of entries) {
    if (typeof rawEntry !== 'string') continue
    const trimmed = rawEntry.trim()
    if (!trimmed) continue
    let candidatePath = trimmed
    if (/^https?:\/\//i.test(trimmed)) {
      try {
        const parsed = new URL(trimmed)
        const entryOrigin = normalizeScopeOrigin(parsed.origin)
        if (!entryOrigin || !normalizedTargetOrigin || entryOrigin !== normalizedTargetOrigin)
          continue
        candidatePath = `${parsed.pathname}${parsed.search}`
      } catch {
        continue
      }
    }
    if (candidatePath.endsWith('/*') || candidatePath.endsWith('/**')) {
      const prefix = normalizePathnameForMatch(candidatePath.replace(/\/\*+$/, ''))
      if (prefix === '/' || verifyPathname === prefix || verifyPathname.startsWith(`${prefix}/`)) {
        return true
      }
      continue
    }
    const canonicalEntry = canonicalPathAndQuery(candidatePath) ?? candidatePath
    if (canonicalEntry === canonicalVerify) return true
    const entryPathname = normalizePathnameForMatch(canonicalEntry.split('?', 1)[0] ?? '/')
    if (entryPathname === verifyPathname) return true
  }
  return false
}
