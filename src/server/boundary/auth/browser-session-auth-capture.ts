/**
 * Interactive login capture runner (embedded CDP screencast): owns the per-session Chromium lifecycle,
 * live frame/URL stream, operator input forwarding, and storage snapshot. Every proxy, context route,
 * and operator navigation is admitted by the capture's live policy cell (`auth-browser-session.ts`).
 */
import type {
  AuthBrowserContext,
  AuthBrowserDriver,
  AuthBrowserPage,
} from './auth-browser-driver.ts'
import { randomBytes } from 'node:crypto'
import { normalizeScopeOrigin } from '../../core/scope/policy.ts'
import { decodeCapture, normalizePlaywrightStorageState } from '../custody/vault.ts'
import { readContextStorageState, unreadPlanesNote } from './context-storage-state.ts'
import type { CaptureSnapshot, PlaywrightStorageState } from '../custody/vault.ts'
import type { BrowserLivenessCalibration } from '../custody/vault-types.ts'
import {
  INTERACTIVE_CAPTURE_BUDGET,
  SESSION_LIVENESS_BUDGET,
} from '../../core/budgets/run-safety-budgets-auth.ts'
import { liveHostRuntime } from '../../core/fx/host-runtime.ts'
import { browserSessionPorts, openAuthBrowserSession } from './auth-browser-session.ts'
import { ASKED_BY_HOST, serverSignInMarks } from './sign-in-marks.ts'
import { egressUniverseOf } from '../../core/ids/exchange-universe.ts'
import type { AuthBrowserSession } from './auth-browser-session.ts'
import type { StartInteractiveCaptureOptions } from './browser-session-auth.ts'
import {
  dispatchCaptureKeyInput,
  dispatchCaptureMouseInput,
} from './browser-session-auth-capture-input.ts'
import type {
  CaptureKeyInput,
  CaptureMouseInput,
  CaptureCdpSession,
} from './browser-session-auth-capture-input.ts'
import {
  assertNoSessionLostToSecureCookie,
  classifyInteractiveCapturedOrigins,
  detectInteractiveProxyResponseError,
  formatInteractiveNavigationError,
  keepRefreshableOriginStorage,
} from './browser-session-auth-interactive.ts'
import { admitBrowserHttpUrl, resolveAuthOriginPolicy } from './auth-origin-policy.ts'
import type { AuthPolicyCell } from './auth-loopback-proxy.ts'
import type { AuthOriginPolicy } from './auth-origin-policy.ts'
import { buildObservedHeaderMaps, createAuthWireObserver } from './auth-wire-observer.ts'
import type { AuthWireObservation } from './auth-wire-observer.ts'
import type {
  CaptureSessionState,
  CaptureStreamEvent,
  InteractiveCaptureMetadata,
  InteractiveLoginCaptureSession,
  ScreencastFrame,
} from './browser-session-auth-types.ts'
import { fingerprintLoginShell } from './session-liveness.ts'
import { attestIssuedSameSite, cookiesIssuedBy } from './issued-same-site.ts'
import { captureCustodyManifest } from './observed-custody-manifest.ts'
import type { ObservedCustodyManifest } from './observed-custody-manifest.ts'
import { withCredentialUses } from './session-wire-truth.ts'
import type { BrowserDocumentResponse } from './browser-session-auth-document.ts'
import { reportCustodyFailure } from '../browser/browser-custody-failure.ts'
import { defaultResolveHost } from '../egress/gateway.ts'
import { defaultEgressBoundary } from '../egress/spi.ts'
import { globalKillSwitch } from '../../kill-switch.ts'
import { CredentialTransport } from './credential-transport.ts'
import {
  settleInteractiveSessionHeaders,
  type InteractiveSessionHeaders,
} from './interactive-session-headers.ts'
import type { SignInGeneration } from './issued-session-header-proof.ts'
import { personaCookieRecords } from './persona-auth-cookies.ts'

/** Normalized capture geometry/TTL resolved by `startInteractiveLoginCapture` from its options + defaults. */
interface InteractiveCaptureGeometry {
  readonly allowLocalLab: boolean
  readonly targetUrl: URL
  readonly viewport: { width: number; height: number }
  readonly jpegQuality: number
  readonly ttlMs: number
}

function createVisitedUrlRecorder(
  visitedDocOrigins: Set<string>,
  allowLocalLab: boolean,
): (raw: string | undefined) => void {
  return (raw: string | undefined) => {
    if (!raw) return
    const parsed = URL.parse(raw)
    if (parsed?.protocol !== 'https:' && !(allowLocalLab && parsed?.protocol === 'http:')) return
    const norm = normalizeScopeOrigin(parsed.origin)
    if (norm) visitedDocOrigins.add(norm)
  }
}

async function closeInteractiveCaptureResources(
  cdp: CaptureCdpSession | undefined,
  session: AuthBrowserSession,
): Promise<void> {
  try {
    await cdp?.send('Page.stopScreencast')
  } catch (err) {
    reportCustodyFailure('screencast')(err)
  }
  try {
    await cdp?.detach?.()
  } catch (err) {
    reportCustodyFailure('handle_close')(err)
  }
  await session.close()
}

function buildScreencastFrame(
  payload: Record<string, unknown>,
  data: string,
  viewport: InteractiveCaptureGeometry['viewport'],
  url: string,
  title: string,
): ScreencastFrame {
  const meta =
    payload.metadata && typeof payload.metadata === 'object'
      ? (payload.metadata as Record<string, unknown>)
      : {}
  return {
    data,
    width:
      typeof meta.deviceWidth === 'number' && meta.deviceWidth > 0
        ? meta.deviceWidth
        : viewport.width,
    height:
      typeof meta.deviceHeight === 'number' && meta.deviceHeight > 0
        ? meta.deviceHeight
        : viewport.height,
    timestamp: Date.now(),
    url,
    ...(title ? { title } : {}),
  }
}

/** An operator address-bar navigation: admitted under the policy with its origin granted (the grant it returns). */
function admitInteractiveNavigationUrl(
  policy: AuthOriginPolicy,
  rawUrl: string,
): { readonly parsed: URL; readonly granted: AuthOriginPolicy } {
  const parsed = policy.admitUrl(rawUrl, 'Navigation URL')
  const granted = policy.withOperatorGrant(parsed.origin)
  const verdict = granted.evaluateEgress({ origin: parsed.origin, method: 'GET', url: parsed })
  if (!verdict.allowed) {
    throw new Error(verdict.reason)
  }
  return { parsed, granted }
}

function buildCapturedBrowserBundle(
  storageState: PlaywrightStorageState,
  meta: InteractiveCaptureMetadata,
  observedByOrigin: AuthWireObservation['headersByOrigin'],
  issued: InteractiveSessionHeaders,
  custodyManifest: ObservedCustodyManifest,
  livenessCalibration?: BrowserLivenessCalibration,
): CaptureSnapshot {
  // H-8 credential isolation: extract observed auth headers ONLY from first-party app origins
  // (never from external IdP origins), preferring `verifyOrigin` last so it wins.
  const appHeaderOrder = [
    ...meta.capturedAppOrigins.filter(o => o !== meta.verifyOrigin),
    meta.verifyOrigin,
  ]
  const headersByOrigin = new Map<string, Readonly<Record<string, string>>>(observedByOrigin)
  for (const [origin, proven] of issued.headersByOrigin)
    headersByOrigin.set(origin, { ...headersByOrigin.get(origin), ...proven })
  const { observedHeaders: headers, observedHeadersByOrigin } = buildObservedHeaderMaps(
    headersByOrigin,
    appHeaderOrder,
    meta.verifyOrigin,
    storageState,
  )
  return decodeCapture(
    {
      v: 1,
      kind: 'browser_session',
      targetOrigin: meta.verifyOrigin,
      capturedAt: Date.now(),
      storageState,
      ...(livenessCalibration ? { livenessCalibration } : {}),
      ...(Object.keys(headers).length ? { observedHeaders: headers } : {}),
      ...(observedHeadersByOrigin ? { observedHeadersByOrigin } : {}),
      custodyManifest,
      ...(issued.custody ? { headerCustody: issued.custody } : {}),
    },
    meta.verifyOrigin,
  )
}

const HEADER_PROOF_TIMEOUT_MS = 15_000

/** The host's own pinned credential transport: a header replay never goes through the operator's page. */
function captureProofDeps(
  injectedResolveHost: StartInteractiveCaptureOptions['resolveHost'],
): Parameters<typeof settleInteractiveSessionHeaders>[0]['deps'] {
  const transport = new CredentialTransport({
    fetchImpl: undefined,
    resolveHost: injectedResolveHost ?? defaultResolveHost,
    resolveHostInjected: injectedResolveHost !== undefined,
    egress: defaultEgressBoundary,
    killSwitch: globalKillSwitch,
    timeoutMs: HEADER_PROOF_TIMEOUT_MS,
  })
  return {
    timeoutMs: HEADER_PROOF_TIMEOUT_MS,
    assertCredentialTarget: (...args) => transport.assertCredentialTarget(...args),
    credentialFetch: (url, init, target, _purpose, ...rest) =>
      transport.credentialFetch(url, init, target, ...rest),
  }
}

const CAPTURE_NAVIGATION_OPTIONS = { waitUntil: 'domcontentloaded', timeout: 15_000 } as const

async function pairedCaptureCalibration(
  page: AuthBrowserPage,
  verifyUrl: string,
  anonymous: { status: number; fingerprint: string | null } | undefined,
  latestDocument: BrowserDocumentResponse | undefined,
): Promise<BrowserLivenessCalibration | undefined> {
  if (
    !anonymous ||
    !latestDocument ||
    latestDocument.request().method() !== 'GET' ||
    latestDocument.url() !== verifyUrl ||
    page.url() !== verifyUrl
  )
    return undefined
  const expectedStatus = latestDocument.status()
  if (expectedStatus < 200 || expectedStatus >= 300) return undefined
  const authenticatedBodyFp = fingerprintLoginShell(
    await latestDocument.text?.().catch(reportCustodyFailure('response_body')),
  )
  if (
    !authenticatedBodyFp ||
    page.url() !== verifyUrl ||
    (anonymous.status < 300 && !anonymous.fingerprint) ||
    anonymous.fingerprint === authenticatedBodyFp
  )
    return undefined
  return {
    url: verifyUrl,
    bodySource: 'response',
    expectedStatus,
    anonymousStatus: anonymous.status,
    authenticatedBodyFp,
    ...(anonymous.fingerprint && anonymous.status < 300
      ? { loginShellFp: anonymous.fingerprint }
      : {}),
  }
}

function isHttpPageUrl(url: string): boolean {
  return url.startsWith('http://') || url.startsWith('https://')
}

function createCaptureEmitter() {
  const listeners = new Set<(event: CaptureStreamEvent) => void>()
  const emit = (event: CaptureStreamEvent) => {
    for (const listener of listeners) {
      try {
        listener(event)
      } catch (err) {
        reportCustodyFailure('capture_sink')(err) // a broken subscriber never stops the others
      }
    }
  }
  return { listeners, emit }
}

/** Opens the CDP screencast; `bindSession` receives the CDP session as soon as it exists. */
async function openInteractiveScreencast(
  context: AuthBrowserContext,
  page: AuthBrowserPage,
  geometry: InteractiveCaptureGeometry,
  bindSession: (cdp: CaptureCdpSession) => void,
  onFrameData: (payload: Record<string, unknown>, data: string) => void,
): Promise<void> {
  if (typeof context.newCDPSession !== 'function') return
  let cdp: CaptureCdpSession | undefined
  try {
    cdp = await context.newCDPSession(page)
    bindSession(cdp)
    cdp.on('Page.screencastFrame', payload => {
      const sessionId = payload.sessionId
      if (sessionId !== undefined && cdp) {
        void cdp
          .send('Page.screencastFrameAck', { sessionId })
          .catch(reportCustodyFailure('screencast'))
      }
      const data = typeof payload.data === 'string' ? payload.data : ''
      if (!data) return
      onFrameData(payload, data)
    })
    await cdp.send('Page.startScreencast', {
      format: 'jpeg',
      quality: geometry.jpegQuality,
      maxWidth: geometry.viewport.width,
      maxHeight: geometry.viewport.height,
      everyNthFrame: 1,
    })
  } catch (err) {
    // The operator sees no live frames; the capture itself still works.
    reportCustodyFailure('screencast')(err)
  }
}

function interactiveNavigationFailureMessage(err: unknown, url: string): string {
  return err instanceof Error &&
    (err.message.startsWith('Failed to load ') || err.message.startsWith('Blocked while loading '))
    ? err.message
    : formatInteractiveNavigationError(err, url)
}

/**
 * Start a single-use, TTL-bounded interactive Chromium login capture session.
 * Human-driven interactive sign-in allows public HTTPS navigation & subresources (SSO providers,
 * Clerk JS, Turnstile, CDNs, `www.` redirects) while STILL routing 100% through
 * `EgressGateway.createLoopbackProxy` to enforce SSRF/private-IP/metadata/loopback protection
 * (`allowLocalLab` required for loopback) and keeping `chromiumSandbox: true` + `serviceWorkers: 'block'`.
 */
export async function startInteractiveLoginCapture(
  options: StartInteractiveCaptureOptions,
): Promise<InteractiveLoginCaptureSession> {
  const clamp = (value: number, min: number, max: number): number =>
    Math.max(min, Math.min(max, Math.floor(value)))
  const { viewport, captureTtlMs, screencastJpegQuality } = INTERACTIVE_CAPTURE_BUDGET
  const allowLocalLab = Boolean(options.allowLocalLab)
  return await runInteractiveLoginCapture(options, {
    allowLocalLab,
    targetUrl: admitBrowserHttpUrl(options.targetOrigin, allowLocalLab, 'targetOrigin'),
    viewport: {
      width: clamp(options.viewport?.width ?? viewport.width, 320, 1920),
      height: clamp(options.viewport?.height ?? viewport.height, 240, 1200),
    },
    jpegQuality: clamp(options.jpegQuality ?? screencastJpegQuality, 25, 95),
    ttlMs: clamp(options.ttlMs ?? captureTtlMs, 1_000, captureTtlMs),
  })
}

async function runInteractiveLoginCapture(
  options: StartInteractiveCaptureOptions,
  geometry: InteractiveCaptureGeometry,
): Promise<InteractiveLoginCaptureSession> {
  const { allowLocalLab, targetUrl, viewport, ttlMs } = geometry
  const id = `cap_${randomBytes(16).toString('hex')}`
  const createdAt = Date.now()
  const expiresAt = createdAt + ttlMs

  const initialAllowedOrigins = [targetUrl.origin, ...(options.allowedOrigins ?? [])]
  // Live policy slot shared with the proxy + context guards; operator address-bar navigations swap in a grant.
  const cell: AuthPolicyCell = {
    current: resolveAuthOriginPolicy({
      profile: 'interactive_capture',
      targetUrl,
      allowlist: options.allowedOrigins ?? [],
      allowLocalLab,
      idpOrigins: options.idpOrigins,
      assetOrigins: undefined,
      scopePolicy: options.scopePolicy,
      custodyManifest: undefined,
      declaredRefreshUrl: undefined,
    }),
  }
  const visitedDocOrigins = new Set<string>()
  const recordVisitedUrl = createVisitedUrlRecorder(visitedDocOrigins, allowLocalLab)
  recordVisitedUrl(targetUrl.origin)

  const observer = createAuthWireObserver({
    policy: cell.current,
    exactOriginHeadersOnly: false,
    recordCustody: true,
    onNavigationOrigin: origin => visitedDocOrigins.add(origin),
    publicHeaders: [],
    provenHeaderNames: new Set(),
  })

  const browserSession = await openAuthBrowserSession({
    ...browserSessionPorts({
      cell,
      // The operator's own browser runs for no tenant: like its header proof, only a process-wide trip halts it.
      containment: { killSwitch: globalKillSwitch, tenantId: null },
      launchBrowser: options.launchBrowser,
      resolveHost: options.resolveHost,
      timeoutMs: undefined,
      // No lab fork confines this browser: it reaches the live target.
      beginWrites: origins =>
        serverSignInMarks().begin(origins, egressUniverseOf(null), ASKED_BY_HOST),
    }),
    ...{ policy: cell.current, extraHosts: [], contextOptions: { viewport }, observer },
    // The operator ends a capture (`dispose`), and a person needs no quiet window.
    ...{ timers: liveHostRuntime, signal: undefined },
  })
  const { context, page } = browserSession
  let cdp: CaptureCdpSession | undefined

  let state: CaptureSessionState = 'active'
  let latestFrame: ScreencastFrame | null = null
  let lastKnownUrl = targetUrl.toString()
  let lastTitle = ''
  let lastNavigationError: string | null = null
  let completedMeta: InteractiveCaptureMetadata | null = null
  let secondSignIn: SignInGeneration | null = null
  let anonymous: { status: number; fingerprint: string | null } | undefined
  const { listeners, emit } = createCaptureEmitter()
  let disposing: Promise<void> | null = null

  const cleanupResources = async (nextState: CaptureSessionState, reason?: string) => {
    if (disposing) return disposing
    if (state === 'active') state = nextState
    clearTimeout(ttlTimer)
    emit({ type: 'status', state, ...(reason ? { reason } : {}) })
    listeners.clear()
    options.onClosed?.(id, state)

    disposing = closeInteractiveCaptureResources(cdp, browserSession)
    await disposing
  }

  const ttlTimer = setTimeout(() => {
    void cleanupResources('expired', 'Capture session timed out after TTL.')
  }, ttlMs)
  ttlTimer.unref?.()

  page.on?.('framenavigated', (frame?: unknown) => {
    if (state !== 'active' || !page) return
    if (frame !== undefined && typeof page.mainFrame === 'function' && frame !== page.mainFrame())
      return
    const nextUrl = page.url()
    if (nextUrl) {
      if (isHttpPageUrl(nextUrl)) {
        recordVisitedUrl(nextUrl)
        if (lastNavigationError) {
          lastNavigationError = null
          emit({ type: 'error', message: '' })
        }
      }
      if (nextUrl !== lastKnownUrl) {
        lastKnownUrl = nextUrl
        emit({ type: 'url', url: nextUrl })
      }
    }
  })

  const bindCdpSession = (session: CaptureCdpSession) => {
    cdp = session
  }
  await openInteractiveScreencast(context, page, geometry, bindCdpSession, (payload, data) => {
    if (state !== 'active') return
    const url = page?.url() || lastKnownUrl
    if (url) {
      recordVisitedUrl(url)
      if (url !== lastKnownUrl) {
        lastKnownUrl = url
        emit({ type: 'url', url })
      }
    }
    const frame = buildScreencastFrame(payload, data, viewport, lastKnownUrl, lastTitle)
    latestFrame = frame
    emit({ type: 'frame', frame })
  })

  // Navigate to initial targetOrigin and surface any navigation/network/proxy error cleanly
  // instead of silently swallowing it into a blank canvas.
  try {
    const initialRes = await page.goto(targetUrl.toString(), CAPTURE_NAVIGATION_OPTIONS)
    lastNavigationError = await detectInteractiveProxyResponseError(
      initialRes,
      targetUrl.toString(),
    )
    const response = initialRes as BrowserDocumentResponse | null
    const status = response?.status?.()
    // Only the initial navigation of the empty context can attest an anonymous observation.
    if (
      !lastNavigationError &&
      response?.url?.() === targetUrl.href &&
      page.url() === targetUrl.href &&
      status !== undefined &&
      status >= 200 &&
      status < 500
    ) {
      const fingerprint = fingerprintLoginShell(
        await response.text?.().catch(reportCustodyFailure('response_body')),
      )
      if (page.url() === targetUrl.href) anonymous = { status, fingerprint }
    }
  } catch (err) {
    lastNavigationError = formatInteractiveNavigationError(err, targetUrl.toString())
  }
  const initialPageUrl = page.url()
  if (initialPageUrl && isHttpPageUrl(initialPageUrl)) {
    lastKnownUrl = initialPageUrl
    recordVisitedUrl(initialPageUrl)
  } else {
    lastKnownUrl = targetUrl.toString()
  }
  if (typeof page.title === 'function') {
    lastTitle = (await page.title().catch(reportCustodyFailure('page_title'))) ?? ''
  }

  const computeMetadata = (
    storageState?: PlaywrightStorageState,
    custodyManifest?: ObservedCustodyManifest,
  ): InteractiveCaptureMetadata => {
    const current = state === 'active' && page ? page.url() || lastKnownUrl : lastKnownUrl
    recordVisitedUrl(current)
    return classifyInteractiveCapturedOrigins({
      targetOrigin: targetUrl.origin,
      initialAllowedOrigins,
      finalUrl: current,
      visitedDocOrigins,
      observedRequestOrigins: observer.snapshot().requestOrigins,
      storageState,
      allowLocalLab,
      custodyManifest,
    })
  }

  const assertActive = () => {
    if (state !== 'active') {
      throw new Error(`Interactive login capture session is no longer active (${state}).`)
    }
  }

  return {
    id,
    projectId: options.projectId,
    targetOrigin: targetUrl.origin,
    createdAt,
    expiresAt,
    viewport,
    get state() {
      return state
    },
    currentUrl() {
      if (state === 'active' && page) {
        const u = page.url()
        if (u && isHttpPageUrl(u)) {
          lastKnownUrl = u
          recordVisitedUrl(u)
        }
      }
      return lastKnownUrl
    },
    lastError() {
      return lastNavigationError
    },
    latestFrame() {
      return latestFrame
    },
    captureMetadata() {
      return completedMeta ?? computeMetadata()
    },
    subscribe(listener) {
      if (state !== 'active') {
        listener({ type: 'status', state })
        return () => {}
      }
      listeners.add(listener)
      if (latestFrame) {
        listener({ type: 'frame', frame: latestFrame })
      } else {
        listener({ type: 'url', url: lastKnownUrl })
      }
      if (lastNavigationError) {
        listener({ type: 'error', message: lastNavigationError, url: lastKnownUrl })
      }
      return () => {
        listeners.delete(listener)
      }
    },
    async dispatchMouse(input: CaptureMouseInput): Promise<void> {
      assertActive()
      if (!cdp) return
      await dispatchCaptureMouseInput(cdp, viewport, input)
    },
    async dispatchKey(input: CaptureKeyInput): Promise<void> {
      assertActive()
      if (!cdp) return
      await dispatchCaptureKeyInput(cdp, input)
    },
    async navigate(rawUrl: string): Promise<{ url: string }> {
      assertActive()
      const { parsed, granted } = admitInteractiveNavigationUrl(cell.current, rawUrl)
      cell.current = granted
      try {
        const navRes = await page.goto(parsed.toString(), CAPTURE_NAVIGATION_OPTIONS)
        const proxyErr = await detectInteractiveProxyResponseError(navRes, parsed.toString())
        if (proxyErr) {
          lastNavigationError = proxyErr
          emit({ type: 'error', message: proxyErr, url: parsed.toString() })
          throw new Error(proxyErr)
        }
        lastNavigationError = null
        emit({ type: 'error', message: '' })
      } catch (err) {
        const msg = interactiveNavigationFailureMessage(err, parsed.toString())
        lastNavigationError = msg
        emit({ type: 'error', message: msg, url: parsed.toString() })
        throw new Error(msg)
      }
      const afterUrl = page.url()
      lastKnownUrl = afterUrl && isHttpPageUrl(afterUrl) ? afterUrl : parsed.toString()
      recordVisitedUrl(lastKnownUrl)
      emit({ type: 'url', url: lastKnownUrl })
      return { url: lastKnownUrl }
    },
    async completeCapture(): Promise<CaptureSnapshot> {
      assertActive()
      state = 'completed'
      try {
        const { state: rawState, unread } = await readContextStorageState(context, page)
        // The saved session lacks a plane the page may have used: the operator is told before the capture closes.
        if (unread.length > 0) emit({ type: 'error', message: unreadPlanesNote(unread) })
        const capture = await observer.settleCustody()
        const jar = normalizePlaywrightStorageState(rawState)
        const storageState = {
          ...jar,
          cookies: attestIssuedSameSite(jar.cookies, cookiesIssuedBy(capture.exchanges), []),
        }
        const custodyManifest = withCredentialUses(
          captureCustodyManifest(capture),
          capture.exchanges,
          observer.snapshot().interceptedBearers,
        )
        const meta = computeMetadata(storageState, custodyManifest)
        completedMeta = meta
        const capturedDocument = observer.snapshot().latestDocument
        const calibration =
          `${meta.verifyOrigin}${meta.verifyPath}` === targetUrl.href &&
          meta.verifyPath.length <= SESSION_LIVENESS_BUDGET.maxVerifyPathChars
            ? await pairedCaptureCalibration(page, targetUrl.href, anonymous, capturedDocument)
            : undefined
        const issued = await settleInteractiveSessionHeaders({
          deps: captureProofDeps(options.resolveHost),
          exchanges: capture.exchanges,
          origins: meta,
          cookies: personaCookieRecords(storageState.cookies),
          plaintext: allowLocalLab ? 'local_lab' : 'https_only',
          pass: options.firstSignIn
            ? { kind: 'second', first: options.firstSignIn }
            : { kind: 'first' },
        })
        secondSignIn = issued.needsSecondSignIn
        if (issued.notice !== null) emit({ type: 'error', message: issued.notice })
        const bundle = buildCapturedBrowserBundle(
          keepRefreshableOriginStorage(storageState, meta, [
            ...initialAllowedOrigins,
            ...cell.current.idpOrigins,
          ]),
          meta,
          observer.snapshot().headersByOrigin,
          issued,
          custodyManifest,
          capturedDocument === observer.snapshot().latestDocument ? calibration : undefined,
        )
        assertNoSessionLostToSecureCookie(bundle, meta, capture.exchanges, cell.current)
        return bundle
      } finally {
        await cleanupResources('completed')
      }
    },
    needsSecondSignIn: () => secondSignIn,
    async cancelCapture(): Promise<void> {
      await cleanupResources('canceled', 'Capture session canceled by operator.')
    },
    async dispose(): Promise<void> {
      await cleanupResources(state === 'active' ? 'canceled' : state)
    },
  }
}
