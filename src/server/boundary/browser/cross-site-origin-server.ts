/**
 * Mode 2 virtual cross-site origin route server (`layer: boundary`): serves script-configured static routes on a
 * host-owned `.invalid` virtual origin (`kovo-xs-<hex>.invalid`) reached by Chromium ONLY through the authenticated
 * exact-origin loopback proxy, built on the shared `openCrossSiteOrigin` primitive (`cross-site-proxy.ts`).
 *
 * - Default `200 OK` capture: every request matching the virtual host is recorded (method, URL, path, query, headers,
 *   bounded body, host timestamp) and served from the configured route table or, when no route matches, answered
 *   `200 OK` with a minimal HTML document so OAuth / OIDC / SAML redirect callbacks capture cleanly without pre-declaring
 *   every callback path.
 * - Fail closed: a misdirected `Host` header is rejected `421`; request bodies past the registered physical ceiling are
 *   clipped with `bodyTruncated: true` and an explicit warning; requests past the retention ceiling are warned
 *   about, never retained unboundedly.
 */
import { requireCanonicalOrigin, type CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { randomUUID } from 'node:crypto'
import { redact, type NamedSecret } from '../../redact.ts'
import type { CustodyCookie } from '../custody/persona-session-snapshot.ts'
import type { CrossSiteLoopbackProxy } from '../egress/gateway-types.ts'
import { BrokerDenied, type Grant } from '../transport/broker.ts'
import { wsRedactionSecrets } from '../transport/broker-ws-redaction.ts'
import {
  attachCrossSiteCdpWitness,
  crossSiteFrameWitness,
  viewportPoint,
} from './cross-site-cdp-witness.ts'
import { navigationSettleWindow } from './cross-site-navigation-settle.ts'
import { liveResponseAsSent } from './cross-site-sent-policy.ts'
import { WitnessRetention } from './witness-retention.ts'
import type { CrossSiteCdpWitness, CrossSiteWitnessExecution } from './cross-site-cdp-witness.ts'
import {
  openCrossSiteOrigin,
  type CrossSiteOriginOptions,
  type CrossSiteOriginRequestHandler,
  type CrossSiteTls,
} from './cross-site-proxy.ts'
import { mergeCrossSiteWireLogs, type CrossSiteWireLog } from '../../core/ports/browser-witness.ts'
import { crossSiteCookieHmac, crossSiteHostNow } from './browser-witness-wire-ledger.ts'
import {
  attachCrossSiteWireRecorder,
  recordCrossSiteWire,
  type CrossSiteWireRecorder,
} from './cross-site-ws-recorder.ts'
import type { CrossSiteWsRecord } from './cross-site-ws-recorder.ts'
import {
  newHardenedBrowserContext,
  type PlaywrightBrowser,
  type PlaywrightLivePage as Page,
} from './launch.ts'
import type { BrowserSeedCookie } from './scoped-browser.ts'
import {
  mergeWitnessDrains,
  requiredHostCdpSession,
  witnessDrainOf,
  type HostCdpSession,
  type WitnessDrain,
} from './browser-witness-cdp.ts'
import {
  watchPopupTargets,
  type PopupAttachState,
  type PopupTargetWatch,
} from './popup-target-watch.ts'
import {
  attachPassiveDialogObserver,
  createHostExecutionAttestor,
  type PassiveDialogObserver,
} from './scoped-browser-attestor.ts'
import { NO_PRIOR_NONCES } from './scoped-browser-nonce-ledger.ts'
import type { BrowserAttestTarget, HostExecutionAttestor } from './scoped-browser-types.ts'
import { screenedInputFilePayloads } from './scoped-browser-file-inputs.ts'
import { scopedContextOptions } from './browser-session-hydration.ts'
import {
  LiveFailureLatch,
  livePageLocators,
  liveResponse,
  liveWaitForRequest,
  type LivePageGuards,
  type LocatorClickDispatch,
} from './scoped-browser-live-locator.ts'
import type { ScopedLivePage } from './scoped-browser-live-page-types.ts'
import { livePageStandard } from './scoped-browser-live-page-standard.ts'
import { validateSafeSelector } from './scoped-browser-request-policy.ts'
import { acquireUnderSignal } from './browser-resource-custody.ts'
import {
  custodyErrorDetail,
  isPlaywrightTargetClosed,
  reportCustodyFailure,
} from './browser-custody-failure.ts'

// kovo-cap: physical:CROSS_SITE_ORIGIN_REQUEST_BODY — per-request body retained on the virtual origin server (clipped + flagged).
export const CROSS_SITE_ORIGIN_REQUEST_MAX_BYTES = 256 * 1024

const DEFAULT_DOCUMENT = '<!doctype html><meta charset="utf-8"><title>kovo cross-site</title>'

/** One static route served by the virtual cross-site origin server. */
export interface CrossSiteServedRoute {
  readonly status: number
  readonly headerEntries: readonly (readonly [string, string])[]
  readonly body: string
}

/** Bounded body captured on the virtual cross-site origin server (lossless or clipped). */
export type CrossSiteCapturedBody =
  | { readonly kind: 'complete'; readonly text: string }
  | { readonly kind: 'truncated'; readonly text: string }

/** One request received by the virtual cross-site origin server (host-recorded, lossless query pairs). */
export interface CrossSiteCapturedRequest {
  readonly method: string
  readonly url: string
  readonly path: string
  readonly searchParams: readonly (readonly [string, string])[]
  readonly headerEntries: readonly (readonly [string, string])[]
  readonly capturedBody: CrossSiteCapturedBody
  readonly receivedAt: number
}

export interface CrossSiteOriginServer {
  /** Canonical virtual origin (`http(s)://kovo-xs-<hex>.invalid`). */
  readonly origin: string
  readonly tls: CrossSiteTls
  readonly proxy: CrossSiteLoopbackProxy
  setRoutes(routes: ReadonlyMap<string, CrossSiteServedRoute>): void
  requests(): readonly CrossSiteCapturedRequest[]
  onRequest(listener: (req: CrossSiteCapturedRequest) => void): () => void
  close(): Promise<void>
}

function normalizeHeaderEntries(raw: IncomingMessage['headers']): (readonly [string, string])[] {
  const entries = new Map<string, string>()
  for (const [k, v] of Object.entries(raw)) {
    const lower = k.toLowerCase()
    if (lower.startsWith('proxy-') || v === undefined) continue
    entries.set(lower, Array.isArray(v) ? v.join(', ') : v)
  }
  return [...entries.entries()]
}

function readBoundedBody(
  req: IncomingMessage,
): Promise<{ readonly body: string; readonly truncated: boolean }> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = []
    let kept = 0
    let truncated = false
    req.on('data', (chunk: Buffer | string) => {
      const buf = typeof chunk === 'string' ? Buffer.from(chunk) : chunk
      const remaining = CROSS_SITE_ORIGIN_REQUEST_MAX_BYTES - kept
      if (remaining <= 0) {
        truncated = true
        return
      }
      if (buf.length <= remaining) {
        chunks.push(buf)
        kept += buf.length
      } else {
        chunks.push(buf.subarray(0, remaining))
        kept += remaining
        truncated = true
      }
    })
    req.on('end', () => {
      if (truncated) {
        process.emitWarning(
          `cross-site origin request body clipped at ${CROSS_SITE_ORIGIN_REQUEST_MAX_BYTES} bytes`,
          { code: 'KOVO_CROSS_SITE_REQUEST_TRUNCATED' },
        )
      }
      resolve({ body: Buffer.concat(chunks).toString('utf8'), truncated })
    })
    req.on('error', reject)
  })
}

function hasHeaderCI(entries: readonly (readonly [string, string])[], name: string): boolean {
  const want = name.toLowerCase()
  return entries.some(([k]) => k.toLowerCase() === want)
}

function responseHeadersFor(
  route: CrossSiteServedRoute | undefined,
  bodyBytes: number,
): Record<string, string | number> {
  if (route === undefined) {
    return {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
      'content-length': bodyBytes,
    }
  }
  const map = new Map<string, string | number>(route.headerEntries)
  if (!hasHeaderCI(route.headerEntries, 'content-type'))
    map.set('content-type', 'text/html; charset=utf-8')
  if (!hasHeaderCI(route.headerEntries, 'cache-control')) map.set('cache-control', 'no-store')
  if (!hasHeaderCI(route.headerEntries, 'content-length')) map.set('content-length', bodyBytes)
  return Object.fromEntries(map)
}

/**
 * Open a virtual cross-site origin route server + exact-origin loopback proxy for `target` on the shared
 * {@link openCrossSiteOrigin} primitive: every matching-Host request is captured and answered via the installed routes
 * or a default `200 OK` HTML page.
 */
export async function openCrossSiteOriginServer(
  target: URL,
  virtualHost: string,
  opts: CrossSiteOriginOptions,
  signal: AbortSignal,
): Promise<CrossSiteOriginServer> {
  let routes: ReadonlyMap<string, CrossSiteServedRoute> = new Map()
  const captured: CrossSiteCapturedRequest[] = []
  const listeners = new Set<(req: CrossSiteCapturedRequest) => void>()
  const retention = new WitnessRetention('cross-site origin captured requests')

  const serveRoutes: CrossSiteOriginRequestHandler = host => {
    const origin = `${opts.scheme}//${host}`
    return (req: IncomingMessage, res: ServerResponse): void => {
      if (req.headers.host?.toLowerCase() !== host) return void res.writeHead(421).end()
      void readBoundedBody(req)
        .then(({ body, truncated }) => {
          const parsed = new URL(req.url ?? '/', origin)
          const capturedBody: CrossSiteCapturedBody = truncated
            ? { kind: 'truncated', text: body }
            : { kind: 'complete', text: body }
          const record: CrossSiteCapturedRequest = Object.freeze({
            method: (req.method ?? 'GET').toUpperCase(),
            url: parsed.href,
            path: parsed.pathname,
            searchParams: Object.freeze(
              [...parsed.searchParams.entries()].map(([k, v]) => Object.freeze([k, v] as const)),
            ),
            headerEntries: Object.freeze(
              normalizeHeaderEntries(req.headers).map(([k, v]) => Object.freeze([k, v] as const)),
            ),
            capturedBody,
            receivedAt: crossSiteHostNow(),
          })
          if (retention.admit(JSON.stringify(record))) captured.push(record)
          for (const listener of [...listeners]) listener(record)
          const route = routes.get(parsed.pathname)
          const status = route?.status ?? 200
          const noBody = record.method === 'HEAD' || status === 204 || status === 304
          const responseBody = route !== undefined ? route.body : DEFAULT_DOCUMENT
          const bytes = noBody ? 0 : Buffer.byteLength(responseBody)
          res.writeHead(status, responseHeadersFor(route, bytes))
          res.end(noBody ? undefined : responseBody)
        })
        .catch(() => {
          if (!res.headersSent) res.writeHead(500).end()
        })
    }
  }

  const opened = await openCrossSiteOrigin(target, virtualHost, opts, serveRoutes, signal)
  return {
    origin: opened.origin,
    tls: opened.tls,
    proxy: opened.proxy,
    setRoutes: next => {
      routes = next
    },
    requests: () => [...captured],
    onRequest: listener => {
      listeners.add(listener)
      return () => {
        listeners.delete(listener)
      }
    },
    close: () => {
      listeners.clear()
      return opened.close()
    },
  }
}

/** The calls that the wrapped page makes on a page of the browser. */
type WrappedPage = Parameters<typeof livePageLocators>[0] &
  Parameters<typeof livePageStandard>[0] &
  Parameters<typeof liveWaitForRequest>[0] &
  Pick<
    Page,
    | 'goto'
    | 'reload'
    | 'url'
    | 'content'
    | 'waitForURL'
    | 'waitForLoadState'
    | 'waitForResponse'
    | 'waitForEvent'
    | 'keyboard'
    | 'isClosed'
    | 'close'
  >

/**
 * Wrap a Mode 2 cross-site Playwright `Page` (or popup) as a {@link ScopedLivePage}:
 * - egress text is scrubbed of the custody union read at scrub time (never frozen at wrap time): persona needles, the
 *   grant's `secrets`, and the broker's run-registered secrets (jar cookie / CSRF slots, adopted or re-minted tokens)
 *   via `registeredSecrets`, so a secret custody learns after the wrap is still `[redacted:]`;
 * - `goto` admits only the virtual cross-site origin or origins granted by `grant.canRead`;
 * - `route()` always fails closed (`cross_site_page_route_forbidden`, Mode 2 never intercepts);
 * - `waitForEvent('popup')` wraps the popup under the same guards and invokes `onPopup` before returning;
 * - locator `click()` goes through `click` (the root page: the CDP witness's host-dispatched click; a popup: Playwright);
 * - every input verb (locator inputs, `keyboardPress`) on the page or a popup calls `onInput` before it dispatches.
 */
export function wrapCrossSiteLivePage(deps: {
  readonly page: WrappedPage
  readonly root: boolean
  readonly crossSiteOrigin: CanonicalOrigin
  readonly grant: Grant
  readonly onPopup: (popup: Page) => Promise<void>
  readonly closeRoot: () => Promise<void>
  readonly observers: WeakMap<WrappedPage, PassiveDialogObserver>
  readonly latch: LiveFailureLatch
  readonly click: LocatorClickDispatch
  readonly onInput: () => void
  /** Reads every finished response body before a script navigation discards it, until `signal` (never rejects). */
  readonly settleBodies: (signal: AbortSignal) => Promise<void>
  /** Live broker run-registered secrets (`RequestBroker.getRegisteredSecrets`), read on every scrub. */
  readonly registeredSecrets: () => readonly NamedSecret[]
}): ScopedLivePage {
  const { page, root, crossSiteOrigin, grant, onPopup, closeRoot, observers, latch, click } = deps
  const { onInput, settleBodies, registeredSecrets } = deps
  const settleOpen = async (window: () => AbortSignal): Promise<void> => {
    if (!page.isClosed()) await settleBodies(window())
  }
  const scrub = (text: string): string => {
    const secrets = wsRedactionSecrets(grant, undefined, registeredSecrets())
    return secrets.length > 0 ? redact(text, secrets) : text
  }
  const observe = (p: WrappedPage): PassiveDialogObserver => {
    let existing = observers.get(p)
    if (existing === undefined) {
      existing = attachPassiveDialogObserver(p, {
        nonces: () => [],
        onNonceSeen: () => undefined,
        onListenerError: err => latch.record(err),
      })
      observers.set(p, existing)
    }
    return existing
  }
  const observer = observe(page)
  const screenUrl = (raw: string): URL => {
    const current = page.url()
    const base =
      current.startsWith('http://') || current.startsWith('https://') ? current : crossSiteOrigin
    const target = URL.parse(raw, base)
    if (target === null || (target.protocol !== 'http:' && target.protocol !== 'https:')) {
      grant.audit('denied', crossSiteOrigin)
      throw new BrokerDenied('Cross-site live page URL must be an http(s) URL.')
    }
    if (target.username || target.password) {
      grant.audit('denied', target.origin)
      throw new BrokerDenied('Cross-site live page URL must not carry credentials.')
    }
    if (target.origin !== crossSiteOrigin && !grant.canRead(target.origin)) {
      grant.audit('denied', target.origin)
      throw new BrokerDenied(`Cross-site live page URL origin denied: ${target.origin}`)
    }
    return target
  }
  const guards: LivePageGuards = {
    scrub,
    screenValue: () => undefined,
    screenSelector: selector => validateSafeSelector(selector, crossSiteOrigin, grant),
    screenUrl,
    screenFiles: files => screenedInputFilePayloads(files, () => false),
    activate: onInput,
    intervene: () => undefined,
    requestCustody: { kind: 'uncustodied', reason: 'cross_site_mode2_page' },
    latch,
  }
  /** A script reads the headers the target sent, like the wire record; only the page itself got the shortened policy. */
  const sentResponse = (r: Parameters<typeof liveResponse>[0]) =>
    liveResponseAsSent(liveResponse(r, guards))
  const respond = (r: Awaited<ReturnType<Page['goto']>>) => (r === null ? null : sentResponse(r))
  const navigate = async (timeout: number | undefined, go: () => ReturnType<Page['goto']>) => {
    const window = navigationSettleWindow(timeout, CROSS_SITE_PAGE_DRAIN_MS)
    await settleOpen(window)
    const response = await latch.run(go)
    await settleOpen(window)
    return respond(response)
  }
  const scoped: ScopedLivePage = {
    ...livePageLocators(page, guards, click),
    ...livePageStandard(page, {
      guards,
      respond,
      onNavigate: o => settleOpen(navigationSettleWindow(o?.timeout, CROSS_SITE_PAGE_DRAIN_MS)),
      onDialog: listener => observer.addListener(listener),
    }),
    goto: async (url, options) => {
      const target = screenUrl(url)
      return navigate(options?.timeout, () => page.goto(target.href, options))
    },
    reload: options => navigate(options?.timeout, () => page.reload(options)),
    url: () => scrub(page.url()),
    content: async () => scrub(await latch.run(() => page.content())),
    waitForURL: (matcher, options) =>
      latch.run(() =>
        page.waitForURL(
          typeof matcher === 'function' ? (u: URL) => matcher(new URL(scrub(u.href))) : matcher,
          options,
        ),
      ),
    waitForLoadState: (state, options) => latch.run(() => page.waitForLoadState(state, options)),
    waitForResponse: async (matcher, options) => {
      const native =
        typeof matcher === 'function'
          ? (r: Parameters<typeof liveResponse>[0]) => matcher(sentResponse(r))
          : matcher
      return sentResponse(await latch.run(() => page.waitForResponse(native, options)))
    },
    waitForRequest: (matcher, options) => liveWaitForRequest(page, matcher, options, guards),
    waitForEvent: async (event, options) => {
      if (event === 'close') {
        if (!page.isClosed()) await latch.run(() => page.waitForEvent('close', options))
        return scoped
      }
      if (event !== 'popup')
        throw new TypeError(
          `cross-site page waitForEvent supports 'popup' and 'close' only, got ${String(event)}`,
        )
      const popup = await latch.run(() => page.waitForEvent('popup', options))
      await onPopup(popup)
      return wrapCrossSiteLivePage({ ...deps, page: popup, root: false, click: playwrightClick })
    },
    keyboardPress: async key => {
      onInput()
      await latch.run(() => page.keyboard.press(key))
    },
    route: async () => {
      throw new Error(
        'cross_site_page_route_forbidden: Mode 2 sessions never intercept requests (route)',
      )
    },
    isClosed: () => page.isClosed(),
    close: () => (root ? closeRoot() : page.close()),
  }
  return Object.freeze(scoped)
}

const playwrightClick: LocatorClickDispatch = (loc, options) => loc.click(options)

// kovo-cap: physical:CROSS_SITE_PAGE_DRAIN_MS — upper bound of one wait for in-flight CDP wire records or bodies.
const CROSS_SITE_PAGE_DRAIN_MS = 10_000
const LOCAL_NETWORK_ACCESS = 'local-network-access'

/** A persona cookie whose `SameSite` custody saw on its own `Set-Cookie` (value as the origin's HMAC). */
export interface CrossSiteSessionCookie {
  readonly name: string
  readonly valueHmac: string
  readonly sameSite: 'Strict' | 'Lax' | 'None' | 'omitted'
}

/**
 * Whether a Mode 2 page arms the host C-8 execution attestor: `armed` with the round's host-minted sink nonce and the
 * target origin every verified callback must execute in (never `null`: the canary page's own calls never attest).
 */
export type CrossSitePageArming =
  | { readonly kind: 'armed'; readonly nonce: string; readonly expectedOrigin: string }
  | { readonly kind: 'unarmed' }

/** The page's armed attestor (installed on the root page, every popup and every OOPIF before it runs). */
export type CrossSitePageAttestation =
  | { readonly kind: 'armed'; readonly attestor: HostExecutionAttestor }
  | { readonly kind: 'unarmed' }

/**
 * One page of a Mode 2 context as the host saw it. An `unwitnessed` popup ran without the host's attestor or witness: its
 * messages, clicks and executions are unknown, so no reader may take their absence for silence.
 */
export type PageWitness =
  | {
      readonly kind: 'witnessed'
      readonly target: 'page' | 'popup'
      readonly witness: CrossSiteCdpWitness
    }
  | { readonly kind: 'unwitnessed'; readonly target: 'popup'; readonly detail: string }

/** One isolated Mode 2 Chromium page opened from a cross-site live origin. */
export interface CrossSiteOriginPageSession {
  readonly browserContextId: string
  /** Persona id (`null` for an unauthenticated / cookie-less page). */
  readonly persona: string | null
  readonly authenticated: boolean
  readonly sessionCookies: readonly CrossSiteSessionCookie[]
  readonly page: ScopedLivePage
  readonly witness: CrossSiteCdpWitness
  /** The root page, then every popup this context opened, in attach order (each armed like the root page). */
  witnesses(): readonly PageWitness[]
  readonly attestation: CrossSitePageAttestation
  /**
   * Every CDP wire exchange observed on this page (and any popup in its context), sealed when complete, as one log: never
   * `lossless` once a request was dropped or a popup's or frame's wire went unrecorded.
   */
  wireLog(): CrossSiteWireLog
  /** Every WebSocket Chromium opened on this page (and any popup in its context), in recorder order. */
  webSockets(): readonly CrossSiteWsRecord[]
  /** Input verbs dispatched anywhere in this context (every page and popup, any origin), counted before dispatch. */
  dispatchedInputs(): number
  /**
   * Install (or clear with `null`) the host step run after the pre-click drain and immediately before each root-page
   * locator click dispatches (`kovo.diff`'s pre-click stability readback).
   */
  setBeforeClickHook(hook: (() => Promise<void>) | null): void
  /**
   * Wait for started navigations and in-flight CDP wire records on this context to finish and seal, then for the armed
   * attestor to judge every call that arrived, bounded by `signal` and the page drain budget: `deadline` names what had
   * not settled.
   */
  drain(signal?: AbortSignal): Promise<WitnessDrain>
  close(): Promise<void>
}

/** The page's cookies whose `SameSite` custody read off their own `Set-Cookie`, their values as session-keyed HMACs. */
export function attestedCrossSiteCookies(
  cookies: readonly CustodyCookie[],
  sessionKey: Buffer,
): CrossSiteSessionCookie[] {
  return cookies.flatMap(({ name, value, sameSite }) =>
    sameSite.kind === 'wire_attested'
      ? [{ name, valueHmac: crossSiteCookieHmac(sessionKey, value), sameSite: sameSite.issued }]
      : [],
  )
}

/** Open one isolated Mode 2 BrowserContext + wrapped live page on an open virtual cross-site origin. */
export async function openCrossSiteOriginPage(deps: {
  readonly browser: Pick<PlaywrightBrowser, 'newContext'>
  readonly server: CrossSiteOriginServer
  readonly grant: Grant
  readonly persona: string | null
  readonly seeds: readonly BrowserSeedCookie[]
  readonly sessionCookies: readonly CrossSiteSessionCookie[]
  readonly sessionKey: Buffer
  readonly originSignal: AbortSignal
  readonly pageSignal: AbortSignal
  readonly forbidRouting: (target: object) => void
  readonly onClose: (session: CrossSiteOriginPageSession) => void
  readonly registeredSecrets: () => readonly NamedSecret[]
  readonly arming: CrossSitePageArming
}): Promise<CrossSiteOriginPageSession> {
  const combined = AbortSignal.any([deps.originSignal, deps.pageSignal])
  combined.throwIfAborted()
  // Owned by this opener's `catch` until the session returns (then by `closePage`); a late context is disposed.
  const context = await acquireUnderSignal(combined, {
    acquire: () =>
      newHardenedBrowserContext(
        deps.browser,
        scopedContextOptions(deps.server.proxy.proxyConfig, 'Kovo/3 cross-site session'),
      ),
    adopt: () => undefined,
    dispose: opened => opened.close(),
  })
  const browserContextId = randomUUID()
  const recorders: CrossSiteWireRecorder[] = []
  const recorderAttaches: Promise<void>[] = []
  /** Popups whose wire was never recorded. */
  const unrecorded: CrossSiteWireLog[] = []
  const attestation: CrossSitePageAttestation =
    deps.arming.kind === 'armed'
      ? {
          kind: 'armed',
          attestor: createHostExecutionAttestor({
            nonce: deps.arming.nonce,
            expectedOrigin: deps.arming.expectedOrigin,
            priorNonces: NO_PRIOR_NONCES,
            // The wire recorder's and the witness's host axis: receipts, loads and callbacks order on one clock.
            now: crossSiteHostNow,
          }),
        }
      : { kind: 'unarmed' }
  const execution: CrossSiteWitnessExecution = attestation
  const popups: PageWitness[] = []
  /**
   * Install the armed attestor on a page's one host CDP session, before the witness joins it: its listeners must precede
   * the session's first `Runtime.enable` (a failed install is a warned gap: never attests).
   */
  const armSession = async (
    session: HostCdpSession,
    target: BrowserAttestTarget,
  ): Promise<void> => {
    if (attestation.kind === 'unarmed') return
    // Fails the attach: an unarmed popup is never witnessed (its receipts could only make a twin vacuous).
    const armed = await attestation.attestor.attachToCdp(session, target)
    if (armed.kind === 'failed')
      throw new Error(`cross_site_execution_attestor_install_failed: ${target}: ${armed.detail}`)
  }
  const recordPage = async (p: Page): Promise<CrossSiteWireRecorder> => {
    deps.forbidRouting(p)
    const recorder = await attachCrossSiteWireRecorder(
      context,
      p,
      browserContextId,
      deps.sessionKey,
      deps.server.proxy.lookupWsHandshake,
    )
    recorders.push(recorder)
    return recorder
  }
  const popupUnwitnessed = (detail: string): void => {
    popups.push({ kind: 'unwitnessed', target: 'popup', detail })
    process.emitWarning(`cross-site page attach failed: ${detail}`, {
      code: 'KOVO_CROSS_SITE_RECORDER_ATTACH',
    })
  }
  /** The popup's wire was never recorded either. */
  const popupGap = (detail: string): void => {
    const gap = { kind: 'attach_failed', target: 'popup', detail } as const
    unrecorded.push({ kind: 'incomplete', exchanges: [], gaps: [gap] })
    popupUnwitnessed(detail)
  }
  /**
   * Record, arm and witness a popup from its creation on, like the root page; one that cannot be recorded leaves a gap.
   * Every command leaves here before the first answer: the popup's document does not wait for the host.
   */
  const instrumentPopup = (popup: PopupAttachState): Promise<void> => {
    const attach = async (): Promise<void> => {
      if (popup.kind === 'attach_failed') return popupGap(popup.detail)
      const frames = crossSiteFrameWitness(execution)
      // First of all: a document request Chromium issues before this is on no ledger.
      const observed = popup.session.send('Network.enable')
      const armed = armSession(popup.session, 'popup').then(
        () => null,
        (err: unknown) => custodyErrorDetail(err),
      )
      const recording = recordCrossSiteWire(
        popup.session,
        browserContextId,
        deps.sessionKey,
        deps.server.proxy.lookupWsHandshake,
        [frames.consumer],
      )
      try {
        const [recorder] = await Promise.all([recording, observed])
        recorders.push(recorder)
        const unarmed = await armed
        if (unarmed !== null) return popupUnwitnessed(unarmed)
        popups.push({ kind: 'witnessed', target: 'popup', witness: frames.over(recorder.bus) })
      } catch (err) {
        popupGap(custodyErrorDetail(err))
      }
    }
    const task = attach()
    recorderAttaches.push(task)
    return task
  }
  let popupWatch: PopupTargetWatch | null = null
  const reportedPopups = new WeakMap<Page, Promise<void>>()
  /** Playwright reported `p`: settles once it is instrumented; one Chromium never announced leaves a gap. */
  const popupReported = (p: Page): Promise<void> => {
    let reported = reportedPopups.get(p)
    if (reported !== undefined) return reported
    deps.forbidRouting(p)
    const settle = async (): Promise<void> => {
      if (popupWatch === null) return popupGap('popup_watch_unavailable')
      const popup = await popupWatch.popupOf(p)
      if (popup === null) popupGap('popup_target_never_reported')
    }
    // A popup already gone was instrumented at its creation: only its own id can no longer be read.
    reported = settle().catch(reportCustodyFailure('popup_instrument'))
    reportedPopups.set(p, reported)
    return reported
  }
  try {
    if (deps.seeds.length > 0) await context.addCookies([...deps.seeds])
    await context.grantPermissions([LOCAL_NETWORK_ACCESS], { origin: deps.server.origin })
    deps.forbidRouting(context)
    // The root page closes with its context.
    const rootPage = await acquireUnderSignal(combined, {
      acquire: () => context.newPage(),
      adopt: () => undefined,
      dispose: opened => opened.close(),
    })
    // Registered after the root page exists: Playwright reports that one here too, and it is no popup.
    context.on('page', popup => void popupReported(popup))
    const rootRecorder = await recordPage(rootPage)
    await requiredHostCdpSession(context, rootPage)
      .then(session => armSession(session, 'page'))
      .catch((err: unknown) =>
        process.emitWarning(
          `cross-site execution attestor unarmed on the root page: ${String(err)}`,
          {
            code: 'KOVO_CROSS_SITE_ATTESTOR_ATTACH',
          },
        ),
      )
    const witness = await attachCrossSiteCdpWitness(rootRecorder.bus, execution)
    const witnesses = (): readonly PageWitness[] => [
      { kind: 'witnessed', target: 'page', witness },
      ...popups,
    ]
    popupWatch = await watchPopupTargets(context, rootPage, instrumentPopup)
    combined.throwIfAborted()

    const drain = async (drainSignal?: AbortSignal): Promise<WitnessDrain> => {
      const deadline = AbortSignal.timeout(CROSS_SITE_PAGE_DRAIN_MS)
      const waitSignal =
        drainSignal !== undefined
          ? AbortSignal.any([drainSignal, deadline])
          : AbortSignal.any([deps.originSignal, deadline])
      if (!rootPage.isClosed()) {
        // Flush one renderer task turn so any synchronous form.submit() / location.assign() enters CDP.
        // Expected to reject when the page closes or a committed navigation destroys its execution
        // context; classified structurally (page state + Playwright error class), never by message text.
        const urlBeforeFlush = rootPage.url()
        await rootPage
          .evaluate(() => new Promise<void>(r => setTimeout(r, 0)))
          .catch((err: unknown) => {
            const expected =
              rootPage.isClosed() ||
              isPlaywrightTargetClosed(err) ||
              rootPage.url() !== urlBeforeFlush
            if (!expected) process.emitWarning(`cross-site drain flush warning: ${String(err)}`)
          })
      }
      await popupWatch?.instrumented()
      await Promise.allSettled(recorderAttaches)
      const witnessed = witnesses().flatMap(w => (w.kind === 'witnessed' ? [w.witness] : []))
      const drains = await Promise.all([...recorders, ...witnessed].map(w => w.drain(waitSignal)))
      if (attestation.kind === 'unarmed') return mergeWitnessDrains(drains)
      // Last: a load that just finished may have made the call whose frame is still being read.
      const calls = await attestation.attestor.settle(waitSignal)
      const judged = witnessDrainOf(calls.kind === 'unsettled' ? ['attestation'] : [])
      return mergeWitnessDrains([...drains, judged])
    }
    /** Drain ahead of a step that runs either way: a cut drain is reported, never silent. */
    const drainBefore = async (step: 'click' | 'close'): Promise<void> => {
      const drained = await drain()
      if (drained.kind === 'settled') return
      const why = `cross-site ${step} ran before the page settled: ${drained.pending.join(', ')}`
      process.emitWarning(why, { code: 'KOVO_CROSS_SITE_DRAIN_DEADLINE' })
    }

    let pageClosing: Promise<void> | null = null
    const closePage = (): Promise<void> =>
      (pageClosing ??= (async () => {
        deps.onClose(session)
        await drainBefore('close')
        witness.sealSurvival()
        // BrowserContext.close() is idempotent; only a browser torn down underneath it is expected.
        await context.close().catch((err: unknown) => {
          if (!isPlaywrightTargetClosed(err))
            process.emitWarning(`cross-site context close warning: ${String(err)}`)
        })
        await popupWatch?.close()
        for (const r of recorders) r.teardown()
      })())

    const observers = new WeakMap<Page, PassiveDialogObserver>()
    const latch = new LiveFailureLatch()
    let beforeClick: (() => Promise<void>) | null = null
    let inputs = 0
    // Scroll the (attached, stable) target into view, then ONE host-dispatched click at its box centre, so the witness
    // owns the click's host span, hit test and activation facts. Never Playwright's `trial` click: on an `<iframe>` it
    // still delivers a click into the frame.
    const witnessedClick: LocatorClickDispatch = async (loc, options) => {
      await loc.scrollIntoViewIfNeeded(options)
      const box = await loc.boundingBox(options)
      if (box === null) throw new Error('cross_site_click_target_has_no_box')
      await drainBefore('click')
      if (beforeClick !== null) await beforeClick()
      await witness.dispatchClick(viewportPoint(box.x + box.width / 2, box.y + box.height / 2))
    }
    const scoped = wrapCrossSiteLivePage({
      page: rootPage,
      root: true,
      crossSiteOrigin: requireCanonicalOrigin(deps.server.origin),
      grant: deps.grant,
      onPopup: popupReported,
      closeRoot: closePage,
      observers,
      latch,
      click: witnessedClick,
      onInput: () => {
        inputs += 1
      },
      settleBodies: async signal => {
        if (combined.aborted) return
        const bound = AbortSignal.any([combined, signal])
        await Promise.allSettled(recorders.map(r => r.bus.settleBodies(bound)))
        if (combined.aborted || !signal.aborted) return
        const why =
          'cross-site navigation stopped waiting for response bodies: unread ones stay truncated'
        process.emitWarning(why, { code: 'KOVO_CROSS_SITE_DRAIN_DEADLINE' })
      },
      registeredSecrets: deps.registeredSecrets,
    })

    const session: CrossSiteOriginPageSession = {
      browserContextId,
      persona: deps.persona,
      authenticated: deps.persona !== null,
      sessionCookies: deps.sessionCookies,
      page: scoped,
      witness,
      witnesses,
      attestation,
      wireLog: () => mergeCrossSiteWireLogs([...recorders.map(r => r.wireLog()), ...unrecorded]),
      webSockets: () => recorders.flatMap(r => r.webSockets()),
      dispatchedInputs: () => inputs,
      setBeforeClickHook: hook => {
        beforeClick = hook
      },
      drain,
      close: closePage,
    }
    return session
  } catch (err) {
    await popupWatch?.close()
    await context.close().catch(e => {
      process.emitWarning(`cross-site context cleanup after open error failed: ${String(e)}`)
    })
    throw err
  }
}
