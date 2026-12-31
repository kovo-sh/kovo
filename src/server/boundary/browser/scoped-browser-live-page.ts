/**
 * Long-lived persona browser page ({@link ScopedBrowser.openLivePage}): ONE dedicated hardened context (on the run's
 * warm pooled Chromium, never shared with another lease) behind the same per-lease loopback proxy, egress guards and context-level WireTap an isolated visit uses, kept open so a
 * script drives real Playwright `Page` / `Locator` calls instead of a replayed step list. Every page / popup request is
 * classified and brokered by the WireTap under the lease's persona (exchanges reach the run recorder); a script route
 * can only fall through to it or abort. Torn down on `close()` or when the owning lease / browser signal aborts.
 *
 * Arm isolation: each lease (one arm) binds its OWN broker session jar (a per-lease label the broker forks from the
 * persona's run-scoped baseline; released on teardown), so one arm's `Set-Cookie` rotations never reach a sibling arm
 * or the baseline. Its {@link WireTapNavLedger} records every host intervention and refused root-page navigation;
 * the session's host-only `navCustody` carries the jar id, the entry it served (sealed) or brokered (navigate), every
 * refused request (stamped with Chromium's own `Page.frameRequestedNavigation` classification of root attempts) and
 * every delivered submit (`xhr` / `fetch`, non-read) response on the lease clock.
 */
import { requireCanonicalOrigin, type CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { AsyncLocalStorage } from 'node:async_hooks'
import { asRawCallerHeaders } from '../../core/http/header-planes.ts'
import { grantAllowsLocalLab } from '../../core/config/index.ts'
import { redact, type NamedSecret } from '../../redact.ts'
import { personaSecrets } from '../custody/vault.ts'
import { BrokerDenied, type Grant } from '../transport/broker.ts'
import { WithheldPageRequests } from '../transport/broker-contracts.ts'
import { normalizeRunKey } from '../transport/broker-types.ts'
import { pageHopWireView } from '../transport/broker-exact-wire-view.ts'
import {
  type PlaywrightBrowserContext as BrowserContext,
  type PlaywrightLivePage as Page,
  type PlaywrightRequest,
  type PlaywrightResponse,
} from './launch.ts'
import {
  attachPassiveDialogObserver,
  type PassiveDialogObserver,
} from './scoped-browser-attestor.ts'
import { screenedInputFilePayloads } from './scoped-browser-file-inputs.ts'
import {
  installIsolatedContextGuards,
  recordDialogNonceSeen,
  type IsolatedBrowserHost,
} from './scoped-browser-isolated-visit.ts'
import {
  LiveFailureLatch,
  livePageLocators,
  liveResponse,
  liveWaitForRequest,
  waitForAppResponse,
  runScriptRoute,
  type LivePageGuards,
} from './scoped-browser-live-locator.ts'
import { livePageStandard } from './scoped-browser-live-page-standard.ts'
import type {
  LivePageRequest,
  LivePageSession,
  LiveRoundPendingHop,
  ScopedLivePage,
  ScopedLiveResponse,
} from './scoped-browser-live-page-types.ts'
import {
  forkConfinedGrant,
  PassiveSubresourceLedger,
  validateSafeSelector,
  wireTapDeps,
} from './scoped-browser-request-policy.ts'
import {
  assertBrowserTierEnabled,
  resolveVisitTimeoutMs,
  validateVisitTarget,
} from './scoped-browser-visit-validation.ts'
import {
  browserWsPrincipalOf,
  BrowserWsVisitLedger,
  type BrowserWsFrameTap,
} from './scoped-browser-ws-tap.ts'
import { WsConnectPermits } from './ws-connect-permits.ts'
import type { PlaywrightContext } from './scoped-browser-types.ts'
import {
  installWireTap,
  type BrowserHopQuiesce,
  type BrowserQuiesceOf,
  type WireTapContext,
  type WireTapSite,
} from './wire-tap.ts'
import {
  browserForwardedHeaders,
  isStaticResourceType,
  tappedBodyOf,
} from './wire-tap-resource-types.ts'
import { admitVisitSecrets, pageResponseOf } from './wire-tap-page-response.ts'
import { bindLabVendorSession, scanFirebaseBrowser } from './wire-tap-lab-vendor.ts'
import type { LabVendorCustody } from './lab-vendor-relay.ts'
import { LabVendorSession } from '../egress/lab-vendor-route.ts'
import {
  bindRootDocumentPage,
  commitsDocument,
  isPopupDocumentRequest,
  isTopLevelDocumentExchange,
  jarMirrorSecrets,
  mirrorJarDelta,
  pageSeedOf,
  emulatedContextOptions,
  scopedContextOptions,
  seededContextOptions,
} from './browser-session-hydration.ts'
import { hostCdpSessionOf } from './browser-witness-cdp.ts'
import { routeEveryHop } from './wire-tap-native-hops.ts'
import {
  CdpNavRequestListener,
  deniedRequestOf,
  deniesOrigin,
  isSubmitRequest,
  WireTapNavLedger,
  type CdpNavAttach,
  type DeniedRequest,
} from './wire-tap-nav-ledger.ts'
import { LiveNavFailure, rootNavAttemptEventOf } from './live-nav-failure.ts'
import { isGrantedLabOrigin } from '../auth/lab-secure-cookie.ts'
import { openLiveEntryCustody, type LiveEntryCustody } from './scoped-browser-live-page-entry.ts'
import { LiveExecAttestation } from './scoped-browser-live-attest.ts'
import { LiveSubframeReads } from './live-subframe-reads.ts'
import { type CredentialMarkers, redirectSourceOf } from './browser-credentials-mode.ts'
import { tearDownLivePage } from './scoped-browser-live-page-teardown.ts'
import { livePageJarOf } from './scoped-browser-live-page-jar.ts'
import { acquireUnderSignal } from './browser-resource-custody.ts'
import {
  behindSubresourceGate,
  gatedSiteOf,
  PassiveSubresourceGate,
  type SubresourceGatePolicy,
} from './passive-subresource-gate.ts'
import type { EgressLoopbackProxy } from '../egress/gateway.ts'
import { LIVE_PAGE_SEAL_DEADLINE_MS } from '../../core/budgets/run-safety-budgets-witness.ts'

/** Seam counter (run event) of one refused root-page navigation attempt the lease's nav ledger recorded. */
const LIVE_NAV_ROOT_ATTEMPT_RECORDED = 'coding_prove.live_nav.root_attempt_recorded'
/** Run event: the lease's CDP navigation-request listener never attached (every root attempt stays `unattested`). */
const LIVE_NAV_CDP_UNAVAILABLE = 'coding_prove.live_nav.cdp_unavailable'
/** Run event: the root page's CDP session never disabled Chromium's HTTP cache (the WireTap still strips validators). */
const LIVE_CACHE_DISABLE_UNAVAILABLE = 'coding_prove.live_page.cache_disable_unavailable'

/**
 * The Playwright request the WireTap is handling in the current interception (set around every context route call), so
 * a round lease reads the hop's Chromium request at its pre-send point and its record point.
 */
const hopRequestStore = new AsyncLocalStorage<PlaywrightRequest>()

/**
 * Round exchange id of the request each round-bound live response answered (Tier-1 `kovo.diff` attribution: an arm
 * that returns a page response names its exchange explicitly). Weak: dropped with the response object.
 */
const LIVE_RESPONSE_ROUND_EXCHANGE = new WeakMap<ScopedLiveResponse, string>()

/** The round exchange id of the request `response` answered; `null` when it has no round ledger row. */
export function liveResponseRoundExchange(response: ScopedLiveResponse): string | null {
  return LIVE_RESPONSE_ROUND_EXCHANGE.get(response) ?? null
}

/**
 * The pre-send view of a hop (`null`: a body Chromium does not expose losslessly, which the WireTap refuses before the
 * broker). Headers are credential-less, except on a static resource: it is only read for what it may carry.
 */
function pendingRoundHopOf(
  request: PlaywrightRequest,
  persona: string | null,
  isStatic: boolean,
): LiveRoundPendingHop | null {
  const url = URL.parse(request.url())
  if (url === null) return null
  const method = request.method().toUpperCase()
  const raw = asRawCallerHeaders(request.headers())
  const body = tappedBodyOf(method, raw, request)
  if (body.kind === 'unavailable') return null
  const headers = browserForwardedHeaders(raw, {
    assetHydration: false,
    principal: isStatic ? 'credentialed' : 'credentialless',
  })
  return { url, persona, method, headers, body }
}

/** The last script-requested, scope-checked navigation: the WireTap's page origin and read-only primary href. */
interface LiveNavigation {
  readonly origin: string
  readonly href: string
}

/** A real Playwright page (the live surface needs locators, keyboard and routes; a structural fake fails closed). */
function asLivePlaywrightPage(raw: unknown): Page {
  const page = raw as Partial<Page> | null
  if (
    typeof page?.locator !== 'function' ||
    typeof page.route !== 'function' ||
    typeof page.waitForEvent !== 'function' ||
    typeof page.keyboard?.press !== 'function'
  ) {
    throw new TypeError('live_page_unsupported_browser: openLivePage needs a real Playwright page')
  }
  return page as Page
}

/** The hardened context as the real Playwright `BrowserContext` (page events, cookie clearing); a fake fails closed. */
function asLivePlaywrightContext(raw: unknown): BrowserContext {
  const context = raw as Partial<BrowserContext> | null
  if (typeof context?.on !== 'function' || typeof context.clearCookies !== 'function') {
    throw new TypeError(
      'live_page_unsupported_browser: openLivePage needs a real Playwright context',
    )
  }
  return context as BrowserContext
}

/**
 * The WireTap's context view; its route runs behind the lease's sealed entry (a `navigate` lease passes through), then the
 * subresource gate.
 */
function tapContextOf(
  context: BrowserContext,
  entry: LiveEntryCustody,
  subresourceGate: SubresourceGatePolicy,
  subframeReads: LiveSubframeReads,
  markers: CredentialMarkers,
  pageOrigin: () => string | null,
): WireTapContext {
  return {
    route: async (url, handler) => {
      const gated = behindSubresourceGate(subresourceGate, handler)
      await routeEveryHop(
        context,
        url,
        route =>
          hopRequestStore.run(route.request(), () =>
            subframeReads.track(route, () => entry.route(route, gated)),
          ),
        markers,
        pageOrigin,
      )
    },
    addCookies: cookies => context.addCookies(cookies),
    clearCookies: filter => context.clearCookies(filter),
  }
}

/**
 * B4: disable Chromium's HTTP cache on the root page (`Network.setCacheDisabled`), so every page load reaches the
 * WireTap and the target answers it in full. `unavailable`: the page exposes no CDP session.
 */
async function disableHttpCache(
  context: unknown,
  page: object,
): Promise<
  { readonly kind: 'disabled' } | { readonly kind: 'unavailable'; readonly reason: string }
> {
  const session = await hostCdpSessionOf(context, page)
  if (session === null) return { kind: 'unavailable', reason: 'page_exposes_no_cdp_session' }
  await session.send('Network.enable')
  await session.send('Network.setCacheDisabled', { cacheDisabled: true })
  return { kind: 'disabled' }
}

/**
 * Open one live persona page lease. Before the first `goto` no navigation is admitted (the WireTap has no site and
 * aborts every request); each `goto` target must be an in-grant http(s) URL passing the visit's destructive screen.
 */
export async function openIsolatedLivePage(
  host: IsolatedBrowserHost,
  req: LivePageRequest,
  pageGrant: Grant,
  signal: AbortSignal,
): Promise<LivePageSession> {
  const { universe } = req
  const grant = universe.kind === 'fork' ? forkConfinedGrant(pageGrant, universe.dial) : pageGrant
  const tier = assertBrowserTierEnabled(grant)
  signal.throwIfAborted()
  const round = req.jar.jar === 'round' ? req.jar.tap : null
  // Every page hop, the jar mirror and the rotation re-mirror ride this one key (fails closed on an unbound round jar);
  // its session handle is the custody `jarRef` (an anonymous round page rides its own fork of the round jar).
  const jar = livePageJarOf(req.runId, req.jar, req.persona, universe)
  const jarScope = jar.scope
  // A round lease's hops commit (and run their pre-send hook) in the async context that opened the lease: the opener's
  // `kovo.diff` phase owns the page (it closes with the phase), so the round attributes its hops to that phase.
  const inOpener = AsyncLocalStorage.snapshot()
  // The round exchange id of every committed hop, keyed by its Chromium request (redirect links, response attribution).
  const committedHops = new WeakMap<PlaywrightRequest, string>()
  const { hasDestructiveInput } = host.helpers
  const allowLocalLab = grantAllowsLocalLab(grant)
  const storage = host.options.storage ?? grant.storage ?? host.broker.getStorage()
  const secrets: NamedSecret[] = [
    ...(grant.personas ? personaSecrets(grant.personas) : []),
    ...(grant.secrets ?? []),
    ...host.broker.getRegisteredSecrets(),
  ]
  const assetScope = host.assetScopeFor({})
  const blockedOrigins = new Set<string>()
  // One vendor session per context: its routed vendor requests and the relay's unrouted ones share the vendor cookies.
  const labVendor: LabVendorCustody = {
    session: new LabVendorSession(
      scanFirebaseBrowser({
        visit: {
          ...{ broker: host.broker, grant, persona: req.persona ?? undefined, secrets },
          ...{ runId: jarScope.runId, assignmentId: jarScope.assignmentId },
          // The round's own admission: a change at the lab's Firestore is no hop of the page, and never the round's probe.
          ...{ requestGuard: req.requestGuard, quiesceOf: req.quiesceOf },
          onLeaving: change => {
            if (round !== null) inOpener(() => round.onUnrecorded(change))
          },
        },
        onHeldBack: req.onHeldBack,
      }),
    ),
    secrets: () => secrets.map(s => s.value),
  }
  const wsPermits = new WsConnectPermits()
  const wsTap = new BrowserWsVisitLedger(
    observation =>
      storage?.event(
        req.runId,
        'browser.ws.frames_observed',
        'Browser WebSocket frames observed.',
        {
          ...observation,
          url: redact(observation.url, secrets),
        },
      ),
    browserWsPrincipalOf(normalizeRunKey(req.runId ?? grant.scopePolicy?.runId), req.persona),
  )
  const scrub = (text: string): string => req.scrub(redact(text, secrets))
  // C-8 live execution witness + script-surface taint ledger, armed at the first `goto` with the latest `browserExecNonce`.
  const witness = new LiveExecAttestation({
    nonces: req.dialogNonces,
    helpers: host.helpers,
    scrub,
    signal,
    sealDeadlineMs: LIVE_PAGE_SEAL_DEADLINE_MS,
  })
  // A frame's bytes are never decoded (an editor may chunk or compress them): once the script handed this lease a nonce,
  // any client frame may be carrying it. Told before the frame is forwarded.
  const pageSocketTap: BrowserWsFrameTap = {
    open: connection => wsTap.open(connection),
    close: closed => wsTap.close(closed),
    frame: frame => {
      const exposed = frame.direction === 'c2s' ? witness.exposedNonces() : []
      if (round !== null && exposed.length > 0) inOpener(() => round.onExposedSocketFrame(exposed))
      wsTap.frame(frame)
    },
  }
  const withheld = new WithheldPageRequests()
  const tapGuard = withheld.watch(req.requestGuard, () => hopRequestStore.getStore())
  const navRequests = new CdpNavRequestListener()
  const navFailure = new LiveNavFailure(scrub)
  const navLedger = new WireTapNavLedger(
    attempt =>
      storage?.event(
        req.runId,
        LIVE_NAV_ROOT_ATTEMPT_RECORDED,
        'Live page root navigation attempt recorded.',
        rootNavAttemptEventOf(attempt, scrub),
      ),
    url => navRequests.requestedOf(url),
  )
  // A round-bound hop's send tick and clock, keyed by the hop's own admission object (one fresh object per hop).
  const sends = new WeakMap<BrowserHopQuiesce, { readonly order: number; readonly atMs: number }>()
  // The origins this page's hops reached (a round-jar rotation re-mirrors only those).
  const hopOrigins = new Set<string>()
  const quiesceOf: BrowserQuiesceOf = async origin => {
    // A popup carries the binding before any hop of the lease (its own first request included) reaches the target.
    await witness.popupsInstrumented()
    const admitted: BrowserHopQuiesce = { ...(await req.quiesceOf(origin)) }
    hopOrigins.add(origin)
    if (round !== null) {
      // Hook 1: the round's pre-probe arms land strictly before this hop's send tick.
      const request = hopRequestStore.getStore()
      const isStatic = request !== undefined && isStaticResourceType(request.resourceType())
      const pending = request && pendingRoundHopOf(request, req.persona, isStatic)
      if (pending && isStatic) inOpener(() => round.onStaticHop(pending))
      else if (pending) await inOpener(() => round.beforeSend(pending))
      sends.set(admitted, { order: round.tick(), atMs: Date.now() })
    }
    return admitted
  }
  const entry = openLiveEntryCustody(
    jar.session,
    req.entry,
    () => navLedger.noteRootDocumentResponse(),
    () => navLedger.submitResponses(),
    () => witness.witness(),
    isGrantedLabOrigin({ allowLocalLab, grant }),
  )
  const onDenied = (denied: DeniedRequest): void => {
    if (deniesOrigin(denied)) blockedOrigins.add(denied.origin)
    navFailure.noteDenied(denied)
    entry.recordAttempt(navLedger.recordDenied(denied))
  }
  // Every live page runs the app a visitor would: the scripts its documents reference load, whether or not the round
  // armed an execution witness (a redirect proof has none). One the gate refuses is a host intervention as before.
  const subresources = new PassiveSubresourceLedger()
  const subresourceGate: SubresourceGatePolicy = {
    kind: 'document_referenced',
    gate: new PassiveSubresourceGate({
      ...{ grant, allowLocalLab, ledger: subresources, assetScope: () => assetScope },
      pins: host.subresourcePins.valueFor(grant, req.runId ?? undefined),
      refuse: (url, code) => {
        grant.audit('denied', new URL(url).origin)
        const reason = { kind: 'policy', code, offGrant: true } as const
        onDenied(deniedRequestOf(url, { kind: 'not_top_level_document' }, reason))
      },
    }),
  }
  if (req.entry.kind === 'sealed') {
    const { url, body } = req.entry.document
    subresources.observeDocument(url, String(body))
  }
  const jarRunId = host.broker.resolveJarKey(jarScope, grant).runId
  const lifetime = new AbortController()
  const subframeReads = new LiveSubframeReads()
  // Register-close-before-await (`browser-resource-custody.ts`): the teardown below keys on the resources that exist; a
  // proxy / context / page that arrives after an abort is disposed by `acquireUnderSignal` and never adopted.
  let proxy: EgressLoopbackProxy | null = null
  let context: PlaywrightContext | null = null
  let teardown: Promise<void> | null = null
  let markClosed!: () => void
  const closed = new Promise<void>(resolve => {
    markClosed = resolve
  })
  let unsubscribeRound: () => void = () => undefined
  const close = (): Promise<void> =>
    (teardown ??= (async () => {
      signal.removeEventListener('abort', onAbort)
      unsubscribeRound()
      await tearDownLivePage({
        seal: () => witness.sealBeforeClose(),
        settleReads: async () => {
          await Promise.all([subframeReads.settle(signal), labVendor.session.endChanges(signal)])
        },
        abortLifetime: () => lifetime.abort(new DOMException('live page closed', 'AbortError')),
        flushState: () => {
          wsTap.flush()
        },
        closeContext: async () => {
          await context?.close()
          await witness.close()
        },
        closeProxy: async () => {
          await proxy?.close()
        },
        // After the context is gone, so no in-flight hop can re-mint the arm's jar (a round jar is the round's).
        releaseJar: () => {
          if (jar.owner === 'lease') host.broker.releaseRoundSessionJar(jarRunId, jar.session)
        },
        markClosed,
      })
    })())
  const onAbort = (): void => void close()
  signal.addEventListener('abort', onAbort, { once: true })

  try {
    // Every setup `await` re-checks the signal, so an aborted lease never opens a page, subscribes, or returns a session.
    const leaseProxy = await acquireUnderSignal(signal, {
      acquire: () =>
        host.createVisitLoopbackProxy({
          grant,
          universe,
          tier,
          allowLocalLab,
          assetScope,
          getBlockedOrigins: () => blockedOrigins,
          ...{ labVendor, signal },
          requestGuard: req.requestGuard,
          wsPermits,
        }),
      adopt: opened => {
        proxy = opened
      },
      dispose: opened => opened.close(),
    })
    const seed = pageSeedOf(host.broker, grant, {
      ...{ persona: req.persona ?? undefined, scope: jarScope, requestGuard: req.requestGuard },
    })
    // A launch / context failure lands in this `try`: `close()` releases the proxy and arm jar.
    const hardened = await acquireUnderSignal(signal, {
      acquire: () =>
        host.newContext(
          seededContextOptions(
            emulatedContextOptions(
              scopedContextOptions(leaseProxy.proxyConfig, 'Kovo/3 scoped live page'),
              req.emulation,
            ),
            seed,
          ),
        ),
      adopt: opened => {
        context = opened
      },
      dispose: opened => opened.close(),
    })
    const leaseContext = asLivePlaywrightContext(hardened)
    if (seed.initScript !== null) await leaseContext.addInitScript(seed.initScript)
    await installIsolatedContextGuards(hardened, {
      grant,
      allowLocalLab,
      assetScope: () => assetScope,
      requestGuard: req.requestGuard,
      wsTap: pageSocketTap,
      wsPermits,
    })
    signal.throwIfAborted()
    let navigation: LiveNavigation | null = null
    // An isolated visit's own capture sinks, under one body budget for the whole lease.
    const { capture } = req
    const captured =
      capture.kind === 'none'
        ? {}
        : {
            onCapturedFrame: capture.onCapturedFrame,
            onJsChunk: capture.onJsChunk,
            frameBudget: { chars: 0 },
          }
    const site = (nav: LiveNavigation): WireTapSite =>
      gatedSiteOf(subresourceGate, {
        broker: host.broker,
        grant,
        tier,
        allowLocalLab,
        assetScope,
        pageOrigin: nav.origin,
        persona: req.persona ?? undefined,
        validatedFetch: null,
        brokerScope: jarScope,
        quiesceOf,
        requestGuard: tapGuard,
        secrets,
        timeoutMs: resolveVisitTimeoutMs({}),
        signal: lifetime.signal,
        xhrBodyBudget: { chars: 0 },
        ...captured,
        readOnlyPrivileged: tier <= 1 ? { primaryHref: nav.href } : null,
        onDenied,
        onHopWait: (url, err) => navFailure.noteWait(url, err),
        onRecord: (record, event, raw) => {
          const exchange = event.exchange
          const isStatic = isStaticResourceType(record.resourceType)
          const { headers, body, admission } = event.hop
          const sent = admission === null ? undefined : sends.get(admission)
          if (event.assetHydration) return
          if (exchange === null) {
            // An admitted operation-bearing round hop the broker never answered may still have reached the wire.
            if (round !== null && sent !== undefined && !isStatic) {
              const { method, resourceType } = event.hop
              const request = { url: event.url, method, headers, body, resourceType }
              const hop = { ...request, persona: req.persona, sentAtMs: sent.atMs }
              inOpener(() => round.onUnrecorded(hop))
            }
            return
          }
          const chromium = hopRequestStore.getStore()
          withheld.assertAnswerable(chromium)
          // Known before Chromium requests them, and read from the bytes it executes.
          const loaded = exchange.status >= 200 && exchange.status < 300
          if (record.resourceType === 'document' && loaded)
            subresources.observeDocument(event.url.href, String(pageResponseOf(exchange, raw).body))
          const exchangeRef = req.onExchange?.(exchange, raw) ?? null
          // Round ledger: operation-bearing hops only, stamped on the round's clock before Chromium is fulfilled.
          if (round !== null && !isStatic && sent !== undefined) {
            const { method, resourceType } = event.hop
            const request = { method, resourceType, headers, body }
            const from = chromium === undefined ? null : redirectSourceOf(chromium)
            const hop = {
              url: event.url,
              request,
              exchange,
              wireView: pageHopWireView(raw, exchange, grant),
              exchangeRef,
              sentOrder: sent.order,
              doneOrder: round.tick(),
              redirectedFrom: from === null ? null : (committedHops.get(from) ?? null),
            }
            const committed = inOpener(() => round.commit(hop))
            if (committed !== null) entry.noteLeaseExchange(committed)
            if (committed !== null && chromium !== undefined) committedHops.set(chromium, committed)
          }
          const { status } = exchange
          const document = {
            ...{ url: event.url.href, status, exchangeRef, respondedAtMs: Date.now() },
            redirect: event.redirect,
          }
          if (chromium !== undefined && isPopupDocumentRequest(chromium))
            witness.notePopupDocument(document)
          if (isTopLevelDocumentExchange(exchange)) {
            witness.noteRootDocument(document)
            if (commitsDocument(status)) {
              navLedger.noteRootDocumentResponse()
              entry.noteBrokeredEntry(exchangeRef, exchange)
            }
          }
          // Recorded before the WireTap fulfills it: the page can only act on it at a later lease tick.
          if (isSubmitRequest(record.method, record.resourceType))
            navLedger.recordSubmitResponse(
              {
                method: record.method.toUpperCase(),
                origin: event.url.origin,
                path: event.url.pathname,
              },
              status,
            )
        },
      })
    const { markers } = wsPermits
    const pageOrigin = (): string | null => navigation?.origin ?? null
    const tapContext = tapContextOf(
      ...([leaseContext, entry, subresourceGate, subframeReads, markers, pageOrigin] as const),
    )
    await markers.mark(tapContext, grant)
    bindLabVendorSession(tapContext, labVendor.session)
    await installWireTap(tapContext, wireTapDeps, () => {
      if (navigation !== null) return site(navigation)
      navLedger.recordIntervention('no_site')
      return null
    })
    signal.throwIfAborted()

    const latch = new LiveFailureLatch()
    const scopeOrigin = (): CanonicalOrigin | 'about:blank' =>
      navigation === null ? 'about:blank' : requireCanonicalOrigin(navigation.origin)
    const guards: Omit<LivePageGuards, 'activate'> = {
      scrub,
      screenValue: (value, what) => {
        witness.noteValue(value, what)
        if (!hasDestructiveInput(value)) return
        grant.audit('denied', scopeOrigin())
        throw new BrokerDenied(`Browser ${what} value blocked by destructive-payload denylist.`)
      },
      screenSelector: selector => validateSafeSelector(selector, scopeOrigin(), grant),
      screenUrl: raw => {
        const target = URL.parse(raw, navigation?.href ?? undefined)
        if (target === null || (target.protocol !== 'http:' && target.protocol !== 'https:')) {
          grant.audit('denied', scopeOrigin())
          throw new BrokerDenied('Browser live page URL must be an absolute in-scope http(s) URL.')
        }
        if (target.username || target.password) {
          grant.audit('denied', target.origin)
          throw new BrokerDenied('Browser live page URL must not carry credentials.')
        }
        const pathAndQuery = `${target.pathname}${target.search}`
        validateVisitTarget({ origin: target.origin, pathAndQuery }, grant, hasDestructiveInput)
        witness.noteUrl(target)
        return target
      },
      screenFiles: files => {
        witness.noteFiles(files)
        return screenedInputFilePayloads(files, hasDestructiveInput)
      },
      intervene: kind => navLedger.recordIntervention(kind),
      // A captured request's replay strips the values this lease's persona custody holds (read at capture time).
      requestCustody: {
        kind: 'custodied',
        secrets: () => [...secrets, ...host.broker.getRegisteredSecrets(jarRunId)],
      },
      latch,
    }

    // Every page of the context (popups included) gets the passive observer the moment Playwright reports it.
    let rootOpened: Page | null = null
    const observers = new WeakMap<Page, PassiveDialogObserver>()
    const observe = (page: Page): PassiveDialogObserver => {
      let observer = observers.get(page)
      if (observer === undefined) {
        observer = attachPassiveDialogObserver(page, {
          nonces: req.dialogNonces,
          onNonceSeen: seen => recordDialogNonceSeen(storage, req.runId, seen),
          onListenerError: error => latch.record(error),
        })
        observers.set(page, observer)
      }
      return observer
    }
    leaseContext.on('page', page => {
      observe(page)
      if (rootOpened !== null && page !== rootOpened) void witness.bindWindow(page)
    })

    const wrap = (page: Page, root: boolean): ScopedLivePage => {
      const observer = observe(page)
      // Input on ANY window of the lease (root or popup) stamps the root document user-activated: a popup the root
      // opened can drive its opener (`opener.location = ...`), so a popup-driven navigation is never automatic.
      const g: LivePageGuards = { ...guards, activate: () => navLedger.stampUserActivation() }
      // A response the round committed carries its request's round exchange id (Tier-1 attribution).
      const attributed = (r: PlaywrightResponse): ScopedLiveResponse => {
        const scoped = liveResponse(r, g)
        const id = committedHops.get(r.request())
        if (id !== undefined) LIVE_RESPONSE_ROUND_EXCHANGE.set(scoped, id)
        return scoped
      }
      const respond = (r: Awaited<ReturnType<Page['goto']>>) => (r === null ? null : attributed(r))
      const scoped: ScopedLivePage = {
        ...livePageLocators(page, g, (loc, options) => loc.click(options)),
        ...livePageStandard(page, {
          guards: g,
          respond,
          onNavigate: () => (root ? witness.noteScriptNavigation() : undefined),
          onDialog: listener => observer.addListener(d => listener(witness.dialogOf(d))),
        }),
        goto: async (url, options) => {
          const target = g.screenUrl(url)
          navigation = { origin: target.origin, href: target.href }
          if (root) {
            // C-8: the host binding is installed before the page's first document (never by a script option).
            await witness.attach(rootPage)
            signal.throwIfAborted()
            witness.noteScriptNavigation()
          }
          return respond(
            await latch.run(() =>
              navFailure.run(target.href, () => page.goto(target.href, options)),
            ),
          )
        },
        reload: async options => {
          if (root) witness.noteScriptNavigation()
          return respond(
            await latch.run(() => navFailure.run(page.url(), () => page.reload(options))),
          )
        },
        url: () => scrub(page.url()),
        content: async () => scrub(await latch.run(() => page.content())),
        waitForURL: (matcher, options) =>
          latch.run(() =>
            page.waitForURL(
              typeof matcher === 'function' ? (u: URL) => matcher(new URL(scrub(u.href))) : matcher,
              options,
            ),
          ),
        waitForLoadState: (state, options) =>
          latch.run(() => page.waitForLoadState(state, options)),
        waitForResponse: async (matcher, options) => {
          const native =
            typeof matcher === 'function'
              ? (r: Parameters<typeof liveResponse>[0]) => matcher(liveResponse(r, g))
              : matcher
          return attributed(await latch.run(() => waitForAppResponse(page, native, options)))
        },
        waitForRequest: (matcher, options) => liveWaitForRequest(page, matcher, options, g),
        waitForEvent: async (event, options) => {
          if (event === 'close') {
            if (!page.isClosed()) await latch.run(() => page.waitForEvent('close', options))
            return scoped
          }
          if (event !== 'popup')
            throw new TypeError(
              `live page waitForEvent supports 'popup' and 'close' only, got ${String(event)}`,
            )
          const popup = await latch.run(() => page.waitForEvent('popup', options))
          // Its binding answered before the script can drive the popup.
          await witness.bindWindow(popup)
          return wrap(popup, false)
        },
        keyboardPress: async key => {
          g.screenValue(key, 'keyboard.press')
          g.activate()
          await latch.run(() => page.keyboard.press(key))
        },
        route: async (url, handler) => {
          g.intervene('script_route_installed')
          witness.noteRoute()
          await page.route(url, route => runScriptRoute(route, handler, g))
        },
        isClosed: () => page.isClosed(),
        close: () => (root ? close() : page.close()),
      }
      return Object.freeze(scoped)
    }
    // The root page closes with the lease context (the teardown's context step): nothing extra to adopt.
    const rootPage = asLivePlaywrightPage(
      await acquireUnderSignal(signal, {
        acquire: () => leaseContext.newPage(),
        adopt: () => undefined,
        dispose: opened => opened.close(),
      }),
    )
    rootOpened = rootPage
    // Only the root page's main frame is the top-level document (never a popup's or an iframe's).
    bindRootDocumentPage(rootPage)
    // Before any `goto`: an unattached listener leaves every root attempt `unattested` (fail closed, reported).
    const cdp: CdpNavAttach = await navRequests
      .attach(leaseContext, rootPage)
      .catch((err: unknown): CdpNavAttach => ({
        kind: 'unavailable',
        reason: err instanceof Error ? err.message : String(err),
      }))
    signal.throwIfAborted()
    if (cdp.kind === 'unavailable')
      storage?.event(
        req.runId,
        LIVE_NAV_CDP_UNAVAILABLE,
        'Live page navigation-request custody unavailable.',
        {
          reason: cdp.reason,
        },
      )
    const cache = await disableHttpCache(leaseContext, rootPage).catch(
      (err: unknown) =>
        ({
          kind: 'unavailable',
          reason: err instanceof Error ? err.message : String(err),
        }) as const,
    )
    signal.throwIfAborted()
    if (cache.kind === 'unavailable')
      storage?.event(
        req.runId,
        LIVE_CACHE_DISABLE_UNAVAILABLE,
        'Live page HTTP cache not disabled.',
        {
          reason: cache.reason,
        },
      )
    if (round !== null) {
      const ctx = leaseContext
      let mirroring = Promise.resolve()
      // A round `kovo.http` hop rotated the shared round jar: the page observes the same non-HttpOnly cookies.
      unsubscribeRound = round.onJarRotated(origin => {
        if (!hopOrigins.has(origin)) return
        // The page's own jar (`jarScope`): a `kovo.diff` fork re-mirrors its fork, never the round jar it forked.
        const delta = host.broker.jarRotationDeltaForBrowser(
          { ...(req.persona !== null ? { persona: req.persona } : {}), ...jarScope },
          origin,
        )
        admitVisitSecrets(secrets, jarMirrorSecrets(delta))
        // One mirror at a time: a slower earlier delta never re-sets a cookie a later one cleared.
        mirroring = mirroring
          .then(() => mirrorJarDelta(ctx, delta, requireCanonicalOrigin(origin)))
          .catch((error: unknown) => latch.record(error))
      })
    }
    rootPage.on('framenavigated', frame => {
      if (frame !== rootPage.mainFrame()) return
      navLedger.noteRootFrameNavigated()
    })
    return { page: wrap(rootPage, true), navCustody: entry.custody, closed }
  } catch (error) {
    await close()
    // An aborted setup surfaces the caller's abort reason, never a racing teardown's "context closed" error.
    throw signal.aborted ? signal.reason : error
  }
}
