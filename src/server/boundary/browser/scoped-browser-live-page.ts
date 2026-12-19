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
import { AsyncLocalStorage } from 'node:async_hooks'
import { randomBytes } from 'node:crypto'
import { assertNever } from '../../../shared/run-status.ts'
import { asRawCallerHeaders } from '../../core/http/header-planes.ts'
import { grantAllowsLocalLab } from '../../core/config/index.ts'
import { redact, type NamedSecret } from '../../redact.ts'
import { personaSecrets } from '../custody/vault.ts'
import { BrokerDenied, type Grant } from '../transport/broker.ts'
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
  scopedContextOptions,
  type IsolatedBrowserHost,
} from './scoped-browser-isolated-visit.ts'
import {
  LiveFailureLatch,
  livePageLocators,
  liveResponse,
  runScriptRoute,
  type LivePageGuards,
} from './scoped-browser-live-locator.ts'
import type {
  LivePageRequest,
  LivePageSession,
  LiveRoundPendingHop,
  LiveRoundTap,
  ScopedLivePage,
  ScopedLiveResponse,
} from './scoped-browser-live-page-types.ts'
import { validateSafeSelector, wireTapDeps } from './scoped-browser-request-policy.ts'
import {
  assertBrowserTierEnabled,
  resolveVisitTimeoutMs,
  validateVisitTarget,
} from './scoped-browser-visit-validation.ts'
import { BrowserWirePlaceholderVault } from './scoped-browser-wire-vault.ts'
import { BrowserWsVisitLedger } from './scoped-browser-ws-tap.ts'
import type { PlaywrightContext } from './scoped-browser-types.ts'
import {
  installWireTap,
  type BrowserHopQuiesce,
  type BrowserQuiesceOf,
  type WireTapBrokerScope,
  type WireTapContext,
  type WireTapSite,
} from './wire-tap.ts'
import {
  browserForwardedHeaders,
  isStaticResourceType,
  tappedBodyOf,
} from './wire-tap-resource-types.ts'
import { admitVisitSecrets } from './wire-tap-page-response.ts'
import { alignSeedCookieDomain, toPlaywrightSeedCookie } from './session-seed.ts'
import { openCdpEventSession } from './subresource-initiator-tally.ts'
import { bindRootDocumentPage, isTopLevelDocumentExchange } from './wire-tap-document-load.ts'
import {
  deniesOrigin,
  isSubmitRequest,
  WireTapNavLedger,
  type RootNavAttempt,
} from './wire-tap-nav-ledger.ts'
import { openLiveEntryCustody, type LiveEntryCustody } from './scoped-browser-live-page-entry.ts'
import { CdpNavRequestListener, type CdpNavAttach } from './cdp-nav-request-listener.ts'
import { LiveExecAttestation } from './scoped-browser-live-attest.ts'
import { tearDownLivePage } from './scoped-browser-live-page-teardown.ts'
import { acquireUnderSignal } from './browser-resource-custody.ts'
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
 * The pre-send view of an operation-bearing hop (`null`: a passive static resource, or a body Chromium does not
 * expose losslessly, which the WireTap refuses before the broker). Headers are credential-less.
 */
function pendingRoundHopOf(
  request: PlaywrightRequest | undefined,
  persona: string | null,
): LiveRoundPendingHop | null {
  if (request === undefined || isStaticResourceType(request.resourceType())) return null
  const url = URL.parse(request.url())
  if (url === null) return null
  const method = request.method().toUpperCase()
  const raw = asRawCallerHeaders(request.headers())
  const body = tappedBodyOf(method, raw, request)
  if (body.kind === 'unavailable') return null
  const headers = browserForwardedHeaders(raw, {
    assetHydration: false,
    principal: 'credentialless',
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

/** A brokered root-document response Chromium commits as a new document (never a 3xx hop or a 204 / 205). */
function commitsDocument(status: number): boolean {
  return !(status >= 300 && status < 400) && status !== 204 && status !== 205
}

/** The WireTap's context view; its route runs behind the lease's sealed entry (a `navigate` lease passes through). */
function tapContextOf(context: BrowserContext, entry: LiveEntryCustody): WireTapContext {
  return {
    addInitScript: async script => {
      await context.addInitScript(script)
    },
    route: async (url, handler) => {
      await context.route(url, route =>
        hopRequestStore.run(route.request(), () => entry.route(route, handler)),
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
  page: unknown,
): Promise<
  { readonly kind: 'disabled' } | { readonly kind: 'unavailable'; readonly reason: string }
> {
  const session = await openCdpEventSession(context, page)
  if (session === null) return { kind: 'unavailable', reason: 'page_exposes_no_cdp_session' }
  await session.send('Network.enable')
  await session.send('Network.setCacheDisabled', { cacheDisabled: true })
  return { kind: 'disabled' }
}

/**
 * The broker jar key `(runId, assignmentId, session)` every hop of a live page rides. A `round` jar keys it under the
 * round's assignment (the one its `kovo.http` hops and `user.loginAs` mints ride), on any admission: a per-hop lease
 * presents no worker, so the scope must. A `lease` jar (its own session handle) carries none. A round page opened in a
 * `kovo.diff` `control` / `probe` phase (`round.jarFork()`, read in the opener's async context) rides the broker's fork
 * of the round jar: `sessionGroupRole` + `forkFromRound` (the round's session handle).
 */
export function liveJarScopeOf(
  runId: string | null,
  round: LiveRoundTap | null,
  session: string,
): WireTapBrokerScope {
  const scope = { runId: runId ?? undefined, session, ...roundJarAssignmentOf(round) }
  const fork = round === null ? null : round.jarFork()
  if (fork === null) return scope
  switch (fork.kind) {
    case 'round':
      return scope
    case 'fork':
      return { ...scope, sessionGroupRole: fork.sessionGroupRole, forkFromRound: session }
    default:
      return assertNever(fork, 'LiveRoundJarFork')
  }
}

/**
 * The broker assignment a round-jar page keys the round's jar under; a `lease` jar carries none. A round tap with no
 * known assignment fails closed: a page on a guessed key would ride a split jar while its exchanges commit into the
 * round ledger as if shared.
 */
function roundJarAssignmentOf(round: LiveRoundTap | null): { readonly assignmentId?: string } {
  if (round === null) return {}
  switch (round.assignment.kind) {
    case 'bound':
      return { assignmentId: round.assignment.assignmentId }
    case 'unavailable':
      throw new BrokerDenied(`live_page_round_jar_unbound: ${round.assignment.reason}`)
    default:
      return assertNever(round.assignment, 'LiveRoundJarAssignment')
  }
}

/**
 * Open one live persona page lease. Before the first `goto` no navigation is admitted (the WireTap has no site and
 * aborts every request); each `goto` target must be an in-grant http(s) URL passing the visit's destructive screen.
 */
export async function openIsolatedLivePage(
  host: IsolatedBrowserHost,
  req: LivePageRequest,
  grant: Grant,
  signal: AbortSignal,
): Promise<LivePageSession> {
  const tier = assertBrowserTierEnabled(grant)
  signal.throwIfAborted()
  // A `lease` jar: a per-lease broker session handle (`[a-z0-9_-]{1,32}`), cloned from the persona baseline on first
  // use and never shared with a sibling arm. A `round` jar: the round's own session handle (the round releases it).
  const round = req.jar.jar === 'round' ? req.jar.tap : null
  const jarSession = round !== null ? round.scopeRef : `lp_${randomBytes(12).toString('hex')}`
  // Every page hop, the jar mirror and the rotation re-mirror ride this one key (fails closed on an unbound round jar).
  const jarScope = liveJarScopeOf(req.runId, round, jarSession)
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
  const wsTap = new BrowserWsVisitLedger(observation =>
    storage?.event(req.runId, 'browser.ws.frames_observed', 'Browser WebSocket frames observed.', {
      ...observation,
      url: redact(observation.url, secrets),
    }),
  )
  const wireVault = new BrowserWirePlaceholderVault()
  const scrub = (text: string): string => req.scrub(redact(text, secrets))
  // C-8 live execution witness + script-surface taint ledger, armed with the round's latest `browserExecNonce`.
  const witness = new LiveExecAttestation({
    nonces: req.dialogNonces,
    helpers: host.helpers,
    scrub,
    signal,
    sealDeadlineMs: LIVE_PAGE_SEAL_DEADLINE_MS,
  })
  const navRequests = new CdpNavRequestListener()
  const navLedger = new WireTapNavLedger(
    (attempt: RootNavAttempt) => {
      const { denied } = attempt
      storage?.event(
        req.runId,
        LIVE_NAV_ROOT_ATTEMPT_RECORDED,
        'Live page root navigation attempt recorded.',
        {
          url: scrub(denied.url),
          origin: scrub(denied.origin),
          userinfo: denied.userinfo,
          frame: denied.navigation.kind,
          reason: denied.reason,
          documentSeq: attempt.documentSeq,
          activation: attempt.activation,
          hostInterventionsBeforeNav: attempt.hostInterventionsBeforeNav,
          interventionsByKind: attempt.interventionsByKind,
          navAtSeq: attempt.navAtSeq,
          requested: attempt.requested,
        },
      )
    },
    url => navRequests.requestedOf(url),
  )
  // A round-bound hop's send tick, keyed by the hop's own admission object (one fresh object per hop).
  const sentTicks = new WeakMap<BrowserHopQuiesce, number>()
  // The origins this page's hops reached (a round-jar rotation re-mirrors only those).
  const hopOrigins = new Set<string>()
  const quiesceOf: BrowserQuiesceOf = async origin => {
    // A surfaced popup is armed before any later hop of the lease (its own navigations included) reaches the target.
    await witness.windowsArmed()
    const admitted: BrowserHopQuiesce = { ...(await req.quiesceOf(origin)) }
    hopOrigins.add(origin)
    if (round !== null) {
      // Hook 1: the round's pre-probe arms land strictly before this hop's send tick.
      const pending = pendingRoundHopOf(hopRequestStore.getStore(), req.persona)
      if (pending !== null) await inOpener(() => round.beforeSend(pending))
      sentTicks.set(admitted, round.tick())
    }
    return admitted
  }
  const entry = openLiveEntryCustody(
    jarSession,
    req.entry,
    () => navLedger.noteRootDocumentResponse(),
    () => navLedger.submitResponses(),
  )
  const jarRunId = host.broker.resolveJarKey(jarScope, grant).runId
  const lifetime = new AbortController()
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
        abortLifetime: () => lifetime.abort(new DOMException('live page closed', 'AbortError')),
        flushState: () => {
          wireVault.clear()
          wsTap.flush()
        },
        closeContext: async () => {
          await context?.close()
        },
        closeProxy: async () => {
          await proxy?.close()
        },
        // After the context is gone, so no in-flight hop can re-mint the arm's jar (a round jar is the round's).
        releaseJar: () => {
          if (round === null) host.broker.releaseRoundSessionJar(jarRunId, jarSession)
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
          tier,
          allowLocalLab,
          assetScope,
          wireVault,
          getBlockedOrigins: () => blockedOrigins,
        }),
      adopt: opened => {
        proxy = opened
      },
      dispose: opened => opened.close(),
    })
    // A launch / context failure lands in this `try`: `close()` releases the proxy, vault and arm jar.
    const hardened = await acquireUnderSignal(signal, {
      acquire: () =>
        host.newContext(scopedContextOptions(leaseProxy.proxyConfig, 'Kovo/3 scoped live page')),
      adopt: opened => {
        context = opened
      },
      dispose: opened => opened.close(),
    })
    const leaseContext = asLivePlaywrightContext(hardened)
    await installIsolatedContextGuards(hardened, {
      grant,
      allowLocalLab,
      assetScope: () => assetScope,
      wsTap,
    })
    signal.throwIfAborted()
    let navigation: LiveNavigation | null = null
    const site = (nav: LiveNavigation): WireTapSite => ({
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
      requestGuard: req.requestGuard,
      secrets,
      timeoutMs: resolveVisitTimeoutMs({}),
      signal: lifetime.signal,
      xhrBodyBudget: { chars: 0 },
      readOnlyPrivileged: tier <= 1 ? { primaryHref: nav.href } : null,
      onDenied: denied => {
        if (deniesOrigin(denied)) blockedOrigins.add(denied.origin)
        entry.recordAttempt(navLedger.recordDenied(denied))
      },
      onRecord: (record, event) => {
        const exchange = event.exchange
        if (event.assetHydration) return
        if (exchange === null) {
          // An admitted operation-bearing round hop the broker never answered may still have reached the wire.
          if (
            round !== null &&
            event.hop.admission !== null &&
            !isStaticResourceType(record.resourceType)
          )
            inOpener(() => round.onUnrecorded())
          return
        }
        const exchangeRef = req.onExchange?.(exchange) ?? null
        // Round ledger: operation-bearing hops only, stamped on the round's clock before Chromium is fulfilled.
        const sentOrder =
          event.hop.admission === null ? undefined : sentTicks.get(event.hop.admission)
        if (
          round !== null &&
          !isStaticResourceType(record.resourceType) &&
          sentOrder !== undefined
        ) {
          const { method, resourceType, headers, body } = event.hop
          const request = { method, resourceType, headers, body }
          const chromium = hopRequestStore.getStore()
          const from = chromium?.redirectedFrom() ?? null
          const hop = {
            url: event.url,
            request,
            exchange,
            exchangeRef,
            sentOrder,
            doneOrder: round.tick(),
            redirectedFrom: from === null ? null : (committedHops.get(from) ?? null),
          }
          const committed = inOpener(() => round.commit(hop))
          if (committed !== null && chromium !== undefined) committedHops.set(chromium, committed)
        }
        if (isTopLevelDocumentExchange(exchange) && commitsDocument(exchange.status)) {
          witness.noteRootDocument(event.url.href, exchange.status)
          navLedger.noteRootDocumentResponse()
          entry.noteBrokeredEntry(exchangeRef, exchange)
        }
        // Recorded before the WireTap fulfills it: the page can only act on it at a later lease tick.
        if (isSubmitRequest(record.method, record.resourceType))
          navLedger.recordSubmitResponse(
            {
              method: record.method.toUpperCase(),
              origin: event.url.origin,
              path: event.url.pathname,
            },
            exchange.status,
          )
      },
    })
    await installWireTap(tapContextOf(leaseContext, entry), wireTapDeps, () => {
      if (navigation !== null) return site(navigation)
      navLedger.recordIntervention('no_site')
      return null
    })
    signal.throwIfAborted()

    const latch = new LiveFailureLatch()
    const scopeOrigin = (): string => navigation?.origin ?? 'about:blank'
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
      latch,
    }

    // Every page of the context (popups included) gets the passive observer the moment Chromium creates it, and every
    // page other than the root the lease's C-8 binding (the root is armed explicitly before its first `goto`).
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
      if (rootOpened !== null && page !== rootOpened) void witness.armWindow(page)
    })

    const wrap = (page: Page, root: boolean): ScopedLivePage => {
      const observer = observe(page)
      // Raw user activation is per document of the ROOT page; a popup's input never activates the root document.
      const g: LivePageGuards = {
        ...guards,
        activate: root ? () => navLedger.stampUserActivation() : () => undefined,
      }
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
        goto: async (url, options) => {
          const target = g.screenUrl(url)
          navigation = { origin: target.origin, href: target.href }
          if (root) witness.noteScriptNavigation()
          return respond(await latch.run(() => page.goto(target.href, options)))
        },
        reload: async options => {
          if (root) witness.noteScriptNavigation()
          return respond(await latch.run(() => page.reload(options)))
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
          return attributed(await latch.run(() => page.waitForResponse(native, options)))
        },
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
          // Armed (memoized with the context's `page` event) before the script can drive the popup.
          await witness.armWindow(popup)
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
        on: (event, listener) => {
          if (event !== 'dialog')
            throw new TypeError(`live page on() supports 'dialog' only, got ${String(event)}`)
          observer.addListener(dialog => listener(witness.dialogOf(dialog)))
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
    // C-8: the host binding is installed before the first `goto` (never by a script option).
    await witness.attach(rootPage)
    signal.throwIfAborted()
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
      // A round `kovo.http` hop rotated the shared round jar: the page observes the same non-HttpOnly cookies.
      unsubscribeRound = round.onJarRotated(origin => {
        if (!hopOrigins.has(origin)) return
        // The page's own jar (`jarScope`): a `kovo.diff` fork re-mirrors its fork, never the round jar it forked.
        const cookies = host.broker.sessionCookiesForBrowser(
          { ...(req.persona !== null ? { persona: req.persona } : {}), ...jarScope },
          origin,
        )
        admitVisitSecrets(
          secrets,
          cookies
            .filter(c => c.value.length >= 6)
            .map(c => ({ value: c.value, placeholder: `[redacted:cookie:${c.name}]` })),
        )
        const seeded = cookies.flatMap(
          c =>
            toPlaywrightSeedCookie(
              { ...alignSeedCookieDomain(c, origin), httpOnly: false },
              origin,
            ) ?? [],
        )
        if (seeded.length > 0) ctx.addCookies(seeded).catch((error: unknown) => latch.record(error))
      })
    }
    rootPage.on('framenavigated', frame => {
      if (frame !== rootPage.mainFrame()) return
      navLedger.noteRootFrameNavigated()
      witness.noteCommitted(frame.url())
    })
    witness.register(entry.custody)
    return { page: wrap(rootPage, true), navCustody: entry.custody, closed }
  } catch (error) {
    await close()
    // An aborted setup surfaces the caller's abort reason, never a racing teardown's "context closed" error.
    throw signal.aborted ? signal.reason : error
  }
}
