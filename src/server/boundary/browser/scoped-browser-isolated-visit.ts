/**
 * One-shot isolated {@link ScopedBrowser.visitPage} (split from `scoped-browser.ts`): a brand-new hardened context on
 * the run's warm pooled Chromium behind a per-visit loopback proxy, 100% WireTap/RequestBroker-routed, torn down on completion or abort. The
 * facade-owned pinned helpers (destructive-payload screen, secret collection, C-8 attestation) and the
 * loopback-proxy factory reach this module through {@link IsolatedBrowserHost}.
 */
import {
  bindRecordedExchangeId,
  bindRootDocumentPage,
  pageSeedOf,
  scopedContextOptions,
  seededContextOptions,
} from './browser-session-hydration.ts'
import { randomInt } from 'node:crypto'
import { BrokerDenied } from '../transport/broker.ts'
import { normalizeRunKey } from '../transport/broker-types.ts'
import type { BrokerExchangeResult, Grant, RequestBroker } from '../transport/broker.ts'
import type { SecondOrderStore } from '../transport/canary-broker-types.ts'
import type { EgressLoopbackProxy } from '../egress/gateway.ts'
import { CANONICAL_LOGIN, type LoginUniverse } from '../../broker-session-isolation.ts'
import { grantAllowsLocalLab } from '../../core/config/index.ts'
import { redact } from '../../redact.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { NamedSecret } from '../../redact.ts'
import type { RuntimeBrowserBindingAttachment } from '../../core/ports/kovo-scan-runtime.ts'
import {
  attachHydrationCspProbe,
  awaitHydrationQuiesceAndCsp,
  withDeniedInitiators,
} from './scoped-browser-hydration-csp.ts'
import { HOP_LEASE_ONLY, installWireTap, isXhrRecord } from './wire-tap.ts'
import { answeredExchangeOf } from './wire-tap-delivery.ts'
import { deniesOrigin } from './wire-tap-nav-ledger.ts'
import { pageResponseOf } from './wire-tap-page-response.ts'
import type { WireTapContext } from './wire-tap.ts'
import { bindLabVendorSession, scanFirebaseBrowser } from './wire-tap-lab-vendor.ts'
import type { LabVendorCustody } from './lab-vendor-relay.ts'
import type { BrowserRequestGuard } from './wire-tap-request-guard.ts'
import { LabVendorSession } from '../egress/lab-vendor-route.ts'
import {
  buildDomSinkHookScript,
  installScopedBrowserEgressGuards,
  postMessageInstrumentationScript,
} from './scoped-browser-launch-guards.ts'
import {
  browserWsPrincipalOf,
  BrowserWsVisitLedger,
  type BrowserWsFrameTap,
} from './scoped-browser-ws-tap.ts'
import { WsConnectPermits } from './ws-connect-permits.ts'
import { acquireUnderSignal, disposeBounded } from './browser-resource-custody.ts'
import {
  behindSubresourceGate,
  gatedSiteOf,
  PassiveSubresourceGate,
  type SubresourceGatePolicy,
  type SubresourcePinStore,
} from './passive-subresource-gate.ts'
import { watchPopupTargets, type PopupTargetWatch } from './popup-target-watch.ts'
import type { HardenedBrowserContextOptions } from './launch.ts'
import { attachPassiveDialogObserver, DIALOG_NONCE_SEEN_EVENT } from './scoped-browser-attestor.ts'
import type { DialogNonceSeen } from './scoped-browser-attestor.ts'
import {
  forkConfinedGrant,
  PassiveSubresourceLedger,
  validateSafeSelector,
  wireTapDeps,
} from './scoped-browser-request-policy.ts'
import { runInteractiveActions } from './scoped-browser-interactive.ts'
import { routeEveryHop } from './wire-tap-native-hops.ts'
import { assembleProbeVisitResult, captureProbeSnapshot } from './scoped-browser-probe-snapshot.ts'
import type { VerifiedTraceSinkBuilder } from './scoped-browser-probe-snapshot.ts'
import {
  assertBrowserTierEnabled,
  boundedVisitActions,
  resolveVisitTimeoutMs,
  validateSameSiteFetch,
  validateVisitActions,
  validateVisitTarget,
} from './scoped-browser-visit-validation.ts'
import type { DestructiveInputCheck } from './scoped-browser-visit-validation.ts'
import type {
  AssetOriginScope,
  BrowserHydrationReport,
  BrowserVisitFacts,
  BrowserVisitRequest,
  BrowserVisitResult,
  BrowserXhrRecord,
  HostExecutionAttestor,
  PlaywrightContext,
  PlaywrightPage,
  ScopedBrowserOptions,
} from './scoped-browser-types.ts'

/**
 * Short-binding alphabet: head `[a-z$]` (never `_`, so legacy `_x` / UMD underscore globals are out of range), tail
 * `[a-z0-9]`.
 */
const SHORT_BINDING_HEAD = 'abcdefghijklmnopqrstuvwxyz$'
const SHORT_BINDING_TAIL = 'abcdefghijklmnopqrstuvwxyz0123456789'

/** Mint a random 2-char `[a-z$][a-z0-9]` C-8 alias binding name (host CSPRNG, unbiased). */
export function mintShortExecutionBindingName(): string {
  return (
    SHORT_BINDING_HEAD[randomInt(SHORT_BINDING_HEAD.length)]! +
    SHORT_BINDING_TAIL[randomInt(SHORT_BINDING_TAIL.length)]!
  )
}

/**
 * Host-minted short C-8 alias of `KOVO_EXECUTION_ATTESTATION_BINDING` for length-limited sinks: one random name
 * per host process, shared by the isolated visit (which registers it) and the prove settlement (which names it). It
 * accepts only an exact 1-element ES6 tagged template (`xy\`<nonce>\``) and feeds the SAME nonce-gated attestor.
 */
export const KOVO_SHORT_EXECUTION_ATTESTATION_BINDING = mintShortExecutionBindingName()

/** Per-visit loopback proxy policy inputs (`ScopedBrowser.createVisitLoopbackProxy`). */
export interface VisitLoopbackProxyParams {
  grant: Grant
  /** Which copy of the target the visit reaches: the live one, or ONE lab fork (never both). */
  universe: LoginUniverse
  tier: number
  allowLocalLab: boolean
  assetScope?: AssetOriginScope | undefined
  getBlockedOrigins: () => Set<string>
  /** The context's vendor custody, served by the proxy's lab vendor relay (`lab-vendor-relay.ts`). */
  labVendor: LabVendorCustody
  /** The visit's own signal: aborted, nothing more of it goes to a faked vendor host. */
  signal: AbortSignal
  /** The visit's own request guard: the proxy asks it about every request it forwards (redirect hops). */
  requestGuard: BrowserRequestGuard
  /** The visit's own `wss:` permits: its frame relay takes them and its proxy redeems them. */
  wsPermits: WsConnectPermits
}

/** {@link HostExecutionAttestor} plus the short alias binding. */
export interface ShortAliasHostExecutionAttestor extends HostExecutionAttestor {
  /** The registered short alias, `null` when the attestor was created without one. */
  readonly shortBindingName: string | null
}

/** Helpers that stay physically in the `scoped-browser.ts` facade (path-pinned) and are handed to the sub-modules. */
export interface ScopedBrowserVisitHelpers {
  hasDestructiveInput: DestructiveInputCheck
  collectSecrets(req: BrowserVisitRequest, grant: Grant): NamedSecret[]
  createHostExecutionAttestor(options: {
    nonce?: string | undefined
    expectedOrigin?: string | null
    shortBindingName?: string | undefined
  }): ShortAliasHostExecutionAttestor
  buildVerifiedTraceSinks: VerifiedTraceSinkBuilder
  /** `KOVO_EXECUTION_ATTESTATION_BINDING`: the host `exposeBinding` name for C-8 attestation callbacks. */
  readonly executionAttestationBinding: string
}

/** The `ScopedBrowser` capabilities an isolated visit / session needs. */
export interface IsolatedBrowserHost {
  readonly broker: RequestBroker
  readonly options: ScopedBrowserOptions
  readonly helpers: ScopedBrowserVisitHelpers
  assetScopeFor(req: Pick<BrowserVisitRequest, 'assetOrigins'>): AssetOriginScope | undefined
  createVisitLoopbackProxy(params: VisitLoopbackProxyParams): Promise<EgressLoopbackProxy>
  /** A brand-new hardened, isolated context on the run's warm pooled Chromium (`PooledChromium`); caller closes it. */
  newContext(options: HardenedBrowserContextOptions): Promise<PlaywrightContext>
  /** The instance's run-scoped passive subresource pins (evicted by `ScopedBrowser.releaseRun`). */
  readonly subresourcePins: SubresourcePinStore
}

/** postMessage instrumentation plus the canonical WebRTC / scoped WebSocket egress guards for an isolated context. */
export async function installIsolatedContextGuards(
  context: PlaywrightContext,
  opts: {
    grant: Grant
    allowLocalLab: boolean
    assetScope: () => AssetOriginScope | undefined
    requestGuard: BrowserRequestGuard
    /** Host tap every admitted page socket is relayed through (`browser_observed` frames). */
    wsTap: BrowserWsFrameTap
    wsPermits: WsConnectPermits
  },
): Promise<void> {
  const { grant, allowLocalLab, requestGuard } = opts
  await context.addInitScript(postMessageInstrumentationScript)
  await installScopedBrowserEgressGuards(
    context,
    () => ({ grant, allowLocalLab, assetScope: opts.assetScope(), requestGuard }),
    { tap: opts.wsTap, permits: opts.wsPermits },
  )
}

/** Log one passive `dialog_nonce_seen` diagnostic on the run event log (telemetry only; never C-8 evidence). */
export function recordDialogNonceSeen(
  storage: Pick<SecondOrderStore, 'event'> | undefined,
  runId: string | null,
  seen: DialogNonceSeen,
): void {
  storage?.event(
    runId,
    DIALOG_NONCE_SEEN_EVENT,
    'Browser dialog carried a watched nonce (diagnostic only).',
    {
      ...seen,
    },
  )
}

/** A dialog the host could not settle (page already closing): surfaced, never swallowed. */
export function reportDialogSettleFailure(error: unknown): void {
  console.warn(
    `browser dialog settle failed: ${error instanceof Error ? error.message : String(error)}`,
  )
}

/** Capture page console errors/warnings and uncaught page errors (bounded, redacted). */
export function captureConsoleMessages(
  page: PlaywrightPage,
  messages: () => Array<{ type: 'error' | 'warning'; text: string }>,
  secrets: () => NamedSecret[],
): void {
  page.on('console', msg => {
    const type = msg.type()
    if ((type === 'error' || type === 'warning') && messages().length < 50) {
      messages().push({
        type,
        text: redact(msg.text(), secrets()).slice(0, 500),
      })
    }
  })
  page.on('pageerror', err => {
    if (messages().length < 50) {
      messages().push({
        type: 'error',
        text: redact(err.message || String(err), secrets()).slice(0, 500),
      })
    }
  })
}

/** Validate a one-shot visit before any browser context opens; returns the normalized target. */
function validateIsolatedVisit(host: IsolatedBrowserHost, req: BrowserVisitRequest, grant: Grant) {
  const { hasDestructiveInput } = host.helpers
  const tier = assertBrowserTierEnabled(grant)
  const { initialOrigin, targetUrl } = validateVisitTarget(req, grant, hasDestructiveInput)
  if (req.selector !== undefined) validateSafeSelector(req.selector, initialOrigin, grant)
  if (
    req.postMessagePayload !== undefined &&
    hasDestructiveInput(JSON.stringify(req.postMessagePayload))
  ) {
    grant.audit('denied', initialOrigin)
    throw new BrokerDenied('Browser postMessage payload blocked by destructive-payload denylist.')
  }

  const actions = boundedVisitActions(req.actions)
  validateVisitActions(actions, initialOrigin, grant, hasDestructiveInput)

  const validatedFetch = req.sameSiteFetch
    ? validateSameSiteFetch(req.sameSiteFetch, grant, hasDestructiveInput)
    : null
  return { tier, initialOrigin, targetUrl, actions, validatedFetch }
}

/** A popup whose binding install was rejected attests nothing: reported, never silent. */
function warnUnarmedPopup(receipt: RuntimeBrowserBindingAttachment): void {
  if (receipt.kind === 'failed') console.warn(`C-8 popup never armed: ${receipt.detail}`)
}

/** The closed visit outcome of `facts`: the visit's hydration quiescence kind is its outcome `kind`. */
function visitOutcomeOf(
  facts: BrowserVisitFacts,
  hydration: BrowserHydrationReport,
): BrowserVisitResult {
  const { quiescence, csp } = hydration
  switch (quiescence.kind) {
    case 'quiesced':
      return { ...facts, kind: quiescence.kind, hydration: { quiescence, csp } }
    case 'dom_idle_network_unobserved':
      return { ...facts, kind: quiescence.kind, hydration: { quiescence, csp } }
    case 'budget_exhausted':
      return { ...facts, kind: quiescence.kind, hydration: { quiescence, csp } }
    case 'unreadable':
      return { ...facts, kind: quiescence.kind, hydration: { quiescence, csp } }
    default:
      return assertNever(quiescence, 'BrowserHydrationQuiescence')
  }
}

export async function runIsolatedVisit(
  host: IsolatedBrowserHost,
  req: BrowserVisitRequest,
  visitGrant: Grant,
  signal: AbortSignal,
): Promise<BrowserVisitResult> {
  const { forkDial } = req
  const universe: LoginUniverse = forkDial ? { kind: 'fork', dial: forkDial } : CANONICAL_LOGIN
  const grant = forkDial ? forkConfinedGrant(visitGrant, forkDial) : visitGrant
  const { tier, initialOrigin, targetUrl, actions, validatedFetch } = validateIsolatedVisit(
    host,
    req,
    grant,
  )

  const started = Date.now()
  const timeoutMs = resolveVisitTimeoutMs(req)
  const deadline = AbortSignal.any([signal, AbortSignal.timeout(timeoutMs)])
  deadline.throwIfAborted()

  // The visit's redaction collector: the wire tap folds every page-served exchange's broker redaction set into it
  // (jar secrets retired or only transient mid-visit included), so DOM egress below covers what Chromium received.
  const secrets = [
    ...host.helpers.collectSecrets(req, grant),
    ...host.broker.getRegisteredSecrets(),
  ]
  const allowLocalLab = grantAllowsLocalLab(grant)
  const secondOrderStorage = host.options.storage ?? grant.storage ?? host.broker.getStorage()
  const exchanges: BrokerExchangeResult[] = []
  const exchangeIds: string[] = []
  const xhrRequests: BrowserXhrRecord[] = []
  const allRequests: BrowserXhrRecord[] = []
  const xhrBodyBudget = { chars: 0 }
  const frameBudget = { chars: 0 }
  const blockedOrigins = new Set<string>()
  const consoleMessages: Array<{ type: 'error' | 'warning'; text: string }> = []
  const xhrWaiters: Array<(rec: BrowserXhrRecord) => void> = []
  const wsPermits = new WsConnectPermits()
  // Host WS tap: one secret-free `browser_observed` observation (frame digests, close) per page socket on the run log.
  const wsTap = new BrowserWsVisitLedger(
    observation =>
      secondOrderStorage?.event(
        req.runId ?? null,
        'browser.ws.frames_observed',
        'Browser WebSocket frames observed.',
        {
          ...observation,
          url: redact(observation.url, secrets),
        },
      ),
    browserWsPrincipalOf(normalizeRunKey(req.runId ?? grant.scopePolicy?.runId), req.persona),
  )

  const { session, sessionGroupRole, runId, assignmentId } = req
  const seed = pageSeedOf(host.broker, grant, {
    ...{ persona: req.persona, requestGuard: req.requestGuard },
    scope: { session, sessionGroupRole, runId, assignmentId, forkDial },
  })
  // One vendor session per context: its routed vendor requests and the relay's unrouted ones share the vendor cookies.
  const labVendor: LabVendorCustody = {
    session: new LabVendorSession(
      scanFirebaseBrowser({
        visit: {
          ...{ broker: host.broker, grant, persona: req.persona, runId, assignmentId, secrets },
          ...{ requestGuard: req.requestGuard, quiesceOf: req.quiesceOf ?? HOP_LEASE_ONLY },
          onLeaving: () => undefined,
        },
        onHeldBack: reason => subresources.recordHeldBack(reason),
      }),
    ),
    secrets: () => secrets.map(s => s.value),
  }
  const onDenied = (origin: string) => {
    blockedOrigins.add(origin)
    subresources.recordDenied(origin)
  }
  const subresources = new PassiveSubresourceLedger()
  // Only an attestation-armed (C-8) visit runs the page's third-party code; an unarmed one keeps every unscoped origin
  // refused by the WireTap.
  const armed = req.attestationNonce !== undefined
  const subresourceGate: SubresourceGatePolicy = armed
    ? {
        kind: 'document_referenced',
        gate: new PassiveSubresourceGate({
          ...{ grant, allowLocalLab, ledger: subresources },
          assetScope: () => host.assetScopeFor(req),
          pins: host.subresourcePins.valueFor(grant, req.runId),
          refuse: url => {
            const { origin } = new URL(url)
            grant.audit('denied', origin)
            onDenied(origin)
          },
        }),
      }
    : { kind: 'strict_scope_only', reason: 'unarmed_visit' }
  const attestor = host.helpers.createHostExecutionAttestor({
    nonce: req.attestationNonce,
    expectedOrigin: initialOrigin,
    shortBindingName: KOVO_SHORT_EXECUTION_ATTESTATION_BINDING,
  })
  // Register-close-before-await (`browser-resource-custody.ts`): the teardown is attached before the first acquisition
  // and keys on the resources that exist; one that arrives after an abort is disposed by `acquireUnderSignal` itself.
  let ownedProxy: EgressLoopbackProxy | null = null
  let ownedContext: PlaywrightContext | null = null
  let ownedPage: PlaywrightPage | null = null
  let popups: PopupTargetWatch | null = null
  let teardown: Promise<void> | null = null
  const forceClose = (): Promise<void> =>
    (teardown ??= (async () => {
      const [openPage, openContext, openProxy] = [ownedPage, ownedContext, ownedProxy]
      await popups?.close()
      if (openPage) await disposeBounded('isolated visit page', () => openPage.close())
      if (openContext) await disposeBounded('isolated visit context', () => openContext.close())
      if (openProxy) await disposeBounded('isolated visit loopback proxy', () => openProxy.close())
    })())

  const onAbort = (): void => void forceClose()
  deadline.addEventListener('abort', onAbort, { once: true })

  try {
    const loopbackProxy = await acquireUnderSignal(deadline, {
      acquire: () =>
        host.createVisitLoopbackProxy({
          grant,
          universe,
          tier,
          allowLocalLab,
          assetScope: host.assetScopeFor(req),
          getBlockedOrigins: () => blockedOrigins,
          ...{ labVendor, signal: deadline },
          requestGuard: req.requestGuard,
          wsPermits,
        }),
      adopt: proxy => {
        ownedProxy = proxy
      },
      dispose: proxy => proxy.close(),
    })
    // A launch / context failure lands in this `try`: `forceClose` releases the proxy.
    const context = await acquireUnderSignal(deadline, {
      acquire: () =>
        host.newContext(
          seededContextOptions(
            scopedContextOptions(loopbackProxy.proxyConfig, 'Kovo/3 scoped headless inspector'),
            seed,
          ),
        ),
      adopt: opened => {
        ownedContext = opened
      },
      dispose: opened => opened.close(),
    })
    await installIsolatedContextGuards(context, {
      grant,
      allowLocalLab,
      assetScope: () => host.assetScopeFor(req),
      requestGuard: req.requestGuard,
      wsTap,
      wsPermits,
    })

    if (seed.initScript !== null) await context.addInitScript(seed.initScript)

    const shouldInstallSinkHook = Boolean(
      req.enableSinkHook ||
      req.checkKind === 'dom_xss' ||
      actions.some(a => a.type === 'dom_xss_sink_hook'),
    )
    if (shouldInstallSinkHook) {
      await context.addInitScript(buildDomSinkHookScript(req.canaryToken ?? null))
    }

    // 100% network interception: every document, script, stylesheet, iframe, XHR, fetch, image, and redirect
    // is routed strictly through RequestBroker or aborted with blockedbyclient. Zero direct network egress!
    // A gate-admitted subresource hop resolves a passive asset site (`gatedSiteOf`).
    // Playwright contexts carry `clearCookies` (jar-deleted cookie mirror) beyond the narrow `PlaywrightContext` type.
    const { addCookies, clearCookies } = context as PlaywrightContext &
      Pick<WireTapContext, 'clearCookies'>
    const tapContext: WireTapContext = {
      route: (url, handler) =>
        routeEveryHop(
          context,
          url,
          behindSubresourceGate(subresourceGate, handler),
          wsPermits.markers,
          () => initialOrigin,
        ),
      ...(addCookies ? { addCookies: addCookies.bind(context) } : {}),
      ...(clearCookies ? { clearCookies: clearCookies.bind(context) } : {}),
    }
    await wsPermits.markers.mark(tapContext, grant)
    const admitHop = req.quiesceOf ?? HOP_LEASE_ONLY
    bindLabVendorSession(tapContext, labVendor.session)
    await installWireTap(tapContext, wireTapDeps, () => {
      return gatedSiteOf(subresourceGate, {
        broker: host.broker,
        grant,
        tier,
        allowLocalLab,
        assetScope: host.assetScopeFor(req),
        pageOrigin: initialOrigin,
        persona: req.persona,
        validatedFetch,
        brokerScope: {
          session: req.session,
          sessionGroupRole: req.sessionGroupRole,
          csrfBind: req.csrfBind,
          runId: req.runId,
          assignmentId: req.assignmentId,
          traceId: req.traceId,
          forkDial,
        },
        // A popup's first request reaches the target only once the popup carries the visit's binding.
        quiesceOf: async origin => {
          await popups?.instrumented()
          return await admitHop(origin)
        },
        // A visit takes part in no round: nothing is to be done between a hop's preflight and its send.
        beforeWireSend: () => Promise.resolve(),
        requestGuard: req.requestGuard,
        secrets,
        timeoutMs: Math.max(2_000, timeoutMs - (Date.now() - started)),
        signal: deadline,
        xhrBodyBudget,
        readOnlyPrivileged:
          tier <= 1 && req.readOnlyMode !== false ? { primaryHref: targetUrl.href } : null,
        // Structural frame capture (e.g. per-visit scratch HAR): one shared per-visit body budget.
        ...(req.onCapturedFrame ? { onCapturedFrame: req.onCapturedFrame, frameBudget } : {}),
        // In-scope script chunks (lazy / dynamically imported ones included) for the run-shared bundle archive.
        ...(req.onJsChunk ? { onJsChunk: req.onJsChunk } : {}),
        onDenied: denied => {
          if (deniesOrigin(denied)) onDenied(denied.origin)
        },
        onRecord: (rec, ev, raw) => {
          // The answer to a write that outlived the visit: a fact of the run, not of the visit's result.
          const exchange = answeredExchangeOf(ev)
          if (exchange && ev.hop.admission === null) {
            req.onExchange?.(exchange, raw)
            return
          }
          // Recorded before the document is fulfilled: its references are known before Chromium requests them. They
          // are parsed from the bytes Chromium executes (the redacted projection rewrites `<script src>` URLs).
          if (
            rec.resourceType === 'document' &&
            exchange &&
            !ev.assetHydration &&
            exchange.status >= 200 &&
            exchange.status < 300
          ) {
            const executed = pageResponseOf(exchange, raw).body
            subresources.observeDocument(ev.url.href, String(executed))
          }
          if (exchange && !ev.assetHydration) {
            exchanges.push(exchange)
            const recordedId = req.onExchange?.(exchange, raw)
            if (typeof recordedId === 'string' && recordedId) {
              exchangeIds.push(recordedId)
              // The visit's `documentLoad` hops cite the sealed id of the exchange that served them.
              bindRecordedExchangeId(exchange, recordedId)
            }
          }
          if (allRequests.length < 150) allRequests.push(rec)
          if ((!exchange || !ev.assetHydration) && isXhrRecord(rec)) {
            xhrRequests.push(rec)
            for (const notify of xhrWaiters) notify(rec)
          }
        },
      })
    })

    const page = await acquireUnderSignal(deadline, {
      acquire: () => context.newPage(),
      adopt: opened => {
        ownedPage = opened
      },
      dispose: opened => opened.close(),
    })
    // Only this page's main frame is the visit's top-level document (never a popup's or an iframe's).
    bindRootDocumentPage(page)
    // Before navigation: requests in flight and their initiators + node-bound CSP issues (armed visits only).
    const hydrationProbe = await attachHydrationCspProbe(
      context,
      page,
      req.attestationNonce ?? null,
      labVendor.session.listening,
    )
    // C-8: Register host-minted isolated callback binding on the page before navigation.
    const receipt = await attestor.attachToPage(page)
    // The receipt also rides `snapshot().binding`: a settlement never reads this visit's silence as a clean observation.
    if (receipt.kind === 'failed' && armed)
      console.warn(`C-8 armed visit runs without its host binding (${receipt.reason})`)
    // A clean twin's silence covers the windows its page opens, not the page alone.
    if (receipt.kind === 'attached' && armed)
      popups = await watchPopupTargets(context, page, popup =>
        popup.kind === 'attached_at_creation'
          ? attestor.attachToCdp(popup.session, 'popup').then(warnUnarmedPopup)
          : Promise.resolve(console.warn(`C-8 popup never armed: ${popup.detail}`)),
      )
    // Passive diagnostic only: a nonce-bearing dialog is logged, never attested; no script listener, so host-dismissed.
    attachPassiveDialogObserver(page, {
      nonces: () => [attestor.nonce],
      onNonceSeen: seen => recordDialogNonceSeen(secondOrderStorage, req.runId ?? null, seen),
      onListenerError: reportDialogSettleFailure,
    })
    captureConsoleMessages(
      page,
      () => consoleMessages,
      () => secrets,
    )

    const navResponse = await page.goto(targetUrl.href, {
      waitUntil: 'domcontentloaded',
      timeout: Math.max(2_000, timeoutMs - (Date.now() - started)),
    })
    deadline.throwIfAborted()

    // Execute safe interactive actions (still 100% broker-proxied)
    const actionOutcome = await runInteractiveActions(page, actions, {
      deadline,
      budgetMs: timeoutMs,
      startedAt: started,
      xhrRequests,
      xhrWaiters,
      secrets,
      canaryToken: req.canaryToken ?? null,
    })

    // Structural hydration quiescence (reveal + DOM idle + zero in-flight), bounded by this visit's own budget.
    const hydration = await awaitHydrationQuiesceAndCsp(page, hydrationProbe, {
      deadline,
      visitStartedAt: started,
      visitTimeoutMs: timeoutMs,
      dwellMs: req.waitAfterLoadMs ?? 0,
    })
    deadline.throwIfAborted()
    // Unsettled only once the deadline aborted: the visit ends there, never on a snapshot with unjudged calls.
    if ((await attestor.settle(deadline)).kind === 'unsettled') deadline.throwIfAborted()

    const canaryToken = req.canaryToken ?? null
    const snapshot = await captureProbeSnapshot(page, {
      checkKind: req.checkKind,
      canaryToken,
      selector: req.selector ?? null,
      postMessageOrigin: req.postMessageOrigin ?? null,
      postMessagePayload: req.postMessagePayload,
      hasCustomPostMessage:
        req.postMessageOrigin !== undefined || req.postMessagePayload !== undefined,
      sameSiteFetch: validatedFetch,
    })

    const assembled = await assembleProbeVisitResult({
      page,
      snapshot,
      runtimeSecrets: [...secrets, ...host.broker.getRegisteredSecrets()],
      origin: initialOrigin,
      initialHref: targetUrl.href,
      identity: { runId: req.runId, assignmentId: req.assignmentId, persona: req.persona },
      secondOrderStorage,
      canaryToken,
      status: () => (navResponse ? navResponse.status() : (exchanges[0]?.status ?? null)),
      takeAttestation: () => attestor.snapshot(),
      verifyTraceSinks: host.helpers.buildVerifiedTraceSinks,
      exchanges,
      exchangeIds,
      xhrRequests,
      allRequests,
      blockedOrigins,
      consoleMessages,
      actions: actionOutcome,
      startedAt: started,
    })
    const report = withDeniedInitiators(hydrationProbe, subresources.report())
    return visitOutcomeOf({ ...assembled, subresources: report }, hydration)
  } finally {
    deadline.removeEventListener('abort', onAbort)
    try {
      wsTap.flush()
      // What the page changed may be made after it is gone, and then nobody would know when.
      await disposeBounded('isolated visit changes', async () => {
        await labVendor.session.endChanges(deadline)
      })
    } finally {
      await forceClose()
    }
  }
}
