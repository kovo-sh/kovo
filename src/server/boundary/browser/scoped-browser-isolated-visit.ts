/**
 * One-shot isolated {@link ScopedBrowser.visitPage} (split from `scoped-browser.ts`): a brand-new hardened context on
 * the run's warm pooled Chromium behind a per-visit loopback proxy, 100% WireTap/RequestBroker-routed, torn down on completion or abort. The
 * facade-owned pinned helpers (destructive-payload screen, secret collection, C-8 attestation) and the
 * loopback-proxy factory reach this module through {@link IsolatedBrowserHost}.
 */
import { createHash, randomInt } from 'node:crypto'
import { BrokerDenied } from '../transport/broker.ts'
import { normalizeRunKey } from '../transport/broker-types.ts'
import type { BrokerExchangeResult, Grant, RequestBroker } from '../transport/broker.ts'
import type { SecondOrderStore } from '../transport/canary-broker-types.ts'
import type { EgressLoopbackProxy } from '../egress/gateway.ts'
import { grantAllowsLocalLab } from '../../core/config/index.ts'
import { redact } from '../../redact.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { NamedSecret } from '../../redact.ts'
import { seedStorageInitScript } from './session-seed.ts'
import {
  attachHydrationCspProbe,
  awaitHydrationQuiesceAndCsp,
} from './scoped-browser-hydration-csp.ts'
import { HOP_LEASE_ONLY, installWireTap, isXhrRecord } from './wire-tap.ts'
import { bindRecordedExchangeId, bindRootDocumentPage } from './wire-tap-document-load.ts'
import { deniesOrigin } from './wire-tap-nav-ledger.ts'
import { pageResponseOf } from './wire-tap-page-response.ts'
import { peekVisitRawCustody } from './wire-tap-raw-custody.ts'
import { SubresourceInitiatorTally } from './subresource-initiator-tally.ts'
import type { WireTapContext, WireTapRoute } from './wire-tap.ts'
import { bindLabVendorSession } from './wire-tap-lab-vendor.ts'
import type { LabVendorCustody } from './lab-vendor-relay.ts'
import type { BrowserRequestGuard } from './wire-tap-request-guard.ts'
import { LabVendorSession } from '../egress/lab-vendor-route.ts'
import {
  buildDomSinkHookScript,
  installScopedBrowserEgressGuards,
  postMessageInstrumentationScript,
} from './scoped-browser-launch-guards.ts'
import { browserWsPrincipalOf, BrowserWsVisitLedger } from './scoped-browser-ws-tap.ts'
import { WsConnectPermits } from './ws-connect-permits.ts'
import { acquireUnderSignal, disposeBounded } from './browser-resource-custody.ts'
import { RunScopedGrantCache } from './browser-run-scoped-grant-cache.ts'
import type { HardenedBrowserContextOptions } from './launch.ts'
import { BrowserWirePlaceholderVault } from './scoped-browser-wire-vault.ts'
import { attachPassiveDialogObserver, DIALOG_NONCE_SEEN_EVENT } from './scoped-browser-attestor.ts'
import type { DialogNonceSeen } from './scoped-browser-attestor.ts'
import {
  collectBundleSecrets,
  isUnscopedSubresourceOrigin,
  PassiveSubresourceLedger,
  passiveSubresourceAssetScope,
  passiveSubresourceGrant,
  resolveBundleAllowedOrigins,
  validateSafeSelector,
  verifySubresourceIntegrity,
  wireTapDeps,
} from './scoped-browser-request-policy.ts'
import type { PassiveSubresourceReference } from './scoped-browser-request-policy.ts'
import { hydrateContextSession } from './scoped-browser-context-capture.ts'
import { normalizeSeedBundle } from './scoped-browser-session-bundle.ts'
import { runInteractiveActions } from './scoped-browser-interactive.ts'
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
  tier: number
  allowLocalLab: boolean
  assetScope?: AssetOriginScope | undefined
  wireVault?: BrowserWirePlaceholderVault
  getBlockedOrigins: () => Set<string>
  /** The context's vendor custody, served by the proxy's lab vendor relay (`lab-vendor-relay.ts`). */
  labVendor: LabVendorCustody
  /** The visit's own request guard: the proxy asks it about every request it forwards (redirect hops). */
  requestGuard: BrowserRequestGuard
  /** The visit's own `wss:` permits: its frame relay takes them and its proxy redeems them. */
  wsPermits: WsConnectPermits
}

/** {@link HostExecutionAttestor} plus the collision-checked short alias binding. */
export interface ShortAliasHostExecutionAttestor extends HostExecutionAttestor {
  /** The registered short alias, `null` when the attestor was created without one. */
  readonly shortBindingName: string | null
  /**
   * Run the collision check on the navigated page and settle queued alias callbacks (idempotent after the first read).
   * Must run after navigation settles and before `HostExecutionAttestor.snapshot`; unsettled callbacks never count.
   * The outcome (status + voided nonce-matching calls) is recorded ONLY in `snapshot().shortAlias`.
   * `signal` is the visit deadline: the in-flight origin-read drain stops when it aborts (unsettled calls never count).
   */
  settleShortBinding(page: Pick<PlaywrightPage, 'evaluate'>, signal: AbortSignal): Promise<void>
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

/** Hardened BrowserContext options shared by every scoped context (pooled and isolated). */
export function scopedContextOptions(
  proxy: EgressLoopbackProxy['proxyConfig'],
  userAgent: string,
): HardenedBrowserContextOptions {
  return {
    ignoreHTTPSErrors: false,
    javaScriptEnabled: true,
    bypassCSP: false,
    serviceWorkers: 'block' as const,
    proxy,
    userAgent,
  }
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
    wsTap: BrowserWsVisitLedger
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

/** Read-through pin of one document-referenced subresource: the first fetched 2xx bytes every later visit sees. */
interface PinnedSubresource {
  readonly status: number
  readonly headers: Record<string, string> | undefined
  readonly contentType: string | undefined
  readonly bytes: Buffer
  readonly sha256: string
}

// kovo-cap: physical:BROWSER_PASSIVE_SUBRESOURCE_PINS — per-grant pinned subresource entries / total body bytes.
const PASSIVE_SUBRESOURCE_PIN_ENTRIES = 512
// kovo-cap: physical:BROWSER_PASSIVE_SUBRESOURCE_PINS
const PASSIVE_SUBRESOURCE_PIN_BYTES = 33_554_432

interface SubresourcePins {
  readonly entries: Map<string, PinnedSubresource>
  bytes: number
}

/**
 * Host read-through pin cache keyed by the visit grant (one bound grant spans a round's probe AND control visits) and
 * the exact subresource URL: both arms execute byte-identical (SHA-256 pinned) third-party code, and a re-visit never
 * re-fetches it (offline / no-egress benches stay deterministic). One store per `ScopedBrowser`, evicted per run by
 * `ScopedBrowser.releaseRun`.
 */
export type SubresourcePinStore = RunScopedGrantCache<SubresourcePins>

export function createSubresourcePinStore(): SubresourcePinStore {
  return new RunScopedGrantCache<SubresourcePins>(() => ({ entries: new Map(), bytes: 0 }))
}

type WireTapHandler = (route: WireTapRoute) => Promise<void> | void

/**
 * Document-referenced passive subresource gate wrapped around the ONE WireTap route handler. On an attestation-armed
 * visit it owns only origins nothing else in the visit's scope admits ({@link isUnscopedSubresourceOrigin}); there it
 * admits exactly the credential-free `GET` of a `<script src>` / stylesheet `<link href>` URL an in-scope document of
 * this visit referenced, loaded as that resource type, through the WireTap/broker as passive asset hydration (no
 * persona, session jar, cookie / `Authorization` / `x-*` header). The first 2xx bytes are SRI-checked (an `integrity`
 * mismatch or unparseable value refuses fail-closed) and SHA-256 pinned; later visits are served the pinned bytes.
 * Everything else on an owned origin (unreferenced URL, non-GET, XHR / fetch, other resource types) is refused.
 */
class PassiveSubresourceGate {
  /** Asset origin of the admitted hop whose WireTap site is resolving right now (set only synchronously around it). */
  admittedOrigin: string | null = null

  readonly ledger: PassiveSubresourceLedger
  private readonly owns: (origin: string) => boolean
  private readonly pins: SubresourcePins
  private readonly refuse: (origin: string) => void

  constructor(
    ledger: PassiveSubresourceLedger,
    owns: (origin: string) => boolean,
    pins: SubresourcePins,
    refuse: (origin: string) => void,
  ) {
    this.ledger = ledger
    this.owns = owns
    this.pins = pins
    this.refuse = refuse
  }

  /** The WireTap's context: every handler it registers runs behind this gate. */
  wrap(context: PlaywrightContext): WireTapContext {
    // Playwright contexts carry `clearCookies` (jar-deleted cookie mirror) beyond the narrow `PlaywrightContext` type.
    const { addCookies, clearCookies } = context as PlaywrightContext &
      Pick<WireTapContext, 'clearCookies'>
    return {
      addInitScript: script => context.addInitScript(script),
      route: (url, handler) => context.route(url, route => this.intercept(route, handler)),
      ...(addCookies ? { addCookies: addCookies.bind(context) } : {}),
      ...(clearCookies ? { clearCookies: clearCookies.bind(context) } : {}),
    }
  }

  private async deny(route: WireTapRoute, origin: string): Promise<void> {
    this.refuse(origin)
    await route.abort('blockedbyclient').catch(() => undefined)
  }

  private async intercept(route: WireTapRoute, next: WireTapHandler): Promise<void> {
    const request = route.request()
    const raw = request.url()
    const url = URL.canParse(raw) ? new URL(raw) : null
    if (
      url === null ||
      (url.protocol !== 'http:' && url.protocol !== 'https:') ||
      !this.owns(url.origin)
    ) {
      return next(route)
    }
    const ref = this.ledger.referenceFor(url)
    if (
      ref === undefined ||
      request.method().toUpperCase() !== 'GET' ||
      request.resourceType() !== ref.kind
    ) {
      return this.deny(route, url.origin)
    }
    const pinned = this.pins.entries.get(ref.href)
    if (pinned !== undefined) return this.serve(route, ref, url.origin, pinned)
    // The WireTap resolves its site synchronously inside `next`: only this hop sees the widened passive asset grant.
    this.admittedOrigin = url.origin
    let handled: Promise<void> | void
    try {
      handled = next(this.pinning(route, ref, url.origin))
    } finally {
      this.admittedOrigin = null
    }
    await handled
  }

  private async serve(
    route: WireTapRoute,
    ref: PassiveSubresourceReference,
    origin: string,
    pin: PinnedSubresource,
  ): Promise<void> {
    const integrity = verifySubresourceIntegrity(ref.integrity, pin.bytes)
    if (integrity === 'mismatch' || integrity === 'unparseable') return this.deny(route, origin)
    this.ledger.recordPinned(ref.href, pin.sha256)
    await route
      .fulfill({
        status: pin.status,
        ...(pin.headers ? { headers: pin.headers } : {}),
        ...(pin.contentType ? { contentType: pin.contentType } : {}),
        body: pin.bytes,
      })
      .catch(() => undefined)
  }

  /** The brokered response pins (SRI-checked) before Chromium sees it; a concurrent earlier pin wins. */
  private pinning(
    route: WireTapRoute,
    ref: PassiveSubresourceReference,
    origin: string,
  ): WireTapRoute {
    return {
      request: () => route.request(),
      abort: code => route.abort(code),
      fulfill: async response => {
        const status = response.status ?? 200
        if (status < 200 || status >= 300) return route.fulfill(response)
        const body = response.body ?? ''
        const bytes = Buffer.isBuffer(body) ? body : Buffer.from(body, 'utf8')
        const existing = this.pins.entries.get(ref.href)
        if (existing !== undefined) return this.serve(route, ref, origin, existing)
        const full =
          this.pins.entries.size >= PASSIVE_SUBRESOURCE_PIN_ENTRIES ||
          this.pins.bytes + bytes.length > PASSIVE_SUBRESOURCE_PIN_BYTES
        // A subresource the host can no longer pin would differ between arms: refused fail-closed, never unpinned.
        if (full) return this.deny(route, origin)
        const pin: PinnedSubresource = {
          status,
          headers: response.headers,
          contentType: response.contentType,
          bytes,
          sha256: createHash('sha256').update(bytes).digest('hex'),
        }
        const integrity = verifySubresourceIntegrity(ref.integrity, bytes)
        if (integrity === 'mismatch' || integrity === 'unparseable') return this.deny(route, origin)
        this.pins.entries.set(ref.href, pin)
        this.pins.bytes += bytes.length
        return this.serve(route, ref, origin, pin)
      },
    }
  }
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

/** The closed visit outcome of `facts`: the visit's hydration quiescence kind is its outcome `kind`. */
function visitOutcomeOf(
  facts: BrowserVisitFacts,
  hydration: BrowserHydrationReport,
): BrowserVisitResult {
  const { quiescence, csp } = hydration
  switch (quiescence.kind) {
    case 'quiesced':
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
  grant: Grant,
  signal: AbortSignal,
): Promise<BrowserVisitResult> {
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

  // Validated before any browser/proxy exists: an over-budget bundle throws `SessionBundleRejectedError` to the caller
  // (whole-bundle rejection), so a context is never seeded with a partial or silently dropped persona session.
  const bundle = req.sessionBundle ? normalizeSeedBundle(req.sessionBundle) : null
  if (bundle) secrets.push(...collectBundleSecrets(bundle))
  const allowedOrigins = resolveBundleAllowedOrigins(grant, req.persona, initialOrigin)
  const wireVault = new BrowserWirePlaceholderVault()
  // One vendor session per context: its routed vendor requests and the relay's unrouted ones share the vendor cookies.
  const labVendor: LabVendorCustody = {
    session: new LabVendorSession(),
    secrets: () => secrets.map(s => s.value),
  }
  const onDenied = (origin: string) => {
    blockedOrigins.add(origin)
    subresources.recordDenied(origin)
  }
  const subresources = new PassiveSubresourceLedger()
  const initiators = new SubresourceInitiatorTally()
  // Only an attestation-armed (C-8) visit admits document-referenced third-party code; unarmed visits keep every
  // unscoped origin refused by the WireTap exactly as before.
  const attested = req.attestationNonce !== undefined
  const gate = new PassiveSubresourceGate(
    subresources,
    origin =>
      attested &&
      isUnscopedSubresourceOrigin(origin, grant, host.assetScopeFor(req), allowLocalLab),
    host.subresourcePins.valueFor(grant, req.runId),
    origin => {
      grant.audit('denied', origin)
      onDenied(origin)
    },
  )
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
  let teardown: Promise<void> | null = null
  const forceClose = (): Promise<void> =>
    (teardown ??= (async () => {
      wireVault.clear()
      const [openPage, openContext, openProxy] = [ownedPage, ownedContext, ownedProxy]
      if (openPage) await disposeBounded('isolated visit page', () => openPage.close())
      if (openContext) await disposeBounded('isolated visit context', () => openContext.close())
      if (openProxy) await disposeBounded('isolated visit loopback proxy', () => openProxy.close())
    })())

  const onAbort = () => {
    void forceClose()
  }
  deadline.addEventListener('abort', onAbort, { once: true })

  try {
    const loopbackProxy = await acquireUnderSignal(deadline, {
      acquire: () =>
        host.createVisitLoopbackProxy({
          grant,
          tier,
          allowLocalLab,
          assetScope: host.assetScopeFor(req),
          wireVault,
          getBlockedOrigins: () => blockedOrigins,
          labVendor,
          requestGuard: req.requestGuard,
          wsPermits,
        }),
      adopt: proxy => {
        ownedProxy = proxy
      },
      dispose: proxy => proxy.close(),
    })
    // A launch / context failure lands in this `try`: `forceClose` releases the proxy + wire-vault placeholders.
    const context = await acquireUnderSignal(deadline, {
      acquire: () =>
        host.newContext(
          scopedContextOptions(loopbackProxy.proxyConfig, 'Kovo/3 scoped headless inspector'),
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
    const storageSeed = seedStorageInitScript(bundle, initialOrigin)
    if (storageSeed) await context.addInitScript(storageSeed)
    await hydrateContextSession(context, bundle, initialOrigin, wireVault, allowedOrigins)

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
    // A gate-admitted document-referenced subresource hop (`gate.admittedOrigin`) resolves a passive asset site: the
    // origin joins the asset scope for this hop only, and no session label / CSRF binding (so no jar) rides it.
    const tapContext = gate.wrap(context)
    bindLabVendorSession(tapContext, labVendor.session)
    await installWireTap(tapContext, wireTapDeps, () => {
      const assetOrigin = gate.admittedOrigin
      const assetScope = host.assetScopeFor(req)
      return {
        broker: host.broker,
        grant: assetOrigin === null ? grant : passiveSubresourceGrant(grant, assetOrigin),
        tier,
        allowLocalLab,
        assetScope:
          assetOrigin === null ? assetScope : passiveSubresourceAssetScope(assetScope, assetOrigin),
        pageOrigin: initialOrigin,
        persona: req.persona,
        validatedFetch,
        brokerScope: {
          session: assetOrigin === null ? req.session : undefined,
          sessionGroupRole: req.sessionGroupRole,
          csrfBind: assetOrigin === null ? req.csrfBind : undefined,
          runId: req.runId,
          assignmentId: req.assignmentId,
          traceId: req.traceId,
        },
        quiesceOf: req.quiesceOf ?? HOP_LEASE_ONLY,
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
        onRecord: (rec, ev) => {
          // Recorded before the document is fulfilled: its references are known before Chromium requests them. They
          // are parsed from the bytes Chromium executes (the redacted projection rewrites `<script src>` URLs).
          const doc = ev.exchange
          if (
            rec.resourceType === 'document' &&
            doc &&
            !ev.assetHydration &&
            doc.status >= 200 &&
            doc.status < 300
          ) {
            const executed = pageResponseOf(doc, peekVisitRawCustody(doc)).body
            subresources.observeDocument(ev.url.href, String(executed))
          }
          if (ev.exchange && !ev.assetHydration) {
            exchanges.push(ev.exchange)
            const recordedId = req.onExchange?.(ev.exchange)
            if (typeof recordedId === 'string' && recordedId) {
              exchangeIds.push(recordedId)
              // The visit's `documentLoad` hops cite the sealed id of the exchange that served them.
              bindRecordedExchangeId(ev.exchange, recordedId)
            }
          }
          if (allRequests.length < 150) allRequests.push(rec)
          if ((!ev.exchange || !ev.assetHydration) && isXhrRecord(rec)) {
            xhrRequests.push(rec)
            for (const notify of xhrWaiters) notify(rec)
          }
        },
      }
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
    await initiators.attach(context, page)
    // Before navigation: in-flight request tracking for quiescence + node-bound CSP issues (armed visits only).
    const hydrationProbe = await attachHydrationCspProbe(
      context,
      page,
      req.attestationNonce ?? null,
    )
    // C-8: Register host-minted isolated callback binding on the page before navigation.
    await attestor.attachToPage(page)
    // Passive diagnostic only: a nonce-bearing dialog is logged, never attested; no script listener, so host-dismissed.
    attachPassiveDialogObserver(page, {
      nonces: [attestor.nonce],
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
    // C-8 alias: settled against the navigated page's own globals; a shadowed alias never attests and its outcome
    // rides `snapshot().shortAlias` to the visit result.
    await attestor.settleShortBinding(page, deadline)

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
      endpoint: req.pathAndQuery,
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
    const report = initiators.withDeniedInitiators(subresources.report())
    return visitOutcomeOf({ ...assembled, subresources: report }, hydration)
  } finally {
    deadline.removeEventListener('abort', onAbort)
    try {
      wsTap.flush()
    } finally {
      await forceClose()
    }
  }
}
