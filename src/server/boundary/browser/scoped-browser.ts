import { availableParallelism } from 'node:os'
import { containsDestructivePayload } from '../../../replay-spec.ts'
import { resolveMaxPooledBrowserContexts } from '../../run-safety-budgets.ts'
import type { Grant, RequestBroker } from '../transport/broker.ts'
import {
  formatChromiumSandboxError,
  isChromiumSandboxFailure,
  isInsecureNoSandboxEnabled,
  type PlaywrightChromiumLaunchOptions,
} from './launch.ts'
import { personaSecrets } from '../custody/vault.ts'
import { EgressGateway } from '../egress/gateway.ts'
import type { EgressLoopbackProxy } from '../egress/gateway.ts'
import { admitVisitHop } from './wire-tap-request-guard.ts'
import type { VirtualUpstreamMap } from '../egress/gateway-virtual-upstream.ts'
import { NO_LAB_VENDOR_ROUTES } from '../egress/lab-vendor-route.ts'
import { browserRoutesIn } from '../egress/wire-target.ts'
import { openLabVendorRelay, withLabVendorRelay } from './lab-vendor-relay.ts'
import { filterCookiesForOrigin } from './browser-session-hydration.ts'
import type { NamedSecret } from '../../redact.ts'
import type {
  BrowserVisitRequest,
  AssetOriginScope,
  BrowserVisitResult,
  ScopedBrowserOptions,
} from './scoped-browser-types.ts'
import {
  KOVO_EXECUTION_ATTESTATION_BINDING,
  buildVerifiedTraceSinks,
  createHostExecutionAttestor,
  mintExecutionAttestationNonce,
} from './scoped-browser-attestor.ts'
import {
  NO_PRIOR_NONCES,
  SettledNonceLedger,
  type PriorNonceLookup,
} from './scoped-browser-nonce-ledger.ts'
import { isBrowserConnectPortAllowed, launchChromium } from './scoped-browser-launch-guards.ts'
import {
  classifyBrowserHttpRequest,
  isGrantedLoopbackOrigin,
} from './scoped-browser-request-policy.ts'
import { runIsolatedVisit } from './scoped-browser-isolated-visit.ts'
import { createSubresourcePinStore } from './passive-subresource-gate.ts'
import { ContextSlotSemaphore, PooledChromium } from './scoped-browser-chromium-pool.ts'
import { openCrossSiteLiveOrigin, runCrossSiteRead } from './cross-site-browser-session.ts'
import type {
  CorsCrossOriginReadOutcome,
  CrossOriginReadRequest,
  CrossSiteLiveOriginOutcome,
  CrossSiteLiveOriginRequest,
} from './cross-site-browser-session.ts'
import { openIsolatedLivePage } from './scoped-browser-live-page.ts'
import type { LivePageRequest, LivePageSession } from './scoped-browser-live-page-types.ts'
import type {
  IsolatedBrowserHost,
  ScopedBrowserVisitHelpers,
  VisitLoopbackProxyParams,
} from './scoped-browser-isolated-visit.ts'
import { reportCustodyFailure } from './browser-custody-failure.ts'

export type {
  BrowserSameSiteFetchRequest,
  AssetOriginScope,
  BrowserInteractiveAction,
  BrowserDomSinkTrace,
  BrowserActionOutcome,
  BrowserVisitRequest,
  BrowserFormSummary,
  BrowserXhrRecord,
  BrowserPostMessageSummary,
  BrowserSelectorResult,
  BrowserFetchResult,
  BrowserRedirectSummary,
  BrowserExecutionAttestation,
  BrowserAttestedCallback,
  BrowserBindingChannel,
  BrowserVisitResult,
  PlaywrightBrowserLike,
  ScopedBrowserOptions,
  PlaywrightWebSocketRoute,
  HostExecutionAttestor,
  BrowserRequestClassification,
} from './scoped-browser-types.ts'
export {
  isBrowserConnectPortAllowed,
  installScopedBrowserEgressGuards,
  launchChromium,
  buildDomSinkHookScript,
} from './scoped-browser-launch-guards.ts'
export {
  resolvePersonaForBrowserRequest,
  isAssetOriginAllowed,
  classifyBrowserHttpRequest,
} from './scoped-browser-request-policy.ts'
export { formatChromiumSandboxError, isChromiumSandboxFailure, isInsecureNoSandboxEnabled }
export type { PlaywrightChromiumLaunchOptions }
export { filterCookiesForOrigin }

/** A cookie lifted from a persona session bundle; `httpOnly` is preserved for real hydration. */
export interface BrowserSeedCookie {
  name: string
  value: string
  domain: string
  path: string
  secure?: boolean
  httpOnly?: boolean
  sameSite?: 'Strict' | 'Lax' | 'None'
  /** CHIPS `Partitioned` cookie: Mode 2 seeds it in the target's own partition only (`crossSiteSeedCookies`). */
  partitioned?: boolean
  /** The top-level site a browser jar reported it keyed to; absent when never recorded. */
  partitionKey?: string
  expires?: number
}

// ---------------------------------------------------------------------------------------------
// C-8: Host-minted execution attestation (host CDP binding; implementation in `scoped-browser-attestor.ts`)
// ---------------------------------------------------------------------------------------------

export {
  KOVO_EXECUTION_ATTESTATION_BINDING,
  buildVerifiedTraceSinks,
  createHostExecutionAttestor,
  mintExecutionAttestationNonce,
}

/** The same URL on plain `http:` (WHATWG protocol setter: an explicit `:443` stays, `:80` drops as the default). */
function httpSchemeOf(url: URL): URL {
  const http = new URL(url.href)
  http.protocol = 'http:'
  return http
}

function collectSecrets(req: BrowserVisitRequest, grant: Grant): NamedSecret[] {
  const out: NamedSecret[] = []
  if (grant.personas) out.push(...personaSecrets(grant.personas))
  if (grant.secrets) out.push(...grant.secrets)
  if (req.secrets) out.push(...req.secrets)
  return out
}

function hasDestructiveInput(text: string): boolean {
  if (containsDestructivePayload(text)) return true
  try {
    const decoded = decodeURIComponent(text.replaceAll('+', ' '))
    if (decoded !== text && containsDestructivePayload(decoded)) return true
  } catch {
    const plusDecoded = text.replaceAll('+', ' ')
    if (plusDecoded !== text && containsDestructivePayload(plusDecoded)) return true
  }
  return false
}

/**
 * Facade-pinned helpers handed to the visit/session sub-modules (they stay here: path-keyed clone/test pins). Every
 * attestor reads the visit run's settled-nonce ledger, so a prior round's armed nonce is classified, never counted.
 */
function visitHelpersFor(priorNonces: PriorNonceLookup): ScopedBrowserVisitHelpers {
  const helpers: ScopedBrowserVisitHelpers = {
    hasDestructiveInput,
    collectSecrets,
    createHostExecutionAttestor: options =>
      createHostExecutionAttestor({ ...options, priorNonces, now: Date.now }),
    buildVerifiedTraceSinks,
    executionAttestationBinding: KOVO_EXECUTION_ATTESTATION_BINDING,
  }
  return Object.freeze(helpers)
}

/**
 * Broker-proxied browser: every visit / live page is isolated in its own brand-new hardened context (own loopback proxy,
 * WireTap, jar), torn down after, on ONE warm pooled Chromium per instance (`PooledChromium`, closed by `close()`).
 * Every context it opens (isolated visit, live page, cross-site session) first takes one slot of the instance-wide
 * {@link ContextSlotSemaphore} (`resolveMaxPooledBrowserContexts`) and releases it when that context is torn down.
 */
export class ScopedBrowser {
  private readonly broker: RequestBroker
  private readonly options: ScopedBrowserOptions
  /** In-flight isolated visits (each owns a context + loopback proxy); entries leave the set when the visit settles. */
  private readonly inFlight = new Map<AbortController, Promise<unknown>>()
  /** Every armed attestation nonce per run: armed while a visit carrying it runs, settled when the last one ends. */
  private readonly nonces = new SettledNonceLedger()
  /**
   * C94 M1 ledger run of each visit grant. The run scope is the grant object itself: `bindScopedBrowserGrant` binds ONE
   * grant per run seam and every visit + proof round of that run presents it, whereas no caller sets the optional
   * `req.runId` (keying on it left the ledger a no-op). Host-minted keys, so two runs' grants never share a ledger run.
   */
  private readonly grantRuns = new WeakMap<Grant, string>()
  private grantRunSeq = 0
  private closed = false
  /** The run's one warm Chromium process, launched on first use; every visit / live page opens a fresh context on it. */
  private readonly chromium: PooledChromium
  /** Global bound on contexts open at once across every visit kind this instance runs. */
  private readonly contextSlots = new ContextSlotSemaphore(
    resolveMaxPooledBrowserContexts(availableParallelism()),
  )
  /** Run-scoped passive subresource pins of this instance's isolated visits (evicted by `releaseRun`). */
  private readonly subresourcePins = createSubresourcePinStore()

  constructor(broker: RequestBroker, options: ScopedBrowserOptions = {}) {
    this.broker = broker
    this.options = options
    this.chromium = new PooledChromium(options.launchBrowser ?? (() => launchChromium()))
  }

  /**
   * Take one global browser-context slot (FIFO); resolves to its idempotent release. `signal` aborting while queued
   * rejects with its reason and holds no slot.
   */
  acquireContextSlot(signal: AbortSignal): Promise<() => void> {
    return this.contextSlots.acquire(signal)
  }

  /**
   * Run disposal (`releaseScopedBrowserForRun`): evict `runId`'s run-scoped browser caches (the passive subresource
   * pins). The warm pooled Chromium and other runs' state stay untouched.
   */
  releaseRun(runId: string): void {
    this.subresourcePins.releaseRun(runId)
  }

  private assetScopeFor(
    req: Pick<BrowserVisitRequest, 'assetOrigins'>,
  ): AssetOriginScope | undefined {
    const origins = [...(this.options.assetOrigins ?? []), ...(req.assetOrigins ?? [])]
    if (origins.length === 0 && !this.options.assetOriginAllowlist) return undefined
    return {
      ...(origins.length > 0 ? { origins } : {}),
      ...(this.options.assetOriginAllowlist
        ? { allowlist: this.options.assetOriginAllowlist }
        : {}),
    }
  }

  private async createVisitLoopbackProxy(
    params: VisitLoopbackProxyParams,
  ): Promise<EgressLoopbackProxy> {
    const { grant, getBlockedOrigins } = params
    const denied = (origin: string) => {
      if (origin) getBlockedOrigins().add(origin)
      try {
        grant.audit('denied', origin)
      } catch (err) {
        reportCustodyFailure('audit_sink')(err)
      }
    }
    // Every connection to a faked vendor host of the lab (redirect hops routing never sees) goes to the lab vendor
    // relay, never DNS; the relay closes with the proxy.
    const relay = await openLabVendorRelay(grant.labVendorRoutes ?? NO_LAB_VENDOR_ROUTES, {
      custody: params.labVendor,
      signal: params.signal,
      onRefused: url => denied(url.origin),
    })
    try {
      return withLabVendorRelay(await this.openVisitProxy(params, relay.upstreams), relay)
    } catch (err) {
      await relay.close()
      throw err
    }
  }

  private async openVisitProxy(
    params: VisitLoopbackProxyParams,
    labVendorUpstreams: VirtualUpstreamMap,
  ): Promise<EgressLoopbackProxy> {
    const { grant, tier, allowLocalLab, assetScope, getBlockedOrigins } = params
    return await EgressGateway.createLoopbackProxy({
      virtualUpstreams: browserRoutesIn(params.universe, labVendorUpstreams),
      admitForward: async hop => {
        params.wsPermits.markers.admitForward(hop)
        await admitVisitHop(params.requestGuard, params.wsPermits, hop)
      },
      allowLocalLab,
      // Same exact-origin loopback rule the WireTap classifier admits (no local-lab needed for a granted port).
      allowLoopbackOrigin: origin => isGrantedLoopbackOrigin(origin, o => grant.canRead(o)),
      // B5 rebind guard: only granted target origins (never asset/third-party names) may resolve non-public.
      allowLocalLabOrigin: origin => grant.canRead(origin),
      labTargetOrigin: origin => allowLocalLab && grant.canRead(origin),
      ...(grant.scopePolicy ? { scopePolicy: grant.scopePolicy } : {}),
      allowConnectPort: (port, hostname) =>
        isBrowserConnectPortAllowed({
          port,
          hostname,
          grant,
          allowLocalLab,
          assetScope,
        }),
      allowOrigin: (origin, method, url) => {
        const decision = classifyBrowserHttpRequest({
          method: method === 'CONNECT' ? 'GET' : method,
          url: url.href,
          tier,
          canRead: o => grant.canRead(o),
          allowLocalLab,
          assetScope,
          scopePolicy: grant.scopePolicy,
        })
        if (decision.allowed) return true
        if (method === 'CONNECT' && allowLocalLab && url.protocol === 'https:') {
          const httpDecision = classifyBrowserHttpRequest({
            method: 'GET',
            url: httpSchemeOf(url).href,
            tier,
            canRead: o => grant.canRead(o),
            allowLocalLab,
            assetScope,
            scopePolicy: grant.scopePolicy,
          })
          if (httpDecision.allowed) return true
        }
        return {
          allowed: false,
          reason: decision.reason ?? `Browser proxy denied origin "${origin}".`,
        }
      },
      ...(this.options.proxyResolveHost ? { resolveHost: this.options.proxyResolveHost } : {}),
      onDenied: event => {
        if (event.origin) getBlockedOrigins().add(event.origin)
        try {
          grant.audit('denied', event.origin || event.url)
        } catch (err) {
          reportCustodyFailure('audit_sink')(err)
        }
      },
    })
  }

  private ledgerRunOf(grant: Grant): string {
    const known = this.grantRuns.get(grant)
    if (known !== undefined) return known
    this.grantRunSeq += 1
    const run = `grant-run-${this.grantRunSeq}`
    this.grantRuns.set(grant, run)
    return run
  }

  private isolatedHost(priorNonces: PriorNonceLookup): IsolatedBrowserHost {
    return {
      broker: this.broker,
      options: this.options,
      helpers: visitHelpersFor(priorNonces),
      assetScopeFor: req => this.assetScopeFor(req),
      createVisitLoopbackProxy: params => this.createVisitLoopbackProxy(params),
      newContext: options => this.chromium.newContext(options),
      subresourcePins: this.subresourcePins,
    }
  }

  /** One-shot isolated visit: a fresh pooled-Chromium context behind a per-visit loopback proxy, torn down after. */
  async visitPage(
    req: BrowserVisitRequest,
    grant: Grant,
    signal: AbortSignal,
  ): Promise<BrowserVisitResult> {
    const run = this.ledgerRunOf(grant)
    const armed = this.nonces.arm(run, req.attestationNonce)
    try {
      const host = this.isolatedHost(this.nonces.lookupFor(run))
      return await this.track(signal, owned => runIsolatedVisit(host, req, grant, owned))
    } finally {
      armed.settle()
    }
  }

  /**
   * CORS credentialed-read witness: one Mode 2 cross-site Chromium session reads the target with ONLY the persona's own
   * cookies seeded; Chromium's own CORS / SameSite enforcement decides whether the page can read the body.
   */
  async runCrossOriginRead(
    req: CrossOriginReadRequest,
    grant: Grant,
    signal: AbortSignal,
  ): Promise<CorsCrossOriginReadOutcome> {
    return this.track(signal, owned =>
      runCrossSiteRead(
        { ...req, signal: AbortSignal.any([req.signal, owned]) },
        grant,
        this.broker,
      ),
    )
  }

  /**
   * Mode 2 script-drivable virtual cross-site origin (`kovo.crossSite(routes?)`): tracked under owner teardown so
   * `ScopedBrowser.close()` aborts and closes every open cross-site origin cleanly.
   */
  async openCrossSiteOrigin(
    req: CrossSiteLiveOriginRequest,
    grant: Grant,
  ): Promise<CrossSiteLiveOriginOutcome> {
    if (this.closed) throw new Error('ScopedBrowser was closed; no new cross-site origin can open.')
    const owner = new AbortController()
    let markClosed!: () => void
    const closedPromise = new Promise<void>(resolve => {
      markClosed = resolve
    })
    let releaseSlot: () => void = () => undefined
    const untrack = (): void => {
      this.inFlight.delete(owner)
      releaseSlot()
      markClosed()
    }
    // Register-close-before-await: the owner joins the in-flight set BEFORE the open `await`, so a `close()` mid-open
    // aborts the open (`openCrossSiteLiveOrigin` disposes whatever it had opened) and waits for it to settle.
    this.inFlight.set(owner, closedPromise)
    let outcome: CrossSiteLiveOriginOutcome
    try {
      const opening = AbortSignal.any([req.signal, owner.signal])
      releaseSlot = await this.acquireContextSlot(opening)
      outcome = await openCrossSiteLiveOrigin({ ...req, signal: opening }, grant, this.broker)
    } catch (err) {
      untrack()
      throw err
    }
    if (outcome.kind !== 'open') {
      untrack()
      return outcome
    }
    const rawClose = outcome.close.bind(outcome)
    const trackedClose = async (): Promise<void> => {
      try {
        await rawClose()
      } finally {
        untrack()
      }
    }
    const onOwnerAbort = (): void => {
      trackedClose().catch(err =>
        process.emitWarning(`cross-site origin close on browser teardown failed: ${String(err)}`),
      )
    }
    owner.signal.addEventListener('abort', onOwnerAbort, { once: true })
    // An owner abort between the open settling and the listener above still closes and untracks the origin.
    if (owner.signal.aborted) onOwnerAbort()
    return { ...outcome, close: trackedClose }
  }

  /**
   * Long-lived persona page lease (own context + loopback proxy + WireTap) under owner teardown: `close()` aborts it and
   * waits for its teardown, exactly like an in-flight visit; it leaves the in-flight set once torn down.
   */
  async openLivePage(
    req: LivePageRequest,
    grant: Grant,
    signal: AbortSignal,
  ): Promise<LivePageSession> {
    if (this.closed) throw new Error('ScopedBrowser was closed; no new live page can open.')
    const owner = new AbortController()
    const host = this.isolatedHost(NO_PRIOR_NONCES)
    const owned = AbortSignal.any([signal, owner.signal])
    // The page's context slot is held for the page's whole lifetime and released once it is torn down.
    const opening = this.acquireContextSlot(owned).then(async release => {
      try {
        const session = await openIsolatedLivePage(host, req, grant, owned)
        session.closed.then(release, release)
        return session
      } catch (err) {
        release()
        throw err
      }
    })
    const lifetime = opening.then(session => session.closed)
    this.inFlight.set(owner, lifetime)
    const untrack = (): void => void this.inFlight.delete(owner)
    lifetime.then(untrack, untrack)
    return opening
  }

  /** Run one isolated browser job under owner teardown: `close()` aborts it and waits for it to settle. */
  private async track<T>(signal: AbortSignal, run: (owned: AbortSignal) => Promise<T>): Promise<T> {
    if (this.closed) throw new Error('ScopedBrowser was closed; no new browser visit can start.')
    const owner = new AbortController()
    const owned = AbortSignal.any([signal, owner.signal])
    const job = this.acquireContextSlot(owned).then(async release => {
      try {
        return await run(owned)
      } finally {
        release()
      }
    })
    this.inFlight.set(owner, job)
    try {
      return await job
    } finally {
      this.inFlight.delete(owner)
    }
  }

  /**
   * Owner teardown (`Execution.stop()`): rejects new visits, aborts every in-flight visit (its abort handler closes
   * that visit's context + loopback proxy), waits for them to settle, then closes the pooled Chromium. Idempotent.
   */
  async close(): Promise<void> {
    this.closed = true
    const visits = [...this.inFlight]
    this.inFlight.clear()
    for (const [owner] of visits)
      owner.abort(new Error('ScopedBrowser was closed during an in-flight visit.'))
    await Promise.allSettled(visits.map(([, visit]) => visit))
    this.nonces.clear()
    await this.chromium.close()
  }

  /** After `close()`, settled or not: kills every pooled Chromium that is still running and returns their pids. */
  async killChromium(): Promise<readonly number[]> {
    return await this.chromium.killProcesses()
  }
}
