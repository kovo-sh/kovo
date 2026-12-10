/**
 * Pooled visits for {@link ScopedBrowser} (split from `scoped-browser.ts`): one pooled Chromium and one leased
 * BrowserContext per `(runId, persona, origin)`, each with its own per-context Proxy-Authorization credential and
 * isolated policy on the shared loopback proxy. The facade-owned pool proxy, session-bundle resolution and pinned
 * helpers are reached through the abstract members below.
 */
import type { Grant } from '../transport/broker.ts'
import type { EgressLoopbackProxy, LoopbackProxyContextBinding } from '../egress/gateway.ts'
import { grantAllowsLocalLab } from '../../core/config/index.ts'
import { redact } from '../../redact.ts'
import type { NamedSecret } from '../../redact.ts'
import { personaAuthHealthFeed } from '../transport/persona-auth-custody.ts'
import { seededPoolKey } from './session-seed.ts'
import { installWireTap } from './wire-tap.ts'
import type { WireTapBrokerScope, WireTapContext } from './wire-tap.ts'
import {
  installScopedBrowserEgressGuards,
  isBrowserConnectPortAllowed,
  postMessageInstrumentationScript,
} from './scoped-browser-launch-guards.ts'
import { newHardenedBrowserContext } from './launch.ts'
import { BrowserWirePlaceholderVault } from './scoped-browser-wire-vault.ts'
import {
  classifyBrowserHttpRequest,
  isGrantedLoopbackOrigin,
  collectBundleSecrets,
  effectiveHarvestMode,
  resolveBundleAllowedOrigins,
  validateSafeSelector,
  wireTapDeps,
} from './scoped-browser-request-policy.ts'
import { isBrowserConnected, ScopedBrowserPool } from './scoped-browser-pool.ts'
import type { PooledRuntime, PooledVisitState } from './scoped-browser-pool.ts'
import {
  attachWebSocketCapture,
  hydrateContextSession,
  recordPooledRequest,
  waitForBrowserSettle,
} from './scoped-browser-context-capture.ts'
import { raceDeadline } from './scoped-browser-deadline.ts'
import {
  assemblePooledVisitResult,
  capturePooledSnapshot,
} from './scoped-browser-probe-snapshot.ts'
import {
  assertBrowserTierEnabled,
  boundedVisitActions,
  resolveVisitTimeoutMs,
  validateVisitActions,
  validateVisitTarget,
} from './scoped-browser-visit-validation.ts'
import { scopedContextOptions } from './scoped-browser-isolated-visit.ts'
import type { ScopedBrowserVisitHelpers } from './scoped-browser-isolated-visit.ts'
import type {
  BrowserCapturedFrame,
  BrowserHarvestMode,
  BrowserJsChunk,
  BrowserSessionBundle,
  BrowserVisitRequest,
  BrowserVisitResult,
  PlaywrightBrowserLike,
  PlaywrightContext,
  PlaywrightPage,
} from './scoped-browser-types.ts'

/** Per-visit harvest wiring (side table: keeps `PooledVisitState` untouched). */
interface VisitHarvestSite {
  readonly harvestMode: BrowserHarvestMode
  readonly onCapturedFrame?: (frame: BrowserCapturedFrame) => void
  readonly onJsChunk?: (chunk: BrowserJsChunk) => void
  readonly frameBudget: { chars: number }
}
const visitHarvestSites = new WeakMap<PooledVisitState, VisitHarvestSite>()

/** One run's persona auth epochs (custody heal generations off the run-keyed health feed) + its feed subscription. */
interface RunAuthEpochs {
  readonly epochs: Map<string, number>
  readonly unsubscribe: () => void
}

/** Per-runtime abort for the visit currently leasing it: a renderer crash fails that visit immediately. */
const activeVisitCrashAborts = new WeakMap<PooledRuntime, AbortController>()

/**
 * C5 + H-8: Dedicated per-context Proxy-Authorization credential + policy scoped strictly to THIS runtime, with
 * allowlisted-origin HttpOnly cookie / Authorization wire placeholder swap.
 */
function registerPooledContextPolicy(
  poolProxy: EgressLoopbackProxy,
  runtime: PooledRuntime,
  proxyResolveHost: ((hostname: string) => Promise<string[]>) | undefined,
): LoopbackProxyContextBinding {
  return poolProxy.registerContextPolicy({
    allowLocalLab: () => Boolean(runtime.active && runtime.activeAllowLocalLab),
    allowLoopbackOrigin: origin => {
      const grant = runtime.active ? runtime.activeGrant : undefined
      return grant ? isGrantedLoopbackOrigin(origin, o => grant.canRead(o)) : false
    },
    allowLocalLabOrigin: origin => {
      const grant = runtime.active ? runtime.activeGrant : undefined
      return grant ? grant.canRead(origin) : false
    },
    scopePolicy: () => runtime.activeGrant?.scopePolicy,
    allowConnectPort: (port, hostname) => {
      if (!runtime.active || !runtime.activeGrant) return false
      return isBrowserConnectPortAllowed({
        port,
        hostname,
        grant: runtime.activeGrant,
        allowLocalLab: runtime.activeAllowLocalLab,
        assetScope: runtime.active.assetScope,
      })
    },
    allowOrigin: (origin, method, url) => {
      if (!runtime.active || !runtime.activeGrant) {
        return {
          allowed: false,
          reason: 'Browser proxy denied request without an active visit grant.',
        }
      }
      const harvestMode = visitHarvestSites.get(runtime.active)?.harvestMode
      const decision = classifyBrowserHttpRequest({
        method: method === 'CONNECT' ? 'GET' : method,
        url: url.href,
        tier: runtime.active.tier,
        canRead: o => runtime.activeGrant!.canRead(o),
        allowLocalLab: runtime.activeAllowLocalLab,
        assetScope: runtime.active.assetScope,
        scopePolicy: runtime.activeGrant.scopePolicy,
        ...(harvestMode ? { harvestMode } : {}),
      })
      if (decision.allowed) return true
      if (method === 'CONNECT' && runtime.activeAllowLocalLab && url.protocol === 'https:') {
        const httpDecision = classifyBrowserHttpRequest({
          method: 'GET',
          url: url.href.replace(/^https:/i, 'http:'),
          tier: runtime.active.tier,
          canRead: o => runtime.activeGrant!.canRead(o),
          allowLocalLab: runtime.activeAllowLocalLab,
          assetScope: runtime.active.assetScope,
          scopePolicy: runtime.activeGrant.scopePolicy,
        })
        if (httpDecision.allowed) return true
      }
      return {
        allowed: false,
        reason: decision.reason ?? `Browser proxy denied out-of-scope origin "${origin}".`,
      }
    },
    transformRequestHeaders: (url, headers) =>
      runtime.wireVault.substituteWireHeaders(url, headers, origin =>
        Boolean(runtime.active && runtime.activeGrant?.canRead(origin)),
      ),
    ...(proxyResolveHost ? { resolveHost: proxyResolveHost } : {}),
    onDenied: event => {
      if (!runtime.active || !runtime.activeGrant) return
      if (event.origin) runtime.active.blockedOrigins.add(event.origin)
      try {
        runtime.activeGrant.audit('denied', event.origin || event.url)
      } catch {
        /* ignore */
      }
    },
  })
}

export abstract class ScopedBrowserPooledVisits extends ScopedBrowserPool {
  /** Shared pooled loopback proxy (owned by the facade: the `EgressGateway.createLoopbackProxy` call site). */
  protected abstract ensurePoolProxy(): Promise<EgressLoopbackProxy>
  protected abstract resolveBundle(
    req: BrowserVisitRequest,
    grant: Grant,
    origin: string,
  ): Promise<BrowserSessionBundle | null>
  /** Facade-pinned helpers (destructive-payload screen, secrets, C-8 attestation). */
  protected abstract get visitHelpers(): ScopedBrowserVisitHelpers
  /** C47-MWPI W1-S2b: per-run persona auth epochs keying pooled contexts; dropped by `releaseRun` / `close`. */
  private readonly runAuthEpochs = new Map<string, RunAuthEpochs>()

  /** The persona's current auth epoch in `runId` (`0` until its first custody heal; unscoped visits stay at `0`). */
  private personaAuthEpoch(runId: string | undefined, persona: string | undefined): number {
    if (runId === undefined || persona === undefined) return 0
    let run = this.runAuthEpochs.get(runId)
    if (!run) {
      const epochs = new Map<string, number>()
      const unsubscribe = personaAuthHealthFeed.subscribe(runId, event => {
        if (event.kind !== 'healed' || event.generation <= (epochs.get(event.persona) ?? 0)) return
        epochs.set(event.persona, event.generation)
        this.retireAuthRotatedRuntimes(runId, event.persona)
      })
      run = { epochs, unsubscribe }
      this.runAuthEpochs.set(runId, run)
    }
    return run.epochs.get(persona) ?? 0
  }

  /**
   * The persona's auth epoch advanced: idle contexts minted under the superseded epoch close now; a context still
   * leased drops its mirrored cookies at once (`clearCookies`) and retires when its lease releases.
   */
  private retireAuthRotatedRuntimes(runId: string, persona: string): void {
    const prefix = `${runId}::persona:${persona}::`
    for (const entry of [...this.pooled.values()]) {
      if (!entry.key.startsWith(prefix)) continue
      entry.closeOnRelease = true
      if (entry.activeLeases === 0 && entry.active === null && entry.leaseQueue.length === 0) {
        void this.closePooledRuntime(entry).catch(() => undefined)
        continue
      }
      const mirrored: WireTapContext = entry.context
      // A context that rejects the clear is already marked to retire on release: it never serves another visit.
      void mirrored.clearCookies?.().catch(() => undefined)
    }
  }

  override async releaseRun(runId: string): Promise<number> {
    this.runAuthEpochs.get(runId)?.unsubscribe()
    this.runAuthEpochs.delete(runId)
    return super.releaseRun(runId)
  }

  override async close(): Promise<void> {
    for (const run of this.runAuthEpochs.values()) run.unsubscribe()
    this.runAuthEpochs.clear()
    return super.close()
  }

  /** Init scripts, guards, WireTap, the pooled page and its attestation binding / console / WebSocket capture. */
  private async instrumentPooledContext(
    context: PlaywrightContext,
    runtime: PooledRuntime,
    storageSeed: string | null,
  ): Promise<void> {
    await context.addInitScript(postMessageInstrumentationScript)
    await installScopedBrowserEgressGuards(context, () => {
      const grant = runtime.activeGrant
      if (!grant) return null
      return {
        grant,
        allowLocalLab: runtime.activeAllowLocalLab,
        assetScope: runtime.active?.assetScope,
      }
    })
    if (storageSeed) await context.addInitScript(storageSeed)

    await installWireTap(context, wireTapDeps, () => {
      const state = runtime.active,
        grant = runtime.activeGrant
      if (!state || !grant) return null
      const harvest = visitHarvestSites.get(state)
      return {
        broker: this.broker,
        grant,
        tier: state.tier,
        allowLocalLab: runtime.activeAllowLocalLab,
        assetScope: state.assetScope,
        pageOrigin: state.origin,
        persona: state.persona,
        validatedFetch: state.validatedFetch,
        brokerScope: {
          session: state.session,
          sessionGroupRole: state.sessionGroupRole as WireTapBrokerScope['sessionGroupRole'],
          csrfBind: state.csrfBind,
          runId: state.runId,
          assignmentId: state.assignmentId,
          traceId: state.traceId,
          ...(harvest?.harvestMode === 'safe_interactive'
            ? { jarIsolation: 'run_scoped' as const }
            : {}),
        },
        secrets: state.secrets,
        timeoutMs: 20_000,
        signal: state.signal ?? AbortSignal.timeout(25_000),
        xhrBodyBudget: state.xhrBodyBudget,
        readOnlyPrivileged: state.readOnlyPrivileged,
        ...(harvest
          ? {
              harvestMode: harvest.harvestMode,
              frameBudget: harvest.frameBudget,
              ...(harvest.onCapturedFrame ? { onCapturedFrame: harvest.onCapturedFrame } : {}),
              ...(harvest.onJsChunk ? { onJsChunk: harvest.onJsChunk } : {}),
            }
          : {}),
        onDenied: origin => {
          state.blockedOrigins.add(origin)
        },
        onRecord: (rec, ev) => recordPooledRequest(state, rec, ev),
      }
    })

    runtime.page = await context.newPage()
    this.poolStats.pagesCreated += 1
    // C-8: Register isolated-world host binding once per pooled page delegating to the active per-visit attestor.
    if (typeof runtime.page.exposeBinding === 'function') {
      await runtime.page.exposeBinding(
        this.visitHelpers.executionAttestationBinding,
        (source, rawNonce, rawSink) => {
          const attestor = runtime.activeAttestor
          if (!attestor) return { attested: false }
          return attestor.handleBindingCall(source, rawNonce, rawSink)
        },
      )
    }
    runtime.page.on('console', msg => {
      const state = runtime.active
      if (!state || state.consoleMessages.length >= 50) return
      const type = msg.type()
      if (type !== 'error' && type !== 'warning') return
      state.consoleMessages.push({ type, text: redact(msg.text(), state.secrets).slice(0, 500) })
    })
    runtime.page.on('pageerror', err => {
      const state = runtime.active
      if (!state || state.consoleMessages.length >= 50) return
      state.consoleMessages.push({
        type: 'error',
        text: redact(err.message || String(err), state.secrets).slice(0, 500),
      })
    })
    runtime.page.on('crash', () => {
      // A crashed renderer is never recycled: fail the active visit now, retire the runtime on release (or now if idle).
      runtime.closeOnRelease = true
      activeVisitCrashAborts
        .get(runtime)
        ?.abort(new Error('Pooled browser page crashed during the visit.'))
      if (runtime.activeLeases === 0) void this.closePooledRuntime(runtime)
    })
    if (this.options.captureWebSockets !== false) {
      runtime.cdp = await attachWebSocketCapture(context, runtime.page, runtime.sockets, [])
    }
  }

  protected async ensurePooledContext(
    browser: PlaywrightBrowserLike,
    req: BrowserVisitRequest,
    initialOrigin: string,
    bundle: BrowserSessionBundle | null,
    signal?: AbortSignal,
  ): Promise<PooledRuntime> {
    // H9: `initialOrigin` in the key keeps cookies/initScripts/storage per origin; the seed fingerprint retires pre-refresh
    // tokens and the persona auth epoch retires contexts minted before an auth rotation.
    const { key, storageSeed } = seededPoolKey(
      `${req.runId ?? 'default'}::${req.persona ? `persona:${req.persona}` : 'anonymous'}::${initialOrigin}`,
      bundle,
      initialOrigin,
      this.personaAuthEpoch(req.runId, req.persona),
    )
    const existing = this.pooled.get(key)
    if (existing && !existing.closed && !existing.closeOnRelease) {
      existing.lastUsed = Date.now()
      return existing
    }
    // H-24: Dedupe concurrent first-use creation with a promise map so no BrowserContext is orphaned.
    const pending = this.pooledPending.get(key)
    if (pending) {
      const created = await pending
      if (!created.closed && !created.closeOnRelease) return created
    }

    const createPromise = (async (): Promise<PooledRuntime> => {
      const ticket = this.beginPooledCreation(req.runId)
      let slotReserved = false
      try {
        await this.reservePoolCreationSlot(signal)
        slotReserved = true
        const activeBrowser = isBrowserConnected(browser) ? browser : await this.ensurePoolBrowser()
        const generation = this.poolGeneration
        const poolProxy = await this.ensurePoolProxy()
        const wireVault = new BrowserWirePlaceholderVault()
        const runtime: PooledRuntime = {
          key,
          runId: req.runId,
          origin: initialOrigin,
          context: undefined as unknown as PlaywrightContext,
          page: undefined as unknown as PlaywrightPage,
          proxyBinding: undefined as unknown as LoopbackProxyContextBinding,
          wireVault,
          sockets: new Map(),
          cdp: null,
          active: null,
          activeGrant: null,
          activeAllowLocalLab: false,
          activeAttestor: null,
          activeLeases: 0,
          leaseOwner: null,
          leaseQueue: [],
          closeOnRelease: false,
          closed: false,
          lastUsed: Date.now(),
        }

        const proxyBinding = registerPooledContextPolicy(
          poolProxy,
          runtime,
          this.options.proxyResolveHost,
        )
        runtime.proxyBinding = proxyBinding

        let context: PlaywrightContext
        try {
          context = await newHardenedBrowserContext(
            activeBrowser,
            scopedContextOptions(proxyBinding.proxyConfig, 'Kovo/6 pooled scoped inspector'),
          )
        } catch (err) {
          proxyBinding.unregister()
          wireVault.clear()
          throw err
        }
        runtime.context = context
        this.poolStats.contextsCreated += 1

        try {
          await this.instrumentPooledContext(context, runtime, storageSeed)
        } catch (err) {
          // Partial instrumentation never leaks: close the context/page, unregister the binding, clear the vault.
          await this.closePooledRuntime(runtime)
          throw err
        }
        await this.admitPooledRuntime(runtime, ticket, generation)
        this.retireStaleSeedRuntimes(key)
        slotReserved = false
        this.pooledCreating = Math.max(0, this.pooledCreating - 1)
        return runtime
      } finally {
        this.endPooledCreation(ticket)
        if (slotReserved) {
          this.pooledCreating = Math.max(0, this.pooledCreating - 1)
          this.notifyPoolSlotWaiters()
        }
      }
    })()

    this.pooledPending.set(key, createPromise)
    try {
      return await createPromise
    } finally {
      if (this.pooledPending.get(key) === createPromise) {
        this.pooledPending.delete(key)
      }
    }
  }

  /** Navigate the leased pooled page, settle, and run the optional non-destructive interactive traversal. */
  private async navigatePooledVisit(
    runtime: PooledRuntime,
    req: BrowserVisitRequest,
    state: PooledVisitState,
    timing: { started: number; timeoutMs: number },
  ): Promise<{ navResponse: { status(): number } | null }> {
    const { started, timeoutMs } = timing
    let navResponse: { status(): number } | null
    try {
      navResponse = await runtime.page.goto(state.targetHref, {
        waitUntil: 'domcontentloaded',
        timeout: Math.max(2_000, timeoutMs - (Date.now() - started)),
      })
    } catch (navErr) {
      if (state.primaryNavigationError instanceof Error) {
        throw state.primaryNavigationError
      }
      throw navErr
    }
    if (state.primaryNavigationError && state.exchanges.length === 0) {
      throw state.primaryNavigationError
    }
    const deadline = state.signal
    if (req.waitForNetworkIdle !== false) {
      await raceDeadline(
        waitForBrowserSettle(runtime.page, Math.max(500, timeoutMs - (Date.now() - started) - 250)),
        deadline,
      )
    } else if ((req.waitAfterLoadMs ?? 0) > 0) {
      await raceDeadline(
        runtime.page.waitForTimeout(Math.min(req.waitAfterLoadMs ?? 0, 5_000)),
        deadline,
      )
    }
    return { navResponse }
  }

  /** Acquire the pooled runtime + exclusive per-runtime lease (retrying once if it closed mid-wait). */
  private async leasePooledRuntime(
    browser: PlaywrightBrowserLike,
    req: BrowserVisitRequest,
    initialOrigin: string,
    bundle: BrowserSessionBundle | null,
    deadline: AbortSignal,
  ): Promise<{ runtime: PooledRuntime; leaseOwner: symbol }> {
    // Acquire pooled runtime + exclusive per-runtime lease (retrying once if an idle entry closed mid-wait
    // or the underlying Chromium disconnected and relaunched).
    let runtime = await this.ensurePooledContext(browser, req, initialOrigin, bundle, deadline)
    let leaseOwner: symbol
    try {
      leaseOwner = await this.acquireRuntimeLease(runtime, deadline)
    } catch (err) {
      if (runtime.closed && !deadline.aborted) {
        const freshBrowser = await this.ensurePoolBrowser()
        runtime = await this.ensurePooledContext(freshBrowser, req, initialOrigin, bundle, deadline)
        leaseOwner = await this.acquireRuntimeLease(runtime, deadline)
      } else {
        throw err
      }
    }
    return { runtime, leaseOwner }
  }

  /**
   * Visit a sequence of pages through one pooled Chromium and one BrowserContext per `(runId, persona, origin)`.
   * Contexts are leased per-visit with serialization protection, never evicting active contexts from
   * concurrent runs. Call `releaseRun(runId)` on run disposal to cleanly close that run's contexts.
   */
  async visitPages(
    requests: readonly BrowserVisitRequest[],
    grant: Grant,
    signal: AbortSignal,
  ): Promise<BrowserVisitResult[]> {
    const tier = assertBrowserTierEnabled(grant)
    if (!Array.isArray(requests) || requests.length === 0) return []
    const results: BrowserVisitResult[] = []
    const allowLocalLab = grantAllowsLocalLab(grant)
    const helpers = this.visitHelpers

    for (const req of requests) {
      signal.throwIfAborted()
      const browser = await this.ensurePoolBrowser()
      const { initialOrigin, targetUrl } = validateVisitTarget(
        req,
        grant,
        helpers.hasDestructiveInput,
      )
      if (req.selector !== undefined) validateSafeSelector(req.selector, initialOrigin, grant)
      validateVisitActions(
        boundedVisitActions(req.actions),
        initialOrigin,
        grant,
        helpers.hasDestructiveInput,
      )

      const started = Date.now()
      const timeoutMs = resolveVisitTimeoutMs(req)
      const crashAbort = new AbortController()
      const deadline = AbortSignal.any([signal, AbortSignal.timeout(timeoutMs), crashAbort.signal])
      const secrets = [...helpers.collectSecrets(req, grant), ...this.broker.getRegisteredSecrets()]
      const bundle = await this.resolveBundle(req, grant, initialOrigin)
      secrets.push(...collectBundleSecrets(bundle))
      const allowedOrigins = resolveBundleAllowedOrigins(grant, req.persona, initialOrigin)

      const { runtime, leaseOwner } = await this.leasePooledRuntime(
        browser,
        req,
        initialOrigin,
        bundle,
        deadline,
      )

      const attestor = helpers.createHostExecutionAttestor({
        nonce: req.attestationNonce,
        expectedOrigin: initialOrigin,
      })

      const state: PooledVisitState = {
        origin: initialOrigin,
        targetHref: targetUrl.href,
        ...(req.persona ? { persona: req.persona } : {}),
        ...(req.session ? { session: req.session } : {}),
        ...(req.sessionGroupRole ? { sessionGroupRole: req.sessionGroupRole } : {}),
        ...(req.csrfBind ? { csrfBind: req.csrfBind } : {}),
        ...(req.runId ? { runId: req.runId } : {}),
        ...(req.assignmentId ? { assignmentId: req.assignmentId } : {}),
        ...(req.traceId ? { traceId: req.traceId } : {}),
        tier,
        secrets,
        assetScope: this.assetScopeFor(req) ?? {},
        validatedFetch: null,
        exchanges: [],
        exchangeIds: [],
        xhrRequests: [],
        allRequests: [],
        xhrBodyBudget: { chars: 0 },
        blockedOrigins: new Set(),
        consoleMessages: [],
        primaryNavigationError: null,
        readOnlyPrivileged:
          tier <= 1 && req.readOnlyMode !== false ? { primaryHref: targetUrl.href } : null,
        ...(req.onExchange ? { onExchange: req.onExchange } : {}),
        signal: deadline,
      }
      visitHarvestSites.set(state, {
        harvestMode: effectiveHarvestMode(req.harvestMode, tier),
        frameBudget: { chars: 0 },
        ...(req.onCapturedFrame ? { onCapturedFrame: req.onCapturedFrame } : {}),
        ...(req.onJsChunk ? { onJsChunk: req.onJsChunk } : {}),
      })

      activeVisitCrashAborts.set(runtime, crashAbort)
      try {
        await hydrateContextSession(
          runtime.context,
          bundle,
          initialOrigin,
          runtime.wireVault,
          allowedOrigins,
        )
        runtime.active = state
        runtime.activeGrant = grant
        runtime.activeAllowLocalLab = allowLocalLab
        runtime.activeAttestor = attestor
        runtime.lastUsed = Date.now()
        runtime.sockets.clear()

        const { navResponse } = await this.navigatePooledVisit(runtime, req, state, {
          started,
          timeoutMs,
        })
        const snapshot = await capturePooledSnapshot(runtime.page, deadline)

        results.push(
          await assemblePooledVisitResult({
            page: runtime.page,
            snapshot,
            runtimeSecrets: [...secrets, ...this.broker.getRegisteredSecrets()],
            state,
            sockets: runtime.sockets,
            socketAttribution:
              req.persona || req.session || req.sessionBundle
                ? {
                    kind: 'session',
                    canCarryCredentials: socketOrigin =>
                      bundle !== null && !runtime.wireVault.hasPlaceholdersFor(socketOrigin),
                  }
                : { kind: 'anonymous' },
            initialOrigin,
            targetHref: targetUrl.href,
            navResponse,
            canaryToken: req.canaryToken ?? null,
            attestation: () => attestor.snapshot(),
            verifyTraceSinks: helpers.buildVerifiedTraceSinks,
            startedAt: started,
          }),
        )
      } catch (err) {
        // A deadline-abandoned page call may still be running in the renderer: retire the page, never recycle it.
        if (deadline.aborted) runtime.closeOnRelease = true
        throw err
      } finally {
        if (activeVisitCrashAborts.get(runtime) === crashAbort)
          activeVisitCrashAborts.delete(runtime)
        await this.releaseRuntimeLease(runtime, leaseOwner)
      }
    }
    return results
  }
}
