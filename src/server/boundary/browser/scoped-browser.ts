import { randomBytes } from 'node:crypto'
import { containsDestructivePayload } from '../../../replay-spec.ts'
import { constantTimeStringEqual } from '../../safety-primitives.ts'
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
import { filterCookiesForOrigin, originLockInitScript } from './session-seed.ts'
import type { NamedSecret } from '../../redact.ts'
import type {
  HostExecutionAttestor,
  PlaywrightBindingSource,
  BrowserExecutionAttestation,
  PlaywrightPage,
  BrowserDomSinkTrace,
  BrowserVisitRequest,
  BrowserSessionBundle,
  BrowserVisitResult,
  BrowserSessionStep,
  ScopedBrowserOptions,
} from './scoped-browser-types.ts'
import { isBrowserConnectPortAllowed } from './scoped-browser-launch-guards.ts'
import { classifyBrowserHttpRequest, isGrantedLoopbackOrigin } from './scoped-browser-request-policy.ts'
import { normalizeSeedBundle, personaSessionBundle } from './scoped-browser-session-bundle.ts'
import { ScopedBrowserPooledVisits } from './scoped-browser-pooled-visits.ts'
import { runIsolatedVisit } from './scoped-browser-isolated-visit.ts'
import type { IsolatedBrowserHost, ScopedBrowserVisitHelpers, VisitLoopbackProxyParams } from './scoped-browser-isolated-visit.ts'
import { runIsolatedSession } from './scoped-browser-isolated-session.ts'

export type {
  BrowserSameSiteFetchRequest,
  BrowserSessionBundle,
  AssetOriginScope,
  BrowserInteractiveAction,
  BrowserDomSinkTrace,
  BrowserActionOutcome,
  BrowserVisitRequest,
  BrowserSessionStep,
  BrowserFormSummary,
  BrowserXhrRecord,
  BrowserPostMessageSummary,
  BrowserSelectorResult,
  BrowserFetchResult,
  BrowserRedirectSummary,
  BrowserExecutionAttestation,
  BrowserVisitResult,
  PlaywrightBindingSource,
  PlaywrightCdpSession,
  PlaywrightBrowserLike,
  ScopedBrowserOptions,
  PlaywrightWebSocketRoute,
  HostExecutionAttestor,
  BrowserRequestClassification,
  BrowserPoolStats,
} from './scoped-browser-types.ts'
export {
  isBrowserConnectPortAllowed,
  installScopedBrowserEgressGuards,
  launchChromium,
  buildDomSinkHookScript,
} from './scoped-browser-launch-guards.ts'
export {
  BROWSER_HTTPONLY_COOKIE_PLACEHOLDER_PREFIX,
  BROWSER_AUTH_HEADER_PLACEHOLDER_PREFIX,
  BrowserWirePlaceholderVault,
} from './scoped-browser-wire-vault.ts'
export {
  resolvePersonaForBrowserRequest,
  isAssetOriginAllowed,
  isReadOnlyGraphqlOperation,
  classifyBrowserHttpRequest,
} from './scoped-browser-request-policy.ts'
export { waitForBrowserSettle } from './scoped-browser-context-capture.ts'
export type { BrowserWebSocketFrame, BrowserWebSocketRecord } from './scoped-browser-context-capture.ts'
export { formatChromiumSandboxError, isChromiumSandboxFailure, isInsecureNoSandboxEnabled }
export type { PlaywrightChromiumLaunchOptions }
export { filterCookiesForOrigin, originLockInitScript }
export { personaSessionBundle }

/** A cookie lifted from a persona session bundle; `httpOnly` is preserved for real hydration. */
export interface BrowserSeedCookie {
  name: string
  value: string
  domain: string
  path: string
  secure?: boolean
  httpOnly?: boolean
  sameSite?: 'Strict' | 'Lax' | 'None'
  expires?: number
}

// ---------------------------------------------------------------------------------------------
// C-8: Host-minted isolated-world callback attestation (`page.exposeBinding`)
// ---------------------------------------------------------------------------------------------

/** Host-registered Playwright `page.exposeBinding` callback name for isolated execution attestation. */
export const KOVO_EXECUTION_ATTESTATION_BINDING = '__kovoAttestExecution'

const ATTESTATION_SINK_TAG_RE = /^[A-Za-z0-9_.:-]{1,64}$/

/** `url()` of a Playwright frame / page handle, or `''` when the handle exposes none. */
function handleUrl(handle: unknown): string {
  if (typeof handle !== 'object' || handle === null || !('url' in handle)) return ''
  if (typeof handle.url !== 'function') return ''
  const raw: unknown = handle.url()
  return typeof raw === 'string' ? raw : ''
}

/** A Playwright frame's `parentFrame()`, or `null` for a main frame / a handle without one. */
function parentFrameOf(frame: unknown): unknown {
  if (typeof frame !== 'object' || frame === null || !('parentFrame' in frame)) return null
  if (typeof frame.parentFrame !== 'function') return null
  const parent: unknown = frame.parentFrame()
  return parent ?? null
}

/** C-8 binding-call frame origin: `unnamed` = the source names no frame URL at all (legacy unbound callers). */
type BindingFrameOrigin =
  | { readonly kind: 'origin'; readonly origin: string }
  | { readonly kind: 'opaque' }
  | { readonly kind: 'unnamed' }

/**
 * The http(s) origin a C-8 binding call executes in. An http(s) frame: its own origin. A `blob:` frame: the creator
 * origin embedded in the blob URL (`blob:null/...` stays opaque). An `about:srcdoc` / `about:blank` frame inherits the
 * nearest ancestor's origin (walking `parentFrame()`, then the page URL). A `data:` frame (or any other scheme) runs in
 * an opaque origin by spec and derives none, so it can never attest the parent page's origin.
 */
function bindingFrameOrigin(source: PlaywrightBindingSource | undefined): BindingFrameOrigin {
  let frame: unknown = source?.frame
  let url = handleUrl(frame)
  if (!url) return { kind: 'unnamed' }
  const seen = new Set<unknown>()
  for (;;) {
    if (/^(?:https?|blob):/i.test(url)) {
      let origin = 'null'
      try {
        origin = new URL(url).origin
      } catch {
        return { kind: 'opaque' }
      }
      return /^https?:\/\//.test(origin) ? { kind: 'origin', origin } : { kind: 'opaque' }
    }
    if (!/^about:/i.test(url)) return { kind: 'opaque' }
    seen.add(frame)
    const parent = parentFrameOf(frame)
    const next = parent !== null && !seen.has(parent) ? parent : source?.page
    if (next === undefined || next === null || seen.has(next)) return { kind: 'opaque' }
    frame = next
    url = handleUrl(next)
  }
}

/** Mint a cryptographically random per-probe nonce on the host (never deterministic). */
export function mintExecutionAttestationNonce(): string {
  return `kovo_att_${randomBytes(16).toString('hex')}`
}

/**
 * Create a per-probe host-owned execution attestor. Client-side `console`, `document.title`,
 * DOM markers, and main-world global flags (`window.__kovoDomCanary`, `Object.prototype.*`)
 * can never flip `verified` without presenting the exact host-minted nonce through `exposeBinding`.
 */
export function createHostExecutionAttestor(options: {
  nonce?: string | undefined
  bindingName?: string
  expectedOrigin?: string | null
} = {}): HostExecutionAttestor {
  const providedNonce = typeof options.nonce === 'string' && options.nonce.trim().length >= 16
    ? options.nonce.trim()
    : null
  const nonce = providedNonce ?? mintExecutionAttestationNonce()
  const bindingName = options.bindingName && /^[A-Za-z_][A-Za-z0-9_]{0,63}$/.test(options.bindingName)
    ? options.bindingName
    : KOVO_EXECUTION_ATTESTATION_BINDING
  let expectedOrigin: string | null = null
  if (options.expectedOrigin) {
    try {
      expectedOrigin = new URL(options.expectedOrigin).origin
    } catch {
      expectedOrigin = null
    }
  }

  let verified = false
  let callbackCount = 0
  let rejectedAttempts = 0
  let frameOrigin: string | null = null
  let attestedAt: number | null = null
  const attestedSinks: string[] = []

  const handleBindingCall = (
    source: PlaywrightBindingSource | undefined,
    rawNonce: unknown,
    rawSink?: unknown,
  ): { attested: boolean } => {
    if (typeof rawNonce !== 'string' || !rawNonce || !constantTimeStringEqual(rawNonce, nonce)) {
      rejectedAttempts += 1
      return { attested: false }
    }
    const frame = bindingFrameOrigin(source)
    // A named frame with no derivable http(s) origin (opaque `data:` / `blob:null`) or a foreign one never attests.
    if (
      frame.kind === 'opaque' ||
      (frame.kind === 'origin' && expectedOrigin !== null && frame.origin !== expectedOrigin)
    ) {
      rejectedAttempts += 1
      return { attested: false }
    }
    const observedOrigin = frame.kind === 'origin' ? frame.origin : null
    verified = true
    callbackCount += 1
    attestedAt ??= Date.now()
    if (observedOrigin) frameOrigin = observedOrigin
    const sinkTag = typeof rawSink === 'string' && ATTESTATION_SINK_TAG_RE.test(rawSink)
      ? rawSink
      : 'binding:attested'
    if (attestedSinks.length < 32 && !attestedSinks.includes(sinkTag)) {
      attestedSinks.push(sinkTag)
    }
    return { attested: true }
  }

  const snapshot = (): BrowserExecutionAttestation => ({
    nonce,
    bindingName,
    verified,
    callbackCount,
    rejectedAttempts,
    attestedSinks: [...attestedSinks],
    frameOrigin,
    attestedAt,
  })

  return {
    nonce,
    bindingName,
    handleBindingCall,
    async attachToPage(page: PlaywrightPage): Promise<boolean> {
      if (typeof page.exposeBinding !== 'function') return false
      await page.exposeBinding(bindingName, (source, rawNonce, rawSink) =>
        handleBindingCall(source, rawNonce, rawSink))
      return true
    },
    snapshot,
    verifySinks(input = {}): string[] {
      return buildVerifiedTraceSinks({
        attestation: snapshot(),
        executedSentinels: input.executedSentinels,
        title: input.title,
        domSinkTraces: input.domSinkTraces,
      })
    },
  }
}

/**
 * C-8: Build verified `trace.sinks` strictly from host-attested `exposeBinding` callbacks.
 * Never maps unverified `executedSentinels`, `document.title`, `console` messages, or
 * main-world global flags into `trace.sinks` without a matching host-minted binding callback nonce.
 */
export function buildVerifiedTraceSinks(input: {
  attestation: BrowserExecutionAttestation | null | undefined
  executedSentinels?: readonly string[] | undefined
  title?: string | null | undefined
  domSinkTraces?: readonly BrowserDomSinkTrace[] | undefined
}): string[] {
  const att = input.attestation
  if (!att || att.verified !== true || att.callbackCount < 1 || !att.nonce || att.nonce.length < 16) {
    return []
  }
  const sinks = new Set<string>()
  for (const tag of att.attestedSinks) {
    if (typeof tag === 'string' && ATTESTATION_SINK_TAG_RE.test(tag)) sinks.add(tag)
  }
  if (sinks.size === 0) sinks.add('binding:attested')

  // Only include executedSentinels that explicitly match the host-minted binding nonce
  // AND only after the host binding callback itself has already verified the nonce.
  for (const sentinel of input.executedSentinels ?? []) {
    if (typeof sentinel !== 'string' || !sentinel) continue
    if (constantTimeStringEqual(sentinel, att.nonce)) {
      sinks.add('sentinel:attested')
      continue
    }
    const colonIdx = sentinel.lastIndexOf(':')
    if (colonIdx > 0) {
      const prefix = sentinel.slice(0, colonIdx)
      const suffix = sentinel.slice(colonIdx + 1)
      if (constantTimeStringEqual(suffix, att.nonce) && ATTESTATION_SINK_TAG_RE.test(prefix)) {
        sinks.add(`sentinel:${prefix}`)
      }
    }
  }
  return [...sinks]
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

/** Facade-pinned helpers handed to the visit/session sub-modules (they stay here: path-keyed clone/test pins). */
const SCOPED_BROWSER_VISIT_HELPERS: ScopedBrowserVisitHelpers = Object.freeze({
  hasDestructiveInput,
  collectSecrets,
  createHostExecutionAttestor,
  buildVerifiedTraceSinks,
  executionAttestationBinding: KOVO_EXECUTION_ATTESTATION_BINDING,
})

export class ScopedBrowser extends ScopedBrowserPooledVisits implements AsyncDisposable {
  protected get visitHelpers(): ScopedBrowserVisitHelpers {
    return SCOPED_BROWSER_VISIT_HELPERS
  }

  protected async ensurePoolProxy(): Promise<EgressLoopbackProxy> {
    this.assertPoolOpen()
    if (this.poolProxy) return this.poolProxy
    if (!this.poolProxyLaunch) {
      this.poolProxyLaunch = (async () => {
        try {
          // C5: The shared loopback proxy itself fails closed on default credentials; every pooled
          // BrowserContext registers its own random Proxy-Authorization credential + isolated policy
          // via `registerContextPolicy` so concurrent contexts NEVER union `allowLocalLab` or origins!
          const proxy = await EgressGateway.createLoopbackProxy({
            allowLocalLab: false,
            allowOrigin: () => ({
              allowed: false,
              reason: 'Pooled browser proxy requires per-context Proxy-Authorization credentials.',
            }),
            ...(this.options.proxyResolveHost ? { resolveHost: this.options.proxyResolveHost } : {}),
          })
          // close() may have outlived its in-flight settle deadline while the proxy was binding:
          // never publish (and leak) a proxy into a disposed pool.
          try {
            this.assertPoolOpen()
          } catch (err) {
            await proxy.close()
            throw err
          }
          this.poolProxy = proxy
          return proxy
        } catch (err) {
          this.poolProxyLaunch = null
          throw err
        }
      })()
    }
    return await this.poolProxyLaunch
  }

  private async createVisitLoopbackProxy(params: VisitLoopbackProxyParams): Promise<EgressLoopbackProxy> {
    const { grant, tier, allowLocalLab, assetScope, wireVault, getBlockedOrigins } = params
    return await EgressGateway.createLoopbackProxy({
      allowLocalLab,
      // Same exact-origin loopback rule the WireTap classifier admits (no local-lab needed for a granted port).
      allowLoopbackOrigin: origin => isGrantedLoopbackOrigin(origin, o => grant.canRead(o)),
      // B5 rebind guard: only granted target origins (never asset/third-party names) may resolve non-public.
      allowLocalLabOrigin: origin => grant.canRead(origin),
      ...(grant.scopePolicy ? { scopePolicy: grant.scopePolicy } : {}),
      allowConnectPort: (port, hostname) => isBrowserConnectPortAllowed({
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
            url: url.href.replace(/^https:/i, 'http:'),
            tier,
            canRead: o => grant.canRead(o),
            allowLocalLab,
            assetScope,
            scopePolicy: grant.scopePolicy,
          })
          if (httpDecision.allowed) return true
        }
        return { allowed: false, reason: decision.reason ?? `Browser proxy denied origin "${origin}".` }
      },
      ...(wireVault
        ? {
            transformRequestHeaders: (url, headers) =>
              wireVault.substituteWireHeaders(url, headers, origin => grant.canRead(origin)),
          }
        : {}),
      ...(this.options.proxyResolveHost ? { resolveHost: this.options.proxyResolveHost } : {}),
      onDenied: event => {
        if (event.origin) getBlockedOrigins().add(event.origin)
        try { grant.audit('denied', event.origin || event.url) } catch { /* ignore */ }
      },
    })
  }

  protected async resolveBundle(req: BrowserVisitRequest, grant: Grant, origin: string): Promise<BrowserSessionBundle | null> {
    if (req.sessionBundle) return normalizeSeedBundle(req.sessionBundle)
    // v6-auth: composite bundle (HttpOnly cookies, headers, persisted web storage) is the default
    // seeding source; legacy `headerType`/`value` sessions still resolve through the same helper.
    const fromVault = personaSessionBundle(grant, req.persona, origin)
    if (fromVault) return fromVault
    if (this.options.resolveSessionBundle && req.persona) {
      try {
        const resolved = await this.options.resolveSessionBundle(req.persona, origin)
        const bundle = normalizeSeedBundle(resolved)
        if (bundle) return bundle
      } catch {
        // No bundle available; context is seeded with broker jar cookies only.
      }
    }
    return null
  }

  private isolatedHost(): IsolatedBrowserHost {
    return {
      broker: this.broker,
      options: this.options,
      helpers: SCOPED_BROWSER_VISIT_HELPERS,
      assetScopeFor: req => this.assetScopeFor(req),
      createVisitLoopbackProxy: params => this.createVisitLoopbackProxy(params),
    }
  }

  /** One-shot isolated visit: dedicated Chromium + context behind a per-visit loopback proxy, torn down after. */
  async visitPage(req: BrowserVisitRequest, grant: Grant, signal: AbortSignal): Promise<BrowserVisitResult> {
    return await runIsolatedVisit(this.isolatedHost(), req, grant, signal)
  }

  /** Multi-step isolated session (fresh context per contiguous step group, fresh C-8 attestor per step). */
  async runBrowserSession(
    steps: readonly BrowserSessionStep[],
    grant: Grant,
    signal: AbortSignal,
  ): Promise<BrowserVisitResult[]> {
    return await runIsolatedSession(this.isolatedHost(), steps, grant, signal)
  }
}
