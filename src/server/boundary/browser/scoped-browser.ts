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
  BindingRuntimeOrigin,
  BrowserAttestedCallback,
  HostExecutionAttestor,
  PlaywrightBindingSource,
  BrowserExecutionAttestation,
  PlaywrightPage,
  BrowserDomSinkTrace,
  BrowserVisitRequest,
  AssetOriginScope,
  BrowserVisitResult,
  ScopedBrowserOptions,
} from './scoped-browser-types.ts'
import { isBrowserConnectPortAllowed } from './scoped-browser-launch-guards.ts'
import { classifyBrowserHttpRequest, isGrantedLoopbackOrigin } from './scoped-browser-request-policy.ts'
import { runIsolatedVisit } from './scoped-browser-isolated-visit.ts'
import type { IsolatedBrowserHost, ScopedBrowserVisitHelpers, VisitLoopbackProxyParams } from './scoped-browser-isolated-visit.ts'

export type {
  BrowserSameSiteFetchRequest,
  BrowserSessionBundle,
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
  BindingRuntimeOrigin,
  BrowserVisitResult,
  PlaywrightBindingSource,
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
export { formatChromiumSandboxError, isChromiumSandboxFailure, isInsecureNoSandboxEnabled }
export type { PlaywrightChromiumLaunchOptions }
export { filterCookiesForOrigin, originLockInitScript }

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

/**
 * Per-visit ceiling on recorded attested sink tags AND verified callback tuples (the attestor's sink ceiling); overflow
 * is surfaced as `callbackCount > callbacks.length`, never dropped silently.
 */
const ATTESTATION_SINK_CEILING = 32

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
 * an opaque origin by spec and derives none, so it can never attest the parent page's origin. URL evidence alone cannot
 * see sandbox flags (a sandboxed srcdoc / CSP-sandboxed document still names the parent / target origin), so it only
 * bounds the attested runtime origin ({@link callbackOrigin}).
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

/** A canonical http(s) serialized origin (`self.origin` of a tuple origin); `"null"` / any other scheme is opaque. */
function isHttpOrigin(origin: string): boolean {
  try {
    const url = new URL(origin)
    return (url.protocol === 'http:' || url.protocol === 'https:') && url.origin === origin
  } catch {
    return false
  }
}

/**
 * Host-side read of the invoking frame's executing-context origin (`self.origin`): unlike the URL, it is `"null"` for
 * `<iframe sandbox="allow-scripts">` (incl. `about:srcdoc`) and `CSP: sandbox allow-scripts` documents. A detached /
 * navigated frame (the read throws) is `unreadable` and fails the callback closed.
 */
async function readRuntimeOrigin(
  frame: { evaluate(expression: string): Promise<unknown> },
): Promise<BindingRuntimeOrigin> {
  let origin: unknown
  try {
    origin = await frame.evaluate('self.origin')
  } catch {
    return { kind: 'unreadable' }
  }
  return typeof origin === 'string' ? { kind: 'attested', origin } : { kind: 'unreadable' }
}

type CallbackOrigin =
  | { readonly kind: 'rejected' }
  | { readonly kind: 'accepted'; readonly origin: string | null; readonly runtimeOrigin: string | null }

const REJECTED: CallbackOrigin = { kind: 'rejected' }

/**
 * The origin a nonce-matched C-8 callback attests. The URL walk must not name an opaque / foreign origin; the runtime
 * reading must be an http(s) origin agreeing with it (`"null"` = sandboxed/opaque execution never attests). A source
 * frame exposing `evaluate` (every real Playwright frame) without a reading fails closed; only a structural handle
 * with no `evaluate` settles on URL evidence alone (`runtimeOrigin: null`).
 */
function callbackOrigin(
  source: PlaywrightBindingSource | undefined,
  runtime: BindingRuntimeOrigin | undefined,
  expectedOrigin: string | null,
): CallbackOrigin {
  const structural = bindingFrameOrigin(source)
  if (structural.kind === 'opaque') return REJECTED
  if (runtime === undefined && typeof source?.frame?.evaluate === 'function') return REJECTED
  if (runtime?.kind === 'unreadable') return REJECTED
  const runtimeOrigin = runtime?.kind === 'attested' ? runtime.origin : null
  if (runtimeOrigin !== null && !isHttpOrigin(runtimeOrigin)) return REJECTED
  if (runtimeOrigin !== null && structural.kind === 'origin' && structural.origin !== runtimeOrigin) {
    return REJECTED
  }
  const origin = runtimeOrigin ?? (structural.kind === 'origin' ? structural.origin : null)
  if (origin !== null && expectedOrigin !== null && origin !== expectedOrigin) return REJECTED
  return { kind: 'accepted', origin, runtimeOrigin }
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
  const callbacks: BrowserAttestedCallback[] = []

  const nonceMatches = (rawNonce: unknown): boolean =>
    typeof rawNonce === 'string' && rawNonce.length > 0 && constantTimeStringEqual(rawNonce, nonce)

  const handleBindingCall = (
    source: PlaywrightBindingSource | undefined,
    rawNonce: unknown,
    rawSink?: unknown,
    runtime?: BindingRuntimeOrigin,
  ): { attested: boolean } => {
    if (!nonceMatches(rawNonce)) {
      rejectedAttempts += 1
      return { attested: false }
    }
    // Opaque (sandboxed `"null"`, `data:`, `blob:null`), unreadable, disagreeing, or foreign execution never attests.
    const origin = callbackOrigin(source, runtime, expectedOrigin)
    if (origin.kind === 'rejected') {
      rejectedAttempts += 1
      return { attested: false }
    }
    const at = Date.now()
    verified = true
    callbackCount += 1
    // `frameOrigin` and `attestedAt` always name the SAME callback (no first-timestamp / last-origin drift).
    if (frameOrigin === null && origin.origin !== null) {
      frameOrigin = origin.origin
      attestedAt = at
    }
    attestedAt ??= at
    if (callbacks.length < ATTESTATION_SINK_CEILING) {
      callbacks.push({ frameUrl: handleUrl(source?.frame), runtimeOrigin: origin.runtimeOrigin, attestedAt: at })
    }
    const sinkTag = typeof rawSink === 'string' && ATTESTATION_SINK_TAG_RE.test(rawSink)
      ? rawSink
      : 'binding:attested'
    if (attestedSinks.length < ATTESTATION_SINK_CEILING && !attestedSinks.includes(sinkTag)) {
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
    callbacks: callbacks.map(c => ({ ...c })),
  })

  return {
    nonce,
    bindingName,
    handleBindingCall,
    async attachToPage(page: PlaywrightPage): Promise<boolean> {
      if (typeof page.exposeBinding !== 'function') return false
      await page.exposeBinding(bindingName, (source, rawNonce, rawSink) => {
        const frame = source?.frame
        // A wrong nonce rejects before any frame read; a structural handle with no `evaluate` settles synchronously.
        if (!nonceMatches(rawNonce) || typeof frame?.evaluate !== 'function') {
          return handleBindingCall(source, rawNonce, rawSink)
        }
        const evaluate = frame.evaluate.bind(frame)
        return readRuntimeOrigin({ evaluate }).then(runtime =>
          handleBindingCall(source, rawNonce, rawSink, runtime))
      })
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

/** Broker-proxied browser: every visit is one-shot isolated (dedicated Chromium + context, torn down after). */
export class ScopedBrowser {
  private readonly broker: RequestBroker
  private readonly options: ScopedBrowserOptions
  /** In-flight isolated visits (each owns a Chromium + loopback proxy); entries leave the set when the visit settles. */
  private readonly inFlight = new Map<AbortController, Promise<unknown>>()
  private closed = false

  constructor(broker: RequestBroker, options: ScopedBrowserOptions = {}) {
    this.broker = broker
    this.options = options
  }

  private assetScopeFor(req: Pick<BrowserVisitRequest, 'assetOrigins'>): AssetOriginScope | undefined {
    const origins = [...(this.options.assetOrigins ?? []), ...(req.assetOrigins ?? [])]
    if (origins.length === 0 && !this.options.assetOriginAllowlist) return undefined
    return {
      ...(origins.length > 0 ? { origins } : {}),
      ...(this.options.assetOriginAllowlist ? { allowlist: this.options.assetOriginAllowlist } : {}),
    }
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
    if (this.closed) throw new Error('ScopedBrowser was closed; no new browser visit can start.')
    const owner = new AbortController()
    const visit = runIsolatedVisit(this.isolatedHost(), req, grant, AbortSignal.any([signal, owner.signal]))
    this.inFlight.set(owner, visit)
    try {
      return await visit
    } finally {
      this.inFlight.delete(owner)
    }
  }

  /**
   * Owner teardown (`Execution.stop()`): rejects new visits, aborts every in-flight visit (its abort handler closes
   * that visit's Chromium + loopback proxy) and waits for them to settle. Idempotent.
   */
  async close(): Promise<void> {
    this.closed = true
    const visits = [...this.inFlight]
    this.inFlight.clear()
    for (const [owner] of visits) owner.abort(new Error('ScopedBrowser was closed during an in-flight visit.'))
    await Promise.allSettled(visits.map(([, visit]) => visit))
  }
}
