/**
 * C14 Wave 2A: the ONE scoped-browser WireTap.
 *
 * Every Playwright context the scoped browser creates (pooled visits, one-shot inspections, multi-step
 * sessions) installs exactly one `context.route('**\/*')` handler through {@link installWireTap}. Each
 * intercepted request is:
 *   1. decoded into its canonical Operation IR intent (`decodeOperationIntent`, read-only over
 *      `decodeProtocolRequest` + `mintOperationKey`) BEFORE any policy evaluation;
 *   2. answered locally when it is a hash-only Apollo APQ request at Tier 1 (`PersistedQueryNotFound`
 *      negotiation, so Apollo re-sends the full document for the strict read-only parser);
 *   3. classified by the site's canonical browser classifier, then by the `readOnlyPrivileged` guard for
 *      persona-backed read-only exploration;
 *   4. sent strictly through `RequestBroker` (zero direct egress) or aborted with `blockedbyclient`;
 * and recorded as ONE shape-only Operation Ledger row keyed on its TRUE origin (`parsedUrl.origin`) for sent,
 * negotiated, denied, and broker-failed outcomes alike.
 *
 * The module also owns the router-history init script (`pushState` / `replaceState` / `hashchange` /
 * `popstate` capture) and the 64-bit {@link affordanceFingerprint} used as the ledger `stateId`.
 */
import { createHash } from 'node:crypto'
import type { CsrfBind } from '../../../replay-spec.ts'
import { classifyApqTier1Negotiation, evaluateReadOnlyPrivilegedGuard } from '../../core/scope/policy.ts'
import type { OperationDisposition } from '../../core/discovery/operation-ledger-types.ts'
import { redact, SENSITIVE_HTTP_HEADER_RE } from '../../redact.ts'
import { BROKER_RESPONSE_BODY_HARD_MAX_BYTES } from '../../run-safety-budgets.ts'
import type { NamedSecret } from '../../redact.ts'
import { decodeOperationIntent, operationLedgerForRun } from '../ledger/operation-ledger.ts'
import { BrokerCircuitOpen, BrokerDenied } from '../transport/broker.ts'
import type { BrokerExchangeResult, Grant, RequestBroker } from '../transport/broker.ts'
import type { AdmissionBudgetReasonCode } from '../transport/request-admission.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type {
  AssetOriginScope, BrowserSeedCookie, classifyBrowserHttpRequest, resolvePersonaForBrowserRequest,
} from './scoped-browser.ts'
import type { BrowserHarvestMode } from './scoped-browser-types.ts'
import { isFrameworkRpcPost } from './scoped-browser-request-policy.ts'
import { BROWSER_PLACEHOLDER_MARKER } from './scoped-browser-wire-vault.ts'
import { alignSeedCookieDomain, toPlaywrightSeedCookie } from './session-seed.ts'

/** Per-visit ceiling for captured XHR/fetch JSON bodies used by route-map/navigation discovery. */
const maxXhrBodyCharsPerVisit = 262_144
/** Per-response ceiling; route maps and config tables are small, listings can be large. */
const maxXhrBodyCharsPerRecord = 65_536
const forbiddenBrowserForwardHeaders = /^(?:authorization|proxy-authorization|cookie|host|content-length|transfer-encoding|connection|accept-encoding|sec-fetch-.*|sec-ch-.*)$/i
/** Passive sub-resources never carry an operation; the ledger records operation-bearing requests only. */
const STATIC_RESOURCE_TYPES = new Set(['image', 'stylesheet', 'font', 'media', 'script', 'manifest', 'texttrack'])
/** Read-only-gate denials a bundle-verified APQ hash may clear (never scope / origin / protocol denials). */
const APQ_PASS_OVERRIDABLE_REASONS = new Set(['tier_too_low', 'readonly_environment'])
/** Captured-frame ceilings (structural sink): per-frame request / response body chars and per-visit total. */
const frameRequestBodyChars = 16_384
const frameResponseBodyChars = 65_536
const frameCharsPerVisit = 1_048_576
/** Per-chunk ceiling for same-grant script bodies forwarded to the chunk sink. */
const jsChunkChars = 524_288
// kovo-cap: physical:BROWSER_STATIC_CHUNK_CACHE — per-run immutable same-origin script entries / total body chars.
const STATIC_CHUNK_CACHE_ENTRIES = 512
// kovo-cap: physical:BROWSER_STATIC_CHUNK_CACHE
const STATIC_CHUNK_CACHE_CHARS = 33_554_432
/** Textual response media types worth forwarding (JSON, RSC Flight `text/x-component`, HTML, plain text). */
const capturableResponseMediaRe = /json|x-component|text\/|javascript|graphql/i
const APQ_NOT_FOUND_BODY = JSON.stringify({ errors: [{ message: 'PersistedQueryNotFound', extensions: { code: 'PERSISTED_QUERY_NOT_FOUND' } }] })

export interface WireTapRoute {
  request(): { url(): string; method(): string; headers(): Record<string, string>; postData(): string | null; resourceType(): string }
  abort(errorCode?: string): Promise<void>
  fulfill(response: { status?: number; headers?: Record<string, string>; contentType?: string; body?: string | Buffer }): Promise<void>
}

export interface WireTapContext {
  addInitScript(script: string): Promise<void>
  route(url: string, handler: (route: WireTapRoute) => Promise<void> | void): Promise<void>
  addCookies?(cookies: BrowserSeedCookie[]): Promise<void>
  /** Playwright `BrowserContext.clearCookies`: by name (jar-deleted cookie) or all (persona auth epoch rotated). */
  clearCookies?(filter?: { name: string }): Promise<void>
}

/** Canonical classifier + persona resolver, injected by `scoped-browser.ts` (keeps the import graph acyclic). */
export interface WireTapDeps {
  readonly classify: typeof classifyBrowserHttpRequest
  readonly resolvePersona: typeof resolvePersonaForBrowserRequest
}

/** Shape-only browser request record (structurally a `BrowserXhrRecord`). */
export interface WireTapRecord {
  method: string
  url: string
  origin: string
  resourceType: string
  status: number | null
  mediaType?: string
  bodyPreview?: string
  /** The preview was cut by the per-record cap or skipped because the per-visit preview budget was spent. */
  bodyPreviewTruncated?: boolean
}

/** Operation-bearing wire frame with request body + non-credential headers + bounded response body (redacted). */
export interface WireTapCapturedFrame {
  readonly method: string
  readonly url: string
  readonly origin: string
  readonly resourceType: string
  readonly persona: string | null
  /** Non-credential request headers (lower-cased names), e.g. `next-action`, `x-trpc-source`, `rsc`, tenant ids. */
  readonly requestHeaders: Readonly<Record<string, string>>
  readonly requestBody: string | null
  readonly requestBodyTruncated: boolean
  readonly status: number
  readonly mediaType: string
  /** Response headers (lower-cased names); credential-bearing header values are replaced, the rest redacted. */
  readonly responseHeaders: Readonly<Record<string, string>>
  readonly responseBody: string | null
  readonly responseBodyTruncated: boolean
  /** Operation IR decoded a non-REST protocol POST (server action / tRPC / GraphQL / JSON-RPC). */
  readonly frameworkRpc: boolean
  /** ISO-8601 host timestamp the exchange completed at. */
  readonly capturedAt: string
}

/** Same-grant script chunk body (redacted, bounded) for route / action-id discovery. */
export interface WireTapJsChunk {
  readonly url: string
  readonly origin: string
  readonly status: number
  readonly body: string
  readonly truncated: boolean
  /** Document that loaded the chunk (request `Referer`, else the visit's page origin root); redacted. */
  readonly pageUrl: string
}

export interface WireTapEvent {
  /** Present when the site installed a capture sink and the request was operation-bearing. */
  readonly frame?: WireTapCapturedFrame
  readonly url: URL
  /** Broker exchange; `null` when the broker failed / denied the request. */
  readonly exchange: BrokerExchangeResult | null
  readonly assetHydration: boolean
  readonly error?: unknown
}

/** Call sites forward step fields verbatim; `undefined` means "absent" and is stripped before the broker call. */
export interface WireTapBrokerScope {
  readonly session?: string | undefined
  readonly sessionGroupRole?: 'setup' | 'control' | 'probe' | 'cleanup' | undefined
  readonly csrfBind?: CsrfBind | undefined
  readonly runId?: string | undefined
  readonly assignmentId?: string | undefined
  readonly traceId?: string | undefined
  /** `run_scoped`: baseline persona jar shared across assignments of the run (safe-interactive harvesting). */
  readonly jarIsolation?: 'isolated' | 'run_scoped'
}

/** A held broker quiesce lease: the barrier worker that opened it + its explicit token (never ambient state). */
export interface BrowserQuiesceHold {
  readonly workerId: string
  readonly leaseToken: string
}

/**
 * Origin quiesce admission of one browser subrequest (`kovo.http` / `kovo.ws` parity): `round_lease` re-enters the held
 * `EXCLUSIVE_PROVE` lease of the proof round the visit runs for (its worker + token), so the round's own page never
 * waits out the round's hold; `hop_lease` enters on the broker's own per-hop lease (yielding to every foreign hold).
 */
export type BrowserHopQuiesce =
  | { readonly kind: 'hop_lease' }
  | { readonly kind: 'round_lease'; readonly hold: BrowserQuiesceHold }

/** Resolves the admission of a subrequest to `origin` (a proof round's lease there, else a broker hop lease). */
export type BrowserQuiesceOf = (origin: string) => Promise<BrowserHopQuiesce>

/** The admission of a visit made on behalf of no proof round: every subrequest enters on a broker hop lease. */
export const HOP_LEASE_ONLY: BrowserQuiesceOf = () => Promise.resolve({ kind: 'hop_lease' })

/** Broker request fields of an admission: a round lease rides its worker (the barrier refuses any other) and token. */
function brokerLeaseOf(quiesce: BrowserHopQuiesce): { readonly assignmentId?: string; readonly leaseToken?: string } {
  switch (quiesce.kind) {
    case 'hop_lease':
      return {}
    case 'round_lease':
      return { assignmentId: quiesce.hold.workerId, leaseToken: quiesce.hold.leaseToken }
    default:
      return assertNever(quiesce, 'BrowserHopQuiesce')
  }
}

/** {@link WireTapBrokerScope} after its `undefined` entries are stripped (the broker request shape). */
type DefinedBrokerScope = { readonly [K in keyof WireTapBrokerScope]?: Exclude<WireTapBrokerScope[K], undefined> }

/** Everything one intercepted request needs from its call site, resolved at interception time. */
export interface WireTapSite {
  readonly broker: RequestBroker
  readonly grant: Grant
  readonly tier: number
  readonly allowLocalLab: boolean
  readonly assetScope: AssetOriginScope | undefined
  readonly pageOrigin: string
  readonly persona: string | undefined
  readonly validatedFetch?: { origin: string; credentials: 'include' | 'same-origin' | 'omit' } | null
  readonly brokerScope: WireTapBrokerScope
  /** Every subrequest's origin quiesce admission: a proof round's held lease ({@link HOP_LEASE_ONLY} outside a round). */
  readonly quiesceOf: BrowserQuiesceOf
  /** Redaction set for records, ledger rows, and the broker request. */
  readonly secrets: NamedSecret[]
  /** Collector for mirrored jar-cookie values (defaults to `secrets`). */
  readonly jarSecrets?: NamedSecret[]
  readonly timeoutMs: number
  readonly signal: AbortSignal
  readonly xhrBodyBudget: { chars: number }
  /** `readOnlyPrivileged` guard for persona-backed read-only exploration; the explicitly requested navigation is exempt. */
  readonly readOnlyPrivileged?: { readonly primaryHref: string } | null
  /** Host bundle-verified read-only APQ hashes (`classifyApqTier1Negotiation` `pass`). */
  readonly apqVerifiedReadOnlyHashes?: ReadonlySet<string>
  /** Harvest mode; `safe_interactive` admits benign writes (Tier >= 2) and hard-aborts destructive ones. */
  readonly harvestMode?: BrowserHarvestMode
  /** Structural capture sink for operation-bearing frames (request + response bodies). */
  readonly onCapturedFrame?: (frame: WireTapCapturedFrame) => void
  /** Structural sink for same-grant script chunks. */
  readonly onJsChunk?: (chunk: WireTapJsChunk) => void
  /** Shared per-visit capture budget for {@link WireTapSite.onCapturedFrame} bodies. */
  readonly frameBudget?: { chars: number }
  readonly onDenied: (origin: string) => void
  readonly onRecord: (record: WireTapRecord, event: WireTapEvent) => void
}

/** 64-bit (16 hex) fingerprint of an affordance / UI-state tuple (route, persona, visible affordances). */
export function affordanceFingerprint(parts: readonly string[]): string {
  const hex = createHash('sha256').update(parts.join('\u0000')).digest('hex')
  return hex.substring(0, 16)
}

/**
 * Router-history capture: SPA client-side navigations (`pushState`, `replaceState`, `hashchange`, `popstate`)
 * append a bounded, value-free trail (pathname + hash route, never query strings) to a hidden window slot.
 */
export const routerTrailInitScript = `
(() => {
  if (Object.prototype.hasOwnProperty.call(window, '__kovoRouterTrail')) return;
  const trail = [];
  Object.defineProperty(window, '__kovoRouterTrail', { value: trail, writable: false, configurable: false, enumerable: false });
  const note = (kind) => {
    try {
      if (trail.length >= 256) trail.shift();
      trail.push({ kind, path: location.pathname, hashRoute: String(location.hash || '').split('?')[0], at: Date.now() });
    } catch (_err) { /* never break the page */ }
  };
  for (const name of ['pushState', 'replaceState']) {
    const original = history[name];
    if (typeof original !== 'function') continue;
    history[name] = function (...args) { const out = original.apply(this, args); note(name); return out; };
  }
  window.addEventListener('hashchange', () => note('hashchange'), true);
  window.addEventListener('popstate', () => note('popstate'), true);
})();
`

export function isXhrRecord(record: Pick<WireTapRecord, 'resourceType'>): boolean {
  return record.resourceType === 'xhr' || record.resourceType === 'fetch'
}

/**
 * Bounded, redacted JSON-ish response preview for XHR/fetch from the page origin or any other in-grant origin
 * (cross-origin API hosts such as `api.app.example` stay visible to discovery). Headers never enter the record.
 */
function captureXhrJsonBody(
  exchange: BrokerExchangeResult, eligible: boolean, secrets: readonly NamedSecret[], budget: { chars: number },
): Pick<WireTapRecord, 'mediaType' | 'bodyPreview' | 'bodyPreviewTruncated'> {
  if (!eligible || exchange.status < 200 || exchange.status >= 400 || !exchange.body) return {}
  const looksStructured = /json/i.test(exchange.mediaType) || /^\s*[{[]/.test(exchange.body.substring(0, 64))
  if (!looksStructured) return {}
  const limit = Math.max(0, Math.min(maxXhrBodyCharsPerRecord, maxXhrBodyCharsPerVisit - budget.chars))
  // Per-visit preview budget spent: the skipped preview is flagged, never silently absent.
  if (limit === 0) return { mediaType: exchange.mediaType, bodyPreviewTruncated: true }
  const redacted = redact(exchange.body, secrets)
  const bodyPreview = redacted.substring(0, limit)
  budget.chars += bodyPreview.length
  return { mediaType: exchange.mediaType, bodyPreview, ...(bodyPreview.length < redacted.length ? { bodyPreviewTruncated: true } : {}) }
}

/** The broker's host-only, in-process pre-redaction capture of one exchange (`BrokerHttpRequest.onRawResponse`). */
interface RawUpstreamResponse {
  readonly body: string
  readonly headers: Record<string, string>
}

/** What Chromium executes for one exchange: upstream headers (fulfill-filtered later) and exact upstream body. */
interface PageResponse {
  readonly headers: Record<string, string>
  readonly body: string | Buffer
}

/**
 * C-REDACT-DOM: redaction is a persistence / LLM projection, and rewriting JS/HTML/CSS bytes with `[redacted]` breaks
 * page syntax (`password: /re/` -> `password: [redacted]`), so the page is fulfilled from the broker's pre-redaction
 * capture and clean binary from its exact custody bytes. The page response is never recorded: every LLM-facing browser
 * output (records, frames, chunks, XHR previews) reads the redacted `exchange`, and DOM reads re-redact at egress.
 * A broker that delivers no capture (`onRawResponse` is optional on the port) is served its redacted projection.
 */
function pageResponseOf(exchange: BrokerExchangeResult, raw: RawUpstreamResponse | null): PageResponse {
  const headers = raw?.headers ?? exchange.respHeaders
  if (exchange.rawResponseBodyBase64 !== undefined) {
    return { headers, body: Buffer.from(exchange.rawResponseBodyBase64, 'base64') }
  }
  return { headers, body: raw?.body ?? exchange.body }
}

/**
 * Fulfill headers: hop-by-hop / jar headers dropped. For a document 3xx passthrough (`redirect` given) `location` is
 * replaced by the scope-validated absolute target, or dropped (`null`); other responses keep theirs (e.g. 201).
 */
function safeFulfillHeaders(respHeaders: Record<string, string>, redirect?: URL | null): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(respHeaders)) {
    if (/^(?:transfer-encoding|content-encoding|content-length|connection|set-cookie)$/i.test(k)) continue
    if (redirect !== undefined && k.toLowerCase() === 'location') continue
    out[k] = v
  }
  if (redirect) out.location = redirect.href
  return out
}

function headerValue(headers: Record<string, string>, name: string): string | undefined {
  return Object.entries(headers).find(([k]) => k.toLowerCase() === name)?.[1]
}

function rotatesJar(exchange: BrokerExchangeResult): boolean {
  return Boolean(headerValue(exchange.respHeaders, 'set-cookie')) || (exchange.setCookies?.length ?? 0) > 0
    || (exchange.redirectPaths?.length ?? 0) > 0
}

/**
 * Document 3xx passthrough: the redirect target Chromium should follow natively (so `window.location` and the SPA
 * router hydrate at the real post-redirect URL). Out-of-grant targets are reported as blocked and never passed on
 * (`null`); `undefined` when the response is not a document redirect.
 */
function documentRedirectTarget(site: WireTapSite, req: TappedRequest, status: number, page: PageResponse): URL | null | undefined {
  if (req.resourceType !== 'document' || status < 300 || status >= 400) return undefined
  const raw = headerValue(page.headers, 'location')
  if (!raw) return null
  let target: URL
  try { target = new URL(raw, req.url) } catch { return null }
  if ((target.protocol !== 'http:' && target.protocol !== 'https:') || !site.grant.canRead(target.origin)) {
    site.onDenied(target.origin)
    return null
  }
  return target
}

/** Asset-scoped grant: broker transport still enforces DNS/SSRF/rate limits and audit. Never widens the primary grant. */
function assetScopedGrant(grant: Grant, assetOrigin: string): Grant {
  return { ...grant, canRead: origin => origin === assetOrigin || grant.canRead(origin) }
}

/**
 * Non-HttpOnly cookie names the response's `Set-Cookie` touched that the broker jar no longer mirrors for this origin
 * (RFC 6265 deletion: `Max-Age<=0` / past `Expires`, as applied by `broker-jar.ts`). The page must stop observing them.
 */
export function jarDeletedMirrorCookieNames(
  touched: readonly { readonly name: string; readonly httpOnly: boolean }[],
  mirrored: readonly { readonly name: string }[],
): string[] {
  const live = new Set(mirrored.map(cookie => cookie.name))
  return [...new Set(touched.filter(c => !c.httpOnly && !live.has(c.name)).map(c => c.name))]
}

/**
 * Mirror non-HttpOnly session-jar cookies into the Playwright context so SPA JS (`document.cookie`, Axios XSRF
 * double-submit) observes the same values the broker sends on the wire, and clear the ones the jar just deleted (a
 * logout / auth rotation never leaves a stale cookie behind in the page). Values never leave the browser process.
 */
async function mirrorJarCookies(
  context: WireTapContext, site: WireTapSite, persona: string | undefined, origin: string, exchange: BrokerExchangeResult,
): Promise<void> {
  const { session, runId, assignmentId, sessionGroupRole } = site.brokerScope
  try {
    const cookies = site.broker.sessionCookiesForBrowser({ ...(persona ? { persona } : {}), session, runId, assignmentId, sessionGroupRole }, origin)
    if (context.clearCookies) {
      for (const name of jarDeletedMirrorCookieNames(exchange.setCookies ?? [], cookies)) await context.clearCookies({ name })
    }
    if (cookies.length === 0 || !context.addCookies) return
    const collector = site.jarSecrets ?? site.secrets
    for (const cookie of cookies) {
      if (cookie.value && cookie.value.length >= 6) collector.push({ value: cookie.value, placeholder: `[redacted:cookie:${cookie.name}]` })
    }
    const seeded = cookies.flatMap(cookie => toPlaywrightSeedCookie({ ...alignSeedCookieDomain(cookie, origin), httpOnly: false }, origin) ?? [])
    if (seeded.length) await context.addCookies(seeded)
  } catch {
    // Best-effort mirroring: a cookie that Playwright rejects must never fail a visit.
  }
}

function boundedRedacted(
  raw: string, secrets: readonly NamedSecret[], limit: number, budget: { chars: number },
): { text: string; truncated: boolean } {
  const room = Math.max(0, Math.min(limit, frameCharsPerVisit - budget.chars))
  const redacted = redact(raw, secrets)
  const text = redacted.substring(0, room)
  budget.chars += text.length
  return { text, truncated: text.length < redacted.length }
}

/** Build the structural frame for an operation-bearing exchange (headers already credential-filtered). */
function buildCapturedFrame(
  site: WireTapSite, req: TappedRequest, forwardedHeaders: Record<string, string>, exchange: BrokerExchangeResult,
  persona: string | undefined,
): WireTapCapturedFrame {
  const budget = site.frameBudget ?? { chars: 0 }
  const requestHeaders: Record<string, string> = {}
  for (const [k, v] of Object.entries(forwardedHeaders)) requestHeaders[k.toLowerCase()] = redact(v, site.secrets)
  const reqBody = req.body ? boundedRedacted(req.body, site.secrets, frameRequestBodyChars, budget) : null
  const capturable = Boolean(exchange.body)
    && (capturableResponseMediaRe.test(exchange.mediaType) || /^\s*[{[]/.test(exchange.body.substring(0, 64)))
  const respBody = capturable ? boundedRedacted(exchange.body, site.secrets, frameResponseBodyChars, budget) : null
  const responseHeaders: Record<string, string> = {}
  for (const [k, v] of Object.entries(exchange.respHeaders)) {
    const name = k.toLowerCase()
    responseHeaders[name] = SENSITIVE_HTTP_HEADER_RE.test(name) ? '[redacted]' : redact(v, site.secrets)
  }
  return {
    method: req.method,
    url: redact(req.url.href, site.secrets),
    origin: req.url.origin,
    resourceType: req.resourceType,
    persona: persona ?? null,
    requestHeaders,
    requestBody: reqBody ? reqBody.text : null,
    requestBodyTruncated: reqBody?.truncated ?? false,
    status: exchange.status,
    mediaType: exchange.mediaType,
    responseHeaders,
    responseBody: respBody ? respBody.text : null,
    responseBodyTruncated: respBody?.truncated ?? false,
    frameworkRpc: isFrameworkRpcPost({ method: req.method, url: req.url, headers: req.headers, body: req.body }),
    capturedAt: new Date().toISOString(),
  }
}

/** The document that issued a sub-resource request: its `Referer` when in-grant, else the visit's page origin root. */
function requestPageUrl(site: WireTapSite, req: TappedRequest): string {
  const referer = headerValue(req.headers, 'referer')
  if (referer) {
    try {
      const page = new URL(referer)
      if (site.grant.canRead(page.origin)) return redact(page.href, site.secrets)
    } catch { /* fall back to the page origin */ }
  }
  return `${site.pageOrigin}/`
}

/** Forward an in-grant script chunk to the chunk sink (never passive asset-origin hydration). */
function emitJsChunk(site: WireTapSite, req: TappedRequest, exchange: Pick<BrokerExchangeResult, 'status' | 'body'>): void {
  if (!site.onJsChunk || !exchange.body || exchange.status < 200 || exchange.status >= 400) return
  if (req.resourceType !== 'script' && !/\.m?js$/i.test(req.url.pathname)) return
  const redacted = redact(exchange.body, site.secrets)
  const body = redacted.substring(0, jsChunkChars)
  try {
    const url = redact(req.url.href, site.secrets)
    site.onJsChunk({
      url, origin: req.url.origin, status: exchange.status, body, truncated: body.length < redacted.length,
      pageUrl: requestPageUrl(site, req),
    })
  } catch {
    // Sink failures never break the page.
  }
}

/**
 * One immutable same-origin script response, replayed to later visits of the same run without a broker round trip:
 * `body` is the broker-redacted projection (chunk sink), `pageBody` the exact upstream bytes (fulfill only).
 */
interface CachedStaticChunk {
  readonly status: number
  readonly mediaType: string
  readonly headers: Record<string, string>
  readonly body: string
  readonly pageBody: string | Buffer
}

interface StaticChunkCache {
  readonly entries: Map<string, CachedStaticChunk>
  chars: number
}

/** Keyed by the run's grant object (one per run / assignment), so a cache is collected with its run. */
const staticChunkCaches = new WeakMap<Grant, Map<string, StaticChunkCache>>()

function staticChunkCacheFor(grant: Grant, runId: string, create: boolean): StaticChunkCache | undefined {
  let byRun = staticChunkCaches.get(grant)
  if (!byRun && create) staticChunkCaches.set(grant, (byRun = new Map()))
  let cache = byRun?.get(runId)
  if (!cache && byRun && create) byRun.set(runId, (cache = { entries: new Map(), chars: 0 }))
  return cache
}

/** `Cache-Control` admits cross-visit reuse: `immutable`, or `public` + positive `max-age`, never private / no-store. */
function isImmutableCacheControl(value: string | undefined): boolean {
  if (!value) return false
  const directives = new Set(value.toLowerCase().split(',').map(d => d.trim().split('=')[0] ?? ''))
  if (directives.has('private') || directives.has('no-store') || directives.has('no-cache')) return false
  if (directives.has('immutable')) return true
  const maxAge = /max-age=(\d+)/i.exec(value)
  return directives.has('public') && Number(maxAge?.[1] ?? 0) > 0
}

/** `Vary` names a credential header (or `*`): the representation is per-principal and never replayable. */
function variesOnCredentials(value: string | undefined): boolean {
  if (!value) return false
  return value.toLowerCase().split(',').some(v => ['*', 'cookie', 'authorization'].includes(v.trim()))
}

/** Persona-partitioned cache key: `(personaId, origin, url)`; one persona's chunk never serves another's page. */
interface StaticChunkKey {
  readonly runId: string
  readonly entry: string
}

/** Cache key for a same-origin script GET (null when the request is not cache-eligible). */
function staticChunkKey(
  site: WireTapSite, req: TappedRequest, assetHydration: boolean, persona: string | undefined,
): StaticChunkKey | null {
  const runId = site.brokerScope.runId
  if (!runId || assetHydration || req.method !== 'GET' || req.resourceType !== 'script') return null
  if (req.url.origin !== site.pageOrigin) return null
  return { runId, entry: JSON.stringify([persona ?? null, req.url.origin, req.url.href]) }
}

function rememberStaticChunk(grant: Grant, key: StaticChunkKey, exchange: BrokerExchangeResult, page: PageResponse): void {
  if (exchange.status < 200 || exchange.status >= 300 || !exchange.body || rotatesJar(exchange)) return
  if (!isImmutableCacheControl(headerValue(exchange.respHeaders, 'cache-control'))) return
  if (variesOnCredentials(headerValue(exchange.respHeaders, 'vary'))) return
  const cache = staticChunkCacheFor(grant, key.runId, true)!
  if (cache.entries.has(key.entry) || cache.entries.size >= STATIC_CHUNK_CACHE_ENTRIES) return
  const chars = exchange.body.length + page.body.length
  if (cache.chars + chars > STATIC_CHUNK_CACHE_CHARS) return
  cache.chars += chars
  const headers = safeFulfillHeaders(page.headers)
  cache.entries.set(key.entry, {
    status: exchange.status, mediaType: exchange.mediaType, headers, body: exchange.body, pageBody: page.body,
  })
}

/** Serve a cached immutable chunk locally (chunk sink still sees it, stamped with this visit's page URL). */
async function serveCachedStaticChunk(
  route: WireTapRoute, site: WireTapSite, req: TappedRequest, key: StaticChunkKey | null,
): Promise<boolean> {
  const hit = key ? staticChunkCacheFor(site.grant, key.runId, false)?.entries.get(key.entry) : undefined
  if (!hit) return false
  emitJsChunk(site, req, hit)
  await route.fulfill({ status: hit.status, headers: hit.headers, contentType: hit.mediaType, body: hit.pageBody }).catch(() => undefined)
  return true
}

type FailureDisposition = { disposition: OperationDisposition; reason: string }

/** The denial's closed-enum budget/throttle admission code, or `null` when it is a policy refusal (or uncoded). */
function admissionBudgetCode(reasonCode: string | undefined): AdmissionBudgetReasonCode | null {
  switch (reasonCode) {
    case 'budget_exhausted':
    case 'rate_limited':
      return reasonCode
    default:
      return null
  }
}

/** Classified by the denial's structured `reasonCode` only — never by its (human-facing) message text. */
/**
 * A browser response the broker clipped at {@link BROKER_RESPONSE_BODY_HARD_MAX_BYTES}: never fulfilled to the page (half a
 * JS bundle or document silently breaks hydration / socket bootstrap), always aborted with structured telemetry.
 */
export class BrowserResponseTruncated extends Error {
  readonly code = 'KOVO_BROWSER_RESPONSE_TRUNCATED'
  readonly resourceType: string
  readonly origin: string
  readonly retainedBytes: number
  readonly ceilingBytes: number
  constructor(resourceType: string, origin: string, retainedBytes: number, ceilingBytes: number) {
    super(`browser ${resourceType} response from ${origin} clipped at the ${ceilingBytes}-byte broker ceiling `
      + `(${retainedBytes} bytes retained); aborted, never fulfilled to the page`)
    this.name = 'BrowserResponseTruncated'
    this.resourceType = resourceType
    this.origin = origin
    this.retainedBytes = retainedBytes
    this.ceilingBytes = ceilingBytes
  }
}

function failTruncatedResponse(req: TappedRequest, exchange: BrokerExchangeResult): never {
  const err = new BrowserResponseTruncated(req.resourceType, req.url.origin, exchange.bodyBytes, BROKER_RESPONSE_BODY_HARD_MAX_BYTES)
  process.emitWarning(err.message, { code: err.code })
  throw err
}

function failureDisposition(err: unknown): FailureDisposition {
  if (err instanceof BrowserResponseTruncated) return { disposition: 'failed_network', reason: 'response_body_ceiling' }
  if (err instanceof BrokerCircuitOpen) return { disposition: 'quarantined', reason: 'circuit_open' }
  if (!(err instanceof BrokerDenied)) return { disposition: 'failed_network', reason: 'network_error' }
  const budget = admissionBudgetCode(err.reasonCode)
  if (budget === null) return { disposition: 'denied_policy', reason: 'broker_denied' }
  switch (budget) {
    case 'budget_exhausted':
    case 'rate_limited':
      return { disposition: 'budget_exhausted', reason: 'broker_budget' }
    default:
      return assertNever(budget, 'wire-tap broker budget denial code')
  }
}

interface TappedRequest {
  readonly url: URL
  readonly method: string
  readonly headers: Record<string, string>
  readonly body: string | null
  readonly resourceType: string
}

type LedgerTap = (disposition: OperationDisposition, persona: string | undefined, denyReason?: string | null) => void

/** UI state that issued the request: the referring page route (SPA `pushState` updates it), else the request's own. */
function requestStateParts(req: TappedRequest, persona: string | undefined): string[] {
  let state = req.url
  const referer = Object.entries(req.headers).find(([k]) => k.toLowerCase() === 'referer')?.[1]
  if (referer) { try { state = new URL(referer) } catch { /* keep request URL */ } }
  return [persona ?? '', state.origin, state.pathname, state.hash.split('?')[0] ?? '']
}

/** Decode the intent BEFORE policy evaluation; returns the row recorder (null when unscoped to a run / passive). */
function openLedgerTap(site: WireTapSite, req: TappedRequest): LedgerTap | null {
  const runId = site.brokerScope.runId
  if (!runId || STATIC_RESOURCE_TYPES.has(req.resourceType)) return null
  const intent = decodeOperationIntent({ url: req.url, method: req.method, headers: req.headers, body: req.body, secrets: site.secrets })
  const ledger = operationLedgerForRun(runId)
  return (disposition, persona, denyReason) => {
    ledger.record(intent, {
      persona: persona ?? null,
      stateId: affordanceFingerprint(requestStateParts(req, persona)),
      disposition,
      ...(denyReason ? { denyReason } : {}),
      source: disposition === 'denied_policy' ? 'denied_intent' : 'wire',
    })
  }
}

async function sendThroughBroker(route: WireTapRoute, context: WireTapContext, site: WireTapSite, req: TappedRequest, assetHydration: boolean, persona: string | undefined, tap: LedgerTap | null): Promise<void> {
  const { url, method, resourceType } = req
  const forwardedHeaders: Record<string, string> = {}
  for (const [k, v] of Object.entries(req.headers)) {
    // Host placeholders (wire-vault) never travel to the broker: it injects the persona's real credentials itself.
    if (forbiddenBrowserForwardHeaders.test(k) || v.includes(BROWSER_PLACEHOLDER_MARKER)) continue
    // Passive asset hydration never carries persona/tenant context (`x-*`) headers to a CDN origin.
    if (assetHydration && /^x-/i.test(k)) continue
    forwardedHeaders[k] = v
  }
  const scope = Object.fromEntries(Object.entries(site.brokerScope).filter(([, v]) => v !== undefined)) as DefinedBrokerScope
  const base = { method, url: '', origin: url.origin, resourceType }
  const cacheKey = staticChunkKey(site, req, assetHydration, persona)
  if (await serveCachedStaticChunk(route, site, req, cacheKey)) return
  const capture: { raw: RawUpstreamResponse | null } = { raw: null }
  try {
    // A proof round's page re-enters the round's own exclusive hold on the origin instead of queueing behind it.
    const lease = brokerLeaseOf(await site.quiesceOf(url.origin))
    const exchange = await site.broker.executeHttp({
      origin: url.origin,
      method: method as 'GET' | 'HEAD' | 'OPTIONS' | 'POST' | 'PUT' | 'PATCH' | 'DELETE',
      pathAndQuery: url.pathname + url.search,
      headers: forwardedHeaders,
      ...(req.body !== null ? { body: req.body } : {}),
      ...(persona ? { persona } : {}),
      ...scope,
      ...lease,
      // Documents keep their 3xx so Chromium follows natively and SPA routers hydrate at the real URL.
      followRedirects: resourceType !== 'document',
      // Pages need whole bodies: request the registered ceiling (never the 1 MiB default) and fail closed past it.
      maxBodyBytes: BROKER_RESPONSE_BODY_HARD_MAX_BYTES,
      secrets: site.secrets,
      timeoutMs: site.timeoutMs,
      onRawResponse: raw => { capture.raw = raw },
    }, assetHydration ? assetScopedGrant(site.grant, url.origin) : site.grant, site.signal)
    // Only responses that rotate the jar (`Set-Cookie`, incl. on followed hops) need a Playwright cookie mirror.
    if (!assetHydration && rotatesJar(exchange)) await mirrorJarCookies(context, site, persona, url.origin, exchange)
    if (exchange.bodyTruncated) failTruncatedResponse(req, exchange)
    tap?.('sent', persona)
    const page = pageResponseOf(exchange, capture.raw)
    if (cacheKey) rememberStaticChunk(site.grant, cacheKey, exchange, page)
    const redirectTarget = documentRedirectTarget(site, req, exchange.status, page)
    const previewEligible = url.origin === site.pageOrigin || (!assetHydration && site.grant.canRead(url.origin))
    let frame: WireTapCapturedFrame | undefined
    if (!assetHydration && previewEligible) {
      if (STATIC_RESOURCE_TYPES.has(resourceType)) emitJsChunk(site, req, exchange)
      else if (site.onCapturedFrame) {
        frame = buildCapturedFrame(site, req, forwardedHeaders, exchange, persona)
        try { site.onCapturedFrame(frame) } catch { /* sink failures never break the page */ }
      }
    }
    site.onRecord({
      ...base,
      url: redact(url.href, site.secrets),
      status: exchange.status,
      ...(isXhrRecord(req) ? captureXhrJsonBody(exchange, previewEligible, site.secrets, site.xhrBodyBudget) : {}),
    }, { url, exchange, assetHydration, ...(frame ? { frame } : {}) })
    await route.fulfill({
      status: exchange.status,
      headers: safeFulfillHeaders(page.headers, redirectTarget),
      contentType: exchange.mediaType === 'unknown' ? 'application/octet-stream' : exchange.mediaType,
      body: page.body,
    }).catch(() => undefined)
  } catch (err) {
    const failure = failureDisposition(err)
    tap?.(failure.disposition, persona, failure.reason)
    site.onRecord({ ...base, url: redact(url.href, site.secrets), status: null }, { url, exchange: null, assetHydration, error: err })
    await route.abort('blockedbyclient').catch(() => undefined)
  }
}

/** The single interception pipeline shared by every scoped-browser context (see module doc). */
export async function interceptBrowserRequest(route: WireTapRoute, context: WireTapContext, deps: WireTapDeps, site: WireTapSite | null): Promise<void> {
  if (!site) { await route.abort('blockedbyclient').catch(() => undefined); return }
  const request = route.request()
  const rawUrl = request.url()
  if (rawUrl.startsWith('about:') || rawUrl.startsWith('data:') || rawUrl.startsWith('blob:')) {
    await route.fulfill({ status: 200, contentType: 'text/plain', body: '' }).catch(() => undefined)
    return
  }
  let url: URL
  try { url = new URL(rawUrl) } catch { await route.abort('blockedbyclient').catch(() => undefined); return }
  const req: TappedRequest = { url, method: request.method().toUpperCase(), headers: request.headers(), body: request.postData(), resourceType: request.resourceType() }
  const tap = openLedgerTap(site, req)
  const { grant } = site

  const apq = classifyApqTier1Negotiation({
    method: req.method, pathAndQuery: url.pathname + url.search, body: req.body, tier: site.tier,
    ...(site.apqVerifiedReadOnlyHashes ? { verifiedReadOnlyHashes: site.apqVerifiedReadOnlyHashes } : {}),
  })
  if (apq.kind === 'negotiate' && grant.canRead(url.origin)) {
    tap?.('negotiated', site.persona, 'apq_persisted_query_not_found')
    await route.fulfill({ status: 200, contentType: 'application/json', body: APQ_NOT_FOUND_BODY }).catch(() => undefined)
    return
  }

  const decision = deps.classify({
    method: req.method, url: rawUrl, body: req.body, tier: site.tier, canRead: origin => grant.canRead(origin),
    allowLocalLab: site.allowLocalLab, assetScope: site.assetScope, scopePolicy: grant.scopePolicy,
    headers: req.headers, ...(site.harvestMode ? { harvestMode: site.harvestMode } : {}),
  })
  const allowed = decision.allowed || (apq.kind === 'pass' && APQ_PASS_OVERRIDABLE_REASONS.has(decision.reason ?? ''))
  const assetHydration = allowed && decision.assetHydration
  const persona = allowed ? deps.resolvePersona({
    persona: site.persona, pageOrigin: site.pageOrigin, targetOrigin: url.origin, grant, assetHydration,
    resourceType: req.resourceType, requestHeaders: req.headers, validatedFetch: site.validatedFetch ?? null,
  }) : undefined
  let denyReason = allowed ? null : (decision.reason ?? 'denied')
  if (!denyReason && persona && site.readOnlyPrivileged && url.href !== site.readOnlyPrivileged.primaryHref) {
    denyReason = evaluateReadOnlyPrivilegedGuard({
      method: req.method, pathAndQuery: url.pathname + url.search, body: req.body, headers: req.headers,
      readOperation: decision.readOnlyGraphql || (req.method === 'POST' && isReadOnlyIntent(req)),
    }).reason
  }
  if (denyReason) {
    site.onDenied(url.origin)
    grant.audit('denied', url.origin)
    tap?.('denied_policy', persona ?? site.persona, denyReason)
    await route.abort('blockedbyclient').catch(() => undefined)
    return
  }
  await sendThroughBroker(route, context, site, req, assetHydration, persona, assetHydration ? null : tap)
}

/** Operation IR read-only verdict for a body-carrying request (GraphQL query, read-only tRPC/JSON-RPC). */
function isReadOnlyIntent(req: TappedRequest): boolean {
  return decodeOperationIntent({ url: req.url, method: req.method, headers: req.headers, body: req.body, secrets: [] }).isReadOperation
}

/** Install the router-history capture script and the ONE `context.route('**\/*')` handler for this context. */
export async function installWireTap(context: WireTapContext, deps: WireTapDeps, resolveSite: () => WireTapSite | null): Promise<void> {
  await context.addInitScript(routerTrailInitScript)
  await context.route('**/*', route => interceptBrowserRequest(route, context, deps, resolveSite()))
}
