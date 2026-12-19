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
import { randomUUID } from 'node:crypto'
import type { CsrfBind } from '../../../replay-spec.ts'
import { classifyApqTier1Negotiation, evaluateReadOnlyPrivilegedGuard } from '../../core/scope/policy.ts'
import type { OperationDisposition } from '../../core/discovery/operation-ledger-types.ts'
import { CREDENTIAL_HEADERS } from '../../core/http/credential-headers.ts'
import { headerCI } from '../../core/http/header-read.ts'
import { CONNECTION_SPECIFIC, HOP_BY_HOP_HEADERS } from '../../core/http/hop-by-hop.ts'
import { redact, SENSITIVE_HTTP_HEADER_RE } from '../../redact.ts'
import { BROKER_RESPONSE_BODY_HARD_MAX_BYTES } from '../../run-safety-budgets.ts'
import type { NamedSecret } from '../../redact.ts'
import { decodeOperationIntent, operationLedgerForRun } from '../ledger/operation-ledger.ts'
import { BrokerCircuitOpen, BrokerDenied } from '../transport/broker.ts'
import type { BrokerExchangeResult, Grant, RequestBroker } from '../transport/broker.ts'
import type { AdmissionBudgetReasonCode } from '../transport/request-admission.ts'
import { isRfcRequestCredentialHeader } from '../transport/request-admission-headers.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type {
  AssetOriginScope, BrowserSeedCookie, classifyBrowserHttpRequest, resolvePersonaForBrowserRequest,
} from './scoped-browser.ts'
import type { BrowserHarvestMode } from './scoped-browser-types.ts'
import { isFrameworkRpcPost } from './scoped-browser-request-policy.ts'
import { wireGuardRefuses, type BrowserRequestGuard } from './wire-tap-request-guard.ts'
import { BROWSER_PLACEHOLDER_MARKER } from './scoped-browser-wire-vault.ts'
import { alignSeedCookieDomain, toPlaywrightSeedCookie } from './session-seed.ts'
import { admitVisitSecrets, pageResponseOf, type PageResponse, type RawUpstreamResponse } from './wire-tap-page-response.ts'
import { bindVisitRawCustody } from './wire-tap-raw-custody.ts'
import { openBrowserHopDispatch } from './wire-tap-dispatch-span.ts'
import { bindDocumentNavigation, tappedNavigationOf, type NavigationRequestFacts, type TappedNavigation } from './wire-tap-document-load.ts'
import {
  affordanceFingerprint, documentRedirectTarget, requestPageUrl, requestStateParts, routerTrailInitScript,
} from './wire-tap-navigation.ts'
import { deniedRequestOf, syntheticSchemeOf, type DeniedRequest, type DenyReason } from './wire-tap-nav-ledger.ts'

export { affordanceFingerprint, routerTrailInitScript } from './wire-tap-navigation.ts'

/** Per-visit ceiling for captured XHR/fetch JSON bodies used by route-map/navigation discovery. */
const maxXhrBodyCharsPerVisit = 262_144
/** Per-response ceiling; route maps and config tables are small, listings can be large. */
const maxXhrBodyCharsPerRecord = 65_536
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
  request(): NavigationRequestFacts & { url(): string; method(): string; headers(): Record<string, string>; postData(): string | null }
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
  /** Same-origin XHR/fetch only: the host-minted id of the ONE BrowserContext whose WireTap captured the exchange. */
  wireTapContextId?: string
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
  /** `isolated`: the hop keeps off the persona's run-scoped baseline jar (absent = that shared baseline jar). */
  readonly jarIsolation?: 'isolated'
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
  /** Pre-send per-request guard (a render sweep fences every request + jar-rotating response); else `unguarded`. */
  readonly requestGuard: BrowserRequestGuard
  /**
   * The visit's redaction collector for records, ledger rows, the broker request, and DOM egress: grows with mirrored
   * jar cookies and every secret the broker redacted a page-served exchange with ({@link admitVisitSecrets}).
   */
  readonly secrets: NamedSecret[]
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
  /** Every request the host refused or answered itself (scope, guard, broker failure, synthetic fulfill), in full. */
  readonly onDenied: (denied: DeniedRequest) => void
  readonly onRecord: (record: WireTapRecord, event: WireTapEvent) => void
}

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

/**
 * Fulfill headers: hop-by-hop / jar headers dropped. For a document 3xx passthrough (`redirect` given) `location` is
 * replaced by the scope-validated absolute target, or dropped (`null`); other responses keep theirs (e.g. 201).
 */
function safeFulfillHeaders(respHeaders: Record<string, string>, redirect?: URL | null): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(respHeaders)) {
    const lower = k.toLowerCase()
    if (CONNECTION_SPECIFIC.has(lower) || lower === 'content-length' || lower === 'content-encoding') continue
    if (lower === 'set-cookie' || (redirect !== undefined && lower === 'location')) continue
    out[k] = v
  }
  if (redirect) out.location = redirect.href
  return out
}

function rotatesJar(exchange: BrokerExchangeResult): boolean {
  return Boolean(headerCI(exchange.respHeaders, 'set-cookie')) || (exchange.setCookies?.length ?? 0) > 0
    || (exchange.redirectPaths?.length ?? 0) > 0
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
    const mirrored = cookies.filter(c => c.value && c.value.length >= 6)
    admitVisitSecrets(site.secrets, mirrored.map(c => ({ value: c.value, placeholder: `[redacted:cookie:${c.name}]` })))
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
  /** The broker redaction set for `pageBody`, re-admitted into each replaying visit's collector. */
  readonly pageSecrets: readonly NamedSecret[]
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

/** RFC 9111 §5.2 `Cache-Control` as a lower-cased name -> value map (quoted-string unquoted; first occurrence wins). */
function cacheControlDirectives(value: string): Map<string, string> {
  const out = new Map<string, string>()
  for (const part of value.split(',')) {
    const eq = part.indexOf('=')
    const name = (eq < 0 ? part : part.slice(0, eq)).trim().toLowerCase()
    if (!name || out.has(name)) continue
    const raw = eq < 0 ? '' : part.slice(eq + 1).trim()
    out.set(name, raw.length >= 2 && raw.startsWith('"') && raw.endsWith('"') ? raw.slice(1, -1) : raw)
  }
  return out
}

/** `Cache-Control` admits cross-visit reuse: `immutable`, or `public` + positive `max-age`, never private / no-store. */
function isImmutableCacheControl(value: string): boolean {
  if (!value) return false
  const directives = cacheControlDirectives(value)
  if (directives.has('private') || directives.has('no-store') || directives.has('no-cache')) return false
  if (directives.has('immutable')) return true
  // RFC 9111 §1.2.2 delta-seconds: ASCII digits only (no sign, exponent, or fraction).
  const maxAge = directives.get('max-age') ?? ''
  return directives.has('public') && /^[0-9]+$/.test(maxAge) && Number(maxAge) > 0
}

/** `Vary` names a canonical credential header (or `*`): the representation is per-principal and never replayable. */
function variesOnCredentials(value: string): boolean {
  return value.toLowerCase().split(',').some(v => v.trim() === '*' || CREDENTIAL_HEADERS.has(v.trim()))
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
  if (!isImmutableCacheControl(headerCI(exchange.respHeaders, 'cache-control'))) return
  if (variesOnCredentials(headerCI(exchange.respHeaders, 'vary'))) return
  const cache = staticChunkCacheFor(grant, key.runId, true)!
  if (cache.entries.has(key.entry) || cache.entries.size >= STATIC_CHUNK_CACHE_ENTRIES) return
  const chars = exchange.body.length + page.body.length
  if (cache.chars + chars > STATIC_CHUNK_CACHE_CHARS) return
  cache.chars += chars
  const headers = safeFulfillHeaders(page.headers)
  cache.entries.set(key.entry, {
    status: exchange.status, mediaType: exchange.mediaType, headers, body: exchange.body, pageBody: page.body,
    pageSecrets: page.secrets,
  })
}

/** Serve a cached immutable chunk locally (chunk sink still sees it, stamped with this visit's page URL). */
async function serveCachedStaticChunk(
  route: WireTapRoute, site: WireTapSite, req: TappedRequest, key: StaticChunkKey | null,
): Promise<boolean> {
  const hit = key ? staticChunkCacheFor(site.grant, key.runId, false)?.entries.get(key.entry) : undefined
  if (!hit) return false
  emitJsChunk(site, req, hit)
  admitVisitSecrets(site.secrets, hit.pageSecrets)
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
  /** Genuine Chromium navigation fact: only a main-frame document navigation can be a visit's `documentLoad` hop. */
  readonly navigation: TappedNavigation
}

type LedgerTap = (disposition: OperationDisposition, persona: string | undefined, denyReason?: string | null) => void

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

/**
 * Page header the broker owns and never takes from Chromium (exact lowercase equality): the RFC credential carriers
 * (the broker injects persona custody), RFC 9110 hop-by-hop / framing fields, and the `sec-fetch-*` / `sec-ch-*`
 * fetch-metadata families of the page's own navigation context.
 */
function isBrowserForwardForbidden(name: string): boolean {
  const lower = name.toLowerCase()
  return isRfcRequestCredentialHeader(lower) || HOP_BY_HOP_HEADERS.has(lower) ||
    lower.startsWith('sec-fetch-') || lower.startsWith('sec-ch-')
}

/**
 * The broker scope of one hop. A `guarded` visit (the render sweep's fence) binds NO broker session jar: the broker
 * stores a response's `Set-Cookie` into the dispatch's jar before the WireTap can consult the guard, so a refusal after
 * the fact would leave the persona's run-scoped jar already rotated. `jarIsolation: 'isolated'` with no session label
 * and no CSRF bind resolves to the broker's `unbound` jar policy (`resolveJarPolicy`): the hop carries the persona's
 * vault custody only, and a refused jar-rotating response has rotated nothing. Fields are picked explicitly so a
 * future jar-binding scope field never silently rides a guarded hop.
 */
function brokerScopeOf(site: WireTapSite): DefinedBrokerScope {
  const defined = Object.fromEntries(Object.entries(site.brokerScope).filter(([, v]) => v !== undefined)) as DefinedBrokerScope
  const guard = site.requestGuard
  switch (guard.kind) {
    case 'unguarded':
      return defined
    case 'guarded': {
      const { runId, assignmentId, traceId, sessionGroupRole } = defined
      return {
        ...(runId !== undefined ? { runId } : {}),
        ...(assignmentId !== undefined ? { assignmentId } : {}),
        ...(traceId !== undefined ? { traceId } : {}),
        ...(sessionGroupRole !== undefined ? { sessionGroupRole } : {}),
        jarIsolation: 'isolated',
      }
    }
    default:
      return assertNever(guard, 'BrowserRequestGuard')
  }
}

async function sendThroughBroker(route: WireTapRoute, context: WireTapContext, site: WireTapSite, req: TappedRequest, assetHydration: boolean, persona: string | undefined, tap: LedgerTap | null): Promise<void> {
  const { url, method, resourceType } = req
  const forwardedHeaders: Record<string, string> = {}
  for (const [k, v] of Object.entries(req.headers)) {
    // Host placeholders (wire-vault) never travel to the broker: it injects the persona's real credentials itself.
    if (isBrowserForwardForbidden(k) || v.includes(BROWSER_PLACEHOLDER_MARKER)) continue
    // Passive asset hydration never carries persona/tenant context (`x-*`) headers to a CDN origin.
    if (assetHydration && k.toLowerCase().startsWith('x-')) continue
    forwardedHeaders[k] = v
  }
  const scope = brokerScopeOf(site)
  const base = { method, url: '', origin: url.origin, resourceType }
  const cacheKey = staticChunkKey(site, req, assetHydration, persona)
  if (await serveCachedStaticChunk(route, site, req, cacheKey)) return
  const capture: { raw: RawUpstreamResponse | null } = { raw: null }
  const hop = openBrowserHopDispatch({ grant: site.grant, url, method, assetHydration })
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
      // Host-attested app-JS origin: only page fetch/XHR teaches the jar the app's echoed CSRF cookie (C99 M5).
      ...(!assetHydration && (resourceType === 'fetch' || resourceType === 'xhr')
        ? { browserInitiator: { kind: 'app_js', resourceType } }
        : {}),
      ...scope,
      ...lease, onQuiesceAdmitted: hop.onQuiesceAdmitted,
      // Documents keep their 3xx so Chromium follows natively and SPA routers hydrate at the real URL.
      followRedirects: resourceType !== 'document',
      // Pages need whole bodies: request the registered ceiling (never the 1 MiB default) and fail closed past it.
      maxBodyBytes: BROKER_RESPONSE_BODY_HARD_MAX_BYTES,
      secrets: site.secrets,
      timeoutMs: site.timeoutMs,
      // Fail closed: raw bytes without their redaction set could never be re-redacted at DOM egress.
      onRawResponse: raw => { capture.raw = Array.isArray(raw.redactionSecrets) ? raw : null },
    }, assetHydration ? assetScopedGrant(site.grant, url.origin) : site.grant, site.signal)
    // A guarded visit refuses a jar-rotating response before the page sees it (its hops bound no jar: `brokerScopeOf`).
    if (rotatesJar(exchange) && wireGuardRefuses(site.requestGuard, { method, url: url.href, setCookie: true })) {
      tap?.('denied_policy', persona, 'request_guard_set_cookie')
      site.onDenied(deniedRequestOf(url.href, req.navigation, { kind: 'request_guard', code: 'request_guard_set_cookie' }))
      await route.abort('blockedbyclient').catch(() => undefined)
      return
    }
    // Only responses that rotate the jar (`Set-Cookie`, incl. on followed hops) need a Playwright cookie mirror.
    if (!assetHydration && rotatesJar(exchange)) await mirrorJarCookies(context, site, persona, url.origin, exchange)
    if (exchange.bodyTruncated) failTruncatedResponse(req, exchange)
    tap?.('sent', persona)
    const page = pageResponseOf(exchange, capture.raw)
    admitVisitSecrets(site.secrets, page.secrets)
    if (cacheKey) rememberStaticChunk(site.grant, cacheKey, exchange, page)
    const redirectTarget = documentRedirectTarget(site, req, exchange.status, page.headers)
    const previewEligible = url.origin === site.pageOrigin || (!assetHydration && site.grant.canRead(url.origin))
    let frame: WireTapCapturedFrame | undefined
    if (!assetHydration && previewEligible) {
      if (STATIC_RESOURCE_TYPES.has(resourceType)) emitJsChunk(site, req, exchange)
      else if (site.onCapturedFrame) {
        frame = buildCapturedFrame(site, req, forwardedHeaders, exchange, persona)
        try { site.onCapturedFrame(frame) } catch { /* sink failures never break the page */ }
      }
    }
    // Host fact-log custody only (never on the event): the recorder stamps the wire's bytes, not the redacted view.
    if (!assetHydration) { bindVisitRawCustody(exchange, capture.raw); hop.bind(exchange) } // the recorder closes `hop`
    bindDocumentNavigation(exchange, req.navigation)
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
    site.onDenied(deniedRequestOf(url.href, req.navigation, { kind: 'broker_failed', code: failure.reason }))
    site.onRecord({ ...base, url: redact(url.href, site.secrets), status: null }, { url, exchange: null, assetHydration, error: err })
    await route.abort('blockedbyclient').catch(() => undefined)
  } finally { hop.settle() } // EP-W0 pre-send span: unadmitted = no trace; admitted, never recorded = abandoned span
}

/** The single interception pipeline shared by every scoped-browser context (see module doc). */
export async function interceptBrowserRequest(route: WireTapRoute, context: WireTapContext, deps: WireTapDeps, site: WireTapSite | null): Promise<void> {
  if (!site) { await route.abort('blockedbyclient').catch(() => undefined); return }
  const request = route.request()
  const rawUrl = request.url()
  const method = request.method().toUpperCase()
  const navigation = tappedNavigationOf(request, method)
  // Every host-produced answer (local fulfill or abort) reaches the site's `onDenied` as a full `DeniedRequest`.
  const deny = (reason: DenyReason): void => site.onDenied(deniedRequestOf(rawUrl, navigation, reason))
  const scheme = syntheticSchemeOf(rawUrl)
  if (scheme !== null) {
    deny({ kind: 'synthetic_fulfill', scheme })
    await route.fulfill({ status: 200, contentType: 'text/plain', body: '' }).catch(() => undefined)
    return
  }
  const url = URL.parse(rawUrl)
  if (url === null) { deny({ kind: 'malformed_url' }); await route.abort('blockedbyclient').catch(() => undefined); return }
  const req: TappedRequest = {
    url, method, headers: request.headers(), body: request.postData(), resourceType: request.resourceType(), navigation,
  }
  const tap = openLedgerTap(site, req)
  const { grant } = site

  const apq = classifyApqTier1Negotiation({
    method: req.method, pathAndQuery: url.pathname + url.search, body: req.body, tier: site.tier,
    ...(site.apqVerifiedReadOnlyHashes ? { verifiedReadOnlyHashes: site.apqVerifiedReadOnlyHashes } : {}),
  })
  if (apq.kind === 'negotiate' && grant.canRead(url.origin)) {
    tap?.('negotiated', site.persona, 'apq_persisted_query_not_found')
    deny({ kind: 'apq_negotiated' })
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
    deny({ kind: 'policy', code: denyReason, offGrant: !grant.canRead(url.origin) })
    grant.audit('denied', url.origin)
    tap?.('denied_policy', persona ?? site.persona, denyReason)
    await route.abort('blockedbyclient').catch(() => undefined)
    return
  }
  // Pre-send: a guarded visit's refused request never reaches the broker (nor the target).
  if (wireGuardRefuses(site.requestGuard, { method: req.method, url: url.href, setCookie: false })) {
    tap?.('denied_policy', persona ?? site.persona, 'request_guard_refused')
    deny({ kind: 'request_guard', code: 'request_guard_refused' })
    await route.abort('blockedbyclient').catch(() => undefined)
    return
  }
  await sendThroughBroker(route, context, site, req, assetHydration, persona, assetHydration ? null : tap)
}

/** Operation IR read-only verdict for a body-carrying request (GraphQL query, read-only tRPC/JSON-RPC). */
function isReadOnlyIntent(req: TappedRequest): boolean {
  return decodeOperationIntent({ url: req.url, method: req.method, headers: req.headers, body: req.body, secrets: [] }).isReadOperation
}

/** Stamp the context's immutable id onto every same-origin XHR/fetch record the site's sink receives. */
function withContextProvenance(site: WireTapSite | null, wireTapContextId: string): WireTapSite | null {
  if (!site) return null
  const stamp = (rec: WireTapRecord): WireTapRecord =>
    isXhrRecord(rec) && rec.origin === site.pageOrigin ? { ...rec, wireTapContextId } : rec
  return { ...site, onRecord: (rec, ev) => site.onRecord(stamp(rec), ev) }
}

/**
 * Install the router-history capture script and the ONE `context.route('**\/*')` handler for this context. Each install
 * mints one host-side `wireTapContextId` (never page-visible) that attributes this context's same-origin XHR/fetch.
 */
export async function installWireTap(context: WireTapContext, deps: WireTapDeps, resolveSite: () => WireTapSite | null): Promise<void> {
  const wireTapContextId = randomUUID()
  await context.addInitScript(routerTrailInitScript)
  await context.route('**/*', route =>
    interceptBrowserRequest(route, context, deps, withContextProvenance(resolveSite(), wireTapContextId)))
}
