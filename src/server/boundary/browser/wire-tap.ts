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
 * The 64-bit {@link affordanceFingerprint} of the issuing UI state is the ledger `stateId`.
 */
import { requireCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { randomUUID } from 'node:crypto'
import type { CsrfBind } from '../../../replay-spec.ts'
import { classifyApqTier1Negotiation, evaluateReadOnlyPrivilegedGuard } from '../../core/scope/policy.ts'
import type { OperationBoundaryOutcome } from '../../core/discovery/operation-ledger-types.ts'
import { headerCI } from '../../core/http/header-read.ts'
import { brokerRoundIdOf } from '../../broker-session-isolation.ts'
import { egressUniverseOf } from '../../core/ids/exchange-universe.ts'
import type { HopCustody, RuntimeForkDial, RuntimeHopRound } from '../../core/ports/kovo-scan-runtime-http.ts'
import { asRawCallerHeaders, type RawCallerHeaders } from '../../core/http/header-planes.ts'
import { redact, SENSITIVE_HTTP_HEADER_RE } from '../../redact.ts'
import { BROKER_RESPONSE_BODY_HARD_MAX_BYTES, BROWSER_FULFILL_BODY_MAX_BYTES } from '../../run-safety-budgets.ts'
import type { NamedSecret } from '../../redact.ts'
import { decodeOperationIntent, operationLedgerForRun } from '../ledger/operation-ledger.ts'
import { isGrantedLabOrigin, loadLabPagesOverHttp } from '../auth/lab-secure-cookie.ts'
import type { BrokerExchangeResult, Grant, RequestBroker } from '../transport/broker.ts'
import { classifyHostLiteral } from '../egress/gateway-address.ts'
import { responseBodyCeilingCut, type CapturedResponseBody } from '../transport/broker-response-custody.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type {
  AssetOriginScope, BrowserSeedCookie, classifyBrowserHttpRequest, resolvePersonaForBrowserRequest,
} from './scoped-browser.ts'
import type { BrowserHarvestMode } from './scoped-browser-types.ts'
import { isFrameworkRpcPost } from './scoped-browser-request-policy.ts'
import { redirectedWriteRefused, wireGuardRefuses, type BrowserRequestGuard } from './wire-tap-request-guard.ts'
import { answerLabVendorRequest } from './wire-tap-lab-vendor.ts'
import {
  brokerBodyFieldsOf, browserForwardedHeaders, isImmutableCacheControl, isStaticResourceType, tappedBodyOf, tappedBodyText,
  variesOnCredentials, type TappedBody, type TappedBodySource,
} from './wire-tap-resource-types.ts'
import {
  admitCutResponse, admitVisitSecrets, pageResponseOf, safeFulfillHeaders, type PageResponse, type RawUpstreamResponse,
} from './wire-tap-page-response.ts'
import { hopFailureOf } from './wire-tap-hop-failure.ts'
import { admitCrossOriginSend, corsFulfillHeaders, jarlessScope, tokenPersonaOf } from './cors-fulfill-parity.ts'
import { attachedCookiesOf, brokerCookieFieldsOf, shownHeadersOf, withoutMarkers } from './browser-credentials-mode.ts'
import { sendPageHop } from './wire-tap-hop-recovery.ts'
import { pageHopLifetime } from './open-page-writes.ts'
import { openBrowserHopDispatch } from './wire-tap-dispatch-span.ts'
import {
  bindDocumentNavigation, jarMirrorSecrets, mirrorJarDelta, tappedNavigationOf,
  type NavigationRequestFacts, type TappedNavigation,
} from './browser-session-hydration.ts'
import { spendsPersonaRefresh } from './persona-refresh-custody.ts'
import {
  affordanceFingerprint, documentRedirectTarget, requestPageUrl, requestStateParts, subresourceRedirectOf,
} from './wire-tap-navigation.ts'
import { deniedRequestOf, syntheticSchemeOf, type DeniedRequest, type DenyReason } from './wire-tap-nav-ledger.ts'
import { reportCustodyFailure } from './browser-custody-failure.ts'
import { wireFrameOperationOf, type WireFrameOperation } from './wire-frame-operation.ts'

export { affordanceFingerprint } from './wire-tap-navigation.ts'

/** Per-visit ceiling for captured XHR/fetch JSON bodies used by route-map/navigation discovery. */
const maxXhrBodyCharsPerVisit = 262_144
/** Per-response ceiling; route maps and config tables are small, listings can be large. */
const maxXhrBodyCharsPerRecord = 65_536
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
  request(): NavigationRequestFacts & TappedBodySource & { url(): string; method(): string; headers(): Record<string, string> }
  abort(errorCode?: string): Promise<void>
  fulfill(response: { status?: number; headers?: Record<string, string>; contentType?: string; body?: string | Buffer }): Promise<void>
}

export interface WireTapContext {
  route(url: string, handler: (route: WireTapRoute) => Promise<void> | void): Promise<void>
  addCookies?(cookies: BrowserSeedCookie[]): Promise<void>
  /** Playwright `BrowserContext.clearCookies`: one exact slot (jar-cleared cookie) or all (persona auth epoch rotated). */
  clearCookies?(filter?: { name: string; domain: string; path: string }): Promise<void>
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
export interface WireTapCapturedFrame extends WireFrameOperation {
  readonly method: string
  readonly url: string
  readonly origin: string
  readonly resourceType: string
  readonly persona: string | null
  /** Non-credential request headers (lower-cased names), e.g. `next-action`, `x-trpc-source`, `rsc`, tenant ids. */
  readonly requestHeaders: ReadonlyMap<string, string>
  readonly requestBody: string | null
  readonly requestBodyTruncated: boolean
  readonly status: number
  readonly mediaType: string
  /** Response headers (lower-cased names); credential-bearing header values are replaced, the rest redacted. */
  readonly responseHeaders: ReadonlyMap<string, string>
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
  readonly body: CapturedResponseBody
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
  /** What the hop handed the broker: method, forwarded headers, exact body and its admission. */
  readonly hop: WireTapHopFacts
  /** The raw 3xx target Chromium is handed with this document's response (`null`: it follows none). */
  readonly redirect: URL | null
}

/** The request one hop forwarded (unredacted host custody) and the origin admission it entered the broker on. */
export interface WireTapHopFacts {
  readonly method: string
  readonly resourceType: string
  readonly headers: RawCallerHeaders
  readonly body: TappedBody
  /** The very object `site.quiesceOf` resolved (`null`: refused before it, or an answer that came after the page ended). */
  readonly admission: BrowserHopQuiesce | null
}

/** Call sites forward step fields verbatim; `undefined` means "absent" and is stripped before the broker call. */
export interface WireTapBrokerScope {
  readonly session?: string | undefined
  readonly sessionGroupRole?: 'setup' | 'control' | 'probe' | 'cleanup' | undefined
  /** A `kovo.diff` phase page's jar fork of this round session handle (credentialed, rides the persona's session). */
  readonly forkFromRound?: string | undefined
  readonly csrfBind?: CsrfBind | undefined
  readonly runId?: string | undefined
  readonly assignmentId?: string | undefined
  readonly traceId?: string | undefined
  /** The one lab fork every hop dials and keys its jar under; the broker refuses any origin that fork does not serve. */
  readonly forkDial?: RuntimeForkDial | undefined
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
export type BrowserHopQuiesce = (
  | { readonly kind: 'hop_lease' }
  | { readonly kind: 'round_lease'; readonly hold: BrowserQuiesceHold }
) & {
  readonly hopCustody: HopCustody
  /** The proof round the page belongs to: the hop is judged, and latched, with every other hop of that round. */
  readonly round: RuntimeHopRound
}

/** Resolves the admission of a subrequest to `origin` (a proof round's lease there, else a broker hop lease). */
export type BrowserQuiesceOf = (origin: string) => Promise<BrowserHopQuiesce>

/** A visit made on behalf of no proof round: every subrequest enters on a broker hop lease as a shared explore hop. */
export const HOP_LEASE_ONLY: BrowserQuiesceOf = () =>
  Promise.resolve({
    kind: 'hop_lease',
    hopCustody: 'shared_explore',
    round: { kind: 'no_round', reason: 'visit_outside_round' },
  })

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
export type DefinedBrokerScope = { readonly [K in keyof WireTapBrokerScope]?: Exclude<WireTapBrokerScope[K], undefined> }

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
  /** Pre-send per-request guard: a render sweep's fence, a proof round's live-write admission, or `unguarded`. */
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
  /** Passive sink: a round hop to `url` waits out an origin outage (`wire-tap-hop-recovery.ts`). */
  readonly onHopWait?: (url: string, err: unknown) => void
  /**
   * `raw`: the broker's pre-redaction capture of `event.exchange`, for host custody only (`null`: none was delivered, or
   * the hop is asset hydration). It never rides the event or the record, which LLM-facing surfaces read.
   */
  readonly onRecord: (record: WireTapRecord, event: WireTapEvent, raw: RawUpstreamResponse | null) => void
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

function rotatesJar(exchange: BrokerExchangeResult): boolean {
  return Boolean(headerCI(exchange.respHeaders, 'set-cookie')) || (exchange.setCookies?.length ?? 0) > 0
}

/** Asset-scoped grant: broker transport still enforces DNS/SSRF/rate limits and audit. Never widens the primary grant. */
function assetScopedGrant(grant: Grant, assetOrigin: string): Grant {
  return { ...grant, canRead: origin => origin === assetOrigin || grant.canRead(origin) }
}

/**
 * Mirror non-HttpOnly session-jar cookies into the Playwright context so SPA JS (`document.cookie`, Axios XSRF
 * double-submit) observes the same values the broker sends on the wire, and clear the ones the jar just deleted (a
 * logout / auth rotation never leaves a stale cookie behind in the page). Values never leave the browser process.
 */
async function mirrorJarCookies(
  context: WireTapContext, site: WireTapSite, persona: string | undefined, origin: string,
  lease: { readonly assignmentId?: string },
): Promise<void> {
  const { session, runId, sessionGroupRole, forkFromRound, forkDial } = site.brokerScope
  // The jar the hop actually rode: a round lease's hop is keyed under the lease's worker (`brokerLeaseOf`).
  const assignmentId = lease.assignmentId ?? site.brokerScope.assignmentId
  try {
    const scope = { ...(persona ? { persona } : {}), session, runId, assignmentId, sessionGroupRole, forkFromRound, forkDial }
    const delta = site.broker.jarRotationDeltaForBrowser(scope, origin)
    admitVisitSecrets(site.secrets, jarMirrorSecrets(delta))
    await mirrorJarDelta(context, delta, requireCanonicalOrigin(origin))
  } catch (err) {
    // Best-effort mirroring: a cookie that Playwright rejects must never fail a visit (its values stay scrubbed).
    reportCustodyFailure('cookie_mirror', text => redact(text, site.secrets))(err)
  }
}

function clippedText(redacted: string, limit: number, budget: { chars: number }): { text: string; truncated: boolean } {
  const room = Math.max(0, Math.min(limit, frameCharsPerVisit - budget.chars))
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
  const requestHeaders = new Map<string, string>()
  for (const [k, v] of Object.entries(forwardedHeaders)) requestHeaders.set(k.toLowerCase(), redact(v, site.secrets))
  const url = redact(req.url.href, site.secrets)
  const wholeBody = req.body ? redact(req.body, site.secrets) : null
  const reqBody = wholeBody === null ? null : clippedText(wholeBody, frameRequestBodyChars, budget)
  const capturable = Boolean(exchange.body)
    && (capturableResponseMediaRe.test(exchange.mediaType) || /^\s*[{[]/.test(exchange.body.substring(0, 64)))
  const respBody = capturable ? clippedText(redact(exchange.body, site.secrets), frameResponseBodyChars, budget) : null
  const responseHeaders = new Map<string, string>()
  for (const [k, v] of Object.entries(exchange.respHeaders)) {
    const name = k.toLowerCase()
    responseHeaders.set(name, SENSITIVE_HTTP_HEADER_RE.test(name) ? '[redacted]' : redact(v, site.secrets))
  }
  return {
    ...wireFrameOperationOf({ origin: req.url.origin, method: req.method, url, headers: requestHeaders, body: wholeBody }),
    method: req.method,
    url,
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
  const text = redacted.substring(0, jsChunkChars)
  try {
    const url = redact(req.url.href, site.secrets)
    site.onJsChunk({
      url, origin: req.url.origin, status: exchange.status,
      body: text.length < redacted.length ? { kind: 'truncated', prefix: text } : { kind: 'complete', text },
      pageUrl: requestPageUrl(site, req),
    })
  } catch (err) {
    reportCustodyFailure('capture_sink')(err) // never breaks the page
  }
}

/**
 * One immutable same-origin script response, replayed to later visits of the same run without a broker round trip:
 * `body` is the broker-redacted projection (chunk sink), `pageBody` the exact upstream bytes (fulfill only).
 */
interface CachedStaticChunk {
  readonly status: number
  readonly contentType: string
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

/** Cache key `(forkId, personaId, origin, url)`: no chunk serves another persona's page, or another lab fork's. */
interface StaticChunkKey {
  readonly runId: string
  readonly entry: string
}

/** Cache key for a same-origin script GET (null when the request is not cache-eligible). */
function staticChunkKey(
  site: WireTapSite, req: TappedRequest, assetHydration: boolean, persona: string | undefined,
): StaticChunkKey | null {
  const { runId, forkDial } = site.brokerScope
  if (!runId || assetHydration || req.method !== 'GET' || req.resourceType !== 'script') return null
  if (req.url.origin !== site.pageOrigin) return null
  return { runId, entry: JSON.stringify([forkDial?.forkId ?? null, persona ?? null, req.url.origin, req.url.href]) }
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
    status: exchange.status, contentType: page.contentType, headers, body: exchange.body, pageBody: page.body,
    pageSecrets: page.secrets,
  })
}

/** A paused hop the host could not settle: Chromium never sends it, and the failure is reported. */
const onAbortFailed = reportCustodyFailure('route_abort')
const onFulfillFailed = reportCustodyFailure('route_fulfill')

/** Serve a cached immutable chunk locally (chunk sink still sees it, stamped with this visit's page URL). */
async function serveCachedStaticChunk(
  route: WireTapRoute, site: WireTapSite, req: TappedRequest, key: StaticChunkKey | null,
): Promise<boolean> {
  const hit = key ? staticChunkCacheFor(site.grant, key.runId, false)?.entries.get(key.entry) : undefined
  if (!hit) return false
  emitJsChunk(site, req, hit)
  admitVisitSecrets(site.secrets, hit.pageSecrets)
  const headers = corsFulfillHeaders(route.request(), req.url, hit.headers)
  await route.fulfill({ status: hit.status, headers, contentType: hit.contentType, body: hit.pageBody }).catch(onFulfillFailed)
  return true
}

interface TappedRequest {
  readonly url: URL
  readonly method: string
  readonly headers: Record<string, string>
  /** UTF-8 view of {@link TappedRequest.wireBody} (intent decoding, ledgers, guards). */
  readonly body: string | null
  /** The exact bytes Chromium sent (B5: forwarded losslessly). */
  readonly wireBody: TappedBody
  readonly resourceType: string
  /** Genuine Chromium navigation fact: only a main-frame document navigation can be a visit's `documentLoad` hop. */
  readonly navigation: TappedNavigation
}

type LedgerTap = (outcome: OperationBoundaryOutcome, persona: string | undefined) => void

/** Decode the intent BEFORE policy evaluation; returns the row recorder (null when unscoped to a run / passive). */
function openLedgerTap(site: WireTapSite, req: TappedRequest): LedgerTap | null {
  const runId = site.brokerScope.runId
  if (!runId || isStaticResourceType(req.resourceType)) return null
  const intent = decodeOperationIntent({ url: req.url, method: req.method, headers: req.headers, body: req.body, secrets: site.secrets })
  const ledger = operationLedgerForRun(runId)
  return (outcome, persona) => {
    ledger.record(intent, {
      persona: persona ?? null,
      stateId: affordanceFingerprint(requestStateParts(req, persona)),
      ...outcome,
      source: outcome.disposition === 'denied_policy' ? 'denied_intent' : 'wire',
    })
  }
}

/**
 * The broker scope of one hop. A `guarded` visit (the render sweep's fence) binds NO broker session jar, so a response's
 * `Set-Cookie` never rotates the persona's run-scoped jar and the sweep renders on. `jarIsolation: 'isolated'` with no session label
 * and no CSRF bind resolves to the broker's `unbound` jar policy (`resolveJarPolicy`): the hop carries the persona's
 * vault custody only. Fields are picked explicitly so a
 * future jar-binding scope field never silently rides a guarded hop.
 */
function brokerScopeOf(site: WireTapSite): DefinedBrokerScope {
  const defined = Object.fromEntries(Object.entries(site.brokerScope).filter(([, v]) => v !== undefined)) as DefinedBrokerScope
  const guard = site.requestGuard
  switch (guard.kind) {
    case 'unguarded':
    case 'admitted':
      return defined
    case 'guarded':
      return jarlessScope(defined)
    default:
      return assertNever(guard, 'BrowserRequestGuard')
  }
}

/**
 * The broker scope of one hop. A fork's page loads a public passive asset (a CDN script or font) from the host that
 * serves it: no fork has a copy, and the hop carries no jar. A loopback or private host may be the live lab under
 * another name, so its hop keeps the fork dial and the broker refuses it.
 */
function hopScopeOf(site: WireTapSite, url: URL, assetHydration: boolean): DefinedBrokerScope {
  const scope = brokerScopeOf(site)
  const { forkDial, ...live } = scope
  const elsewhere = forkDial !== undefined && url.origin !== forkDial.canonicalOrigin
  const publicHost = url.protocol === 'https:' && (classifyHostLiteral(url.hostname) ?? 'public') === 'public'
  return assetHydration && elsewhere && publicHost ? live : scope
}

async function sendThroughBroker(route: WireTapRoute, context: WireTapContext, site: WireTapSite, req: TappedRequest, assetHydration: boolean, persona: string | undefined, tap: LedgerTap | null): Promise<void> {
  const { url, method, resourceType } = req
  // B5: an anonymous page's or a host control hop forwards no page-set credential value (a `kovo.diff` control page's
  // round-jar fork speaks for its persona); B4: never a cache validator.
  const { sessionGroupRole, forkFromRound } = site.brokerScope
  const credentialless = site.persona === undefined || (sessionGroupRole === 'control' && forkFromRound === undefined)
  const principal = credentialless ? 'credentialless' : 'credentialed'
  const forwardedHeaders = browserForwardedHeaders(asRawCallerHeaders(req.headers), { assetHydration, principal })
  const facts = { method, resourceType, headers: forwardedHeaders, body: req.wireBody }
  let admission: BrowserHopQuiesce | null = null
  let speaker = persona // whom the hop speaks for, once its preflight is answered
  const scope = hopScopeOf(site, url, assetHydration)
  const base = { method, url: '', origin: url.origin, resourceType }
  const cacheKey = staticChunkKey(site, req, assetHydration, persona)
  if (await serveCachedStaticChunk(route, site, req, cacheKey)) return
  const capture: { raw: RawUpstreamResponse | null } = { raw: null }
  const hop = openBrowserHopDispatch({ grant: site.grant, url, method, assetHydration, universe: egressUniverseOf(scope.forkDial) })
  const lifetime = pageHopLifetime({
    method, runId: scope.runId, pageEnd: site.signal, settle: () => hop.settle(),
    scrub: text => redact(text, site.secrets),
    recordLate: exchange => { // for the run's recorder alone: of no resource type or admission, so of no page and no round
      hop.bind(exchange)
      site.onRecord({ ...base, resourceType: 'other', url: redact(url.href, site.secrets), status: exchange.status }, {
        url, exchange, assetHydration, redirect: null, hop: { ...facts, admission: null },
      }, capture.raw)
    },
  })
  try {
    // A proof round's page re-enters the round's own exclusive hold on the origin instead of queueing behind it.
    const admitted = (admission = await site.quiesceOf(url.origin))
    const lease = brokerLeaseOf(admitted)
    const hopGrant = assetHydration ? assetScopedGrant(site.grant, url.origin) : site.grant
    const egress = { plane: 'page_http', load: resourceType === 'document' ? 'document' : 'subresource',
      // The admission's round, never the jar's: a page on its own fork of the round's jar is still a hop of that round.
      roundId: brokerRoundIdOf(admitted.round),
      admitRepeatedWrite: async (repeated: { readonly method: string; readonly url: string }) => {
        if (await wireGuardRefuses(site.requestGuard, repeated))
          throw new Error('request_guard_refused: the visit guard refused a repeated write')
      },
    } as const
    // The app's own CORS preflight answer, asked for as Chromium does: no persona, no jar, no redirect.
    const sendPreflight = (headers: Record<string, string>) => site.broker.executeHttp({
      origin: url.origin, method: 'OPTIONS', pathAndQuery: url.pathname + url.search, headers,
      ...jarlessScope(scope), ...lease, hopCustody: admitted.hopCustody, followRedirects: false, egress,
      discardResponseCookies: true, disableAutoReauth: true, secrets: site.secrets, timeoutMs: site.timeoutMs,
    }, hopGrant, site.signal)
    const attached = attachedCookiesOf(route.request(), url, site.pageOrigin)
    const tokenAlone = attached === 'none'
    const send = async (): Promise<BrokerExchangeResult> => {
      await admitCrossOriginSend(route.request(), url, !tokenAlone, sendPreflight)
      const asked = tokenAlone ? tokenPersonaOf(route.request(), persona, hopGrant.personas) : persona
      speaker = attached === 'every' ? persona : undefined // the broker says whether any of the login is sent
      return site.broker.executeHttp({
        origin: url.origin,
        method: method as 'GET' | 'HEAD' | 'OPTIONS' | 'POST' | 'PUT' | 'PATCH' | 'DELETE',
        pathAndQuery: url.pathname + url.search,
        headers: forwardedHeaders,
        ...brokerBodyFieldsOf(req.wireBody),
        ...(asked ? { persona: asked } : {}),
        // Host-attested app-JS origin: only page fetch/XHR teaches the jar the app's echoed CSRF cookie (C99 M5).
        ...(!assetHydration && (resourceType === 'fetch' || resourceType === 'xhr')
          ? { browserInitiator: { kind: 'app_js', resourceType } }
          : {}),
        ...scope,
        ...brokerCookieFieldsOf(attached),
        ...lease, hopCustody: admitted.hopCustody,
        onQuiesceAdmitted: sender => {
          if (attached !== 'every') speaker = sender ?? undefined
          hop.onQuiesceAdmitted()
        },
        // Chromium follows each 3xx by its own CORS rules, and the next hop is tapped again (`wire-tap-native-hops.ts`).
        followRedirects: false,
        egress,
        // Pages need whole bodies: capture up to the registered ceiling, and read a larger body to its end for the page.
        maxBodyBytes: BROKER_RESPONSE_BODY_HARD_MAX_BYTES,
        wholeBodyMaxBytes: BROWSER_FULFILL_BODY_MAX_BYTES,
        secrets: site.secrets,
        timeoutMs: site.timeoutMs,
        // Fail closed: raw bytes without their redaction set could never be re-redacted at DOM egress.
        onRawResponse: raw => { capture.raw = Array.isArray(raw.redactionSecrets) ? raw : null },
        ...lifetime.asked,
      }, hopGrant, lifetime.signal)
    }
    const exchange = await lifetime.answer(sendPageHop({
      runtime: () => site.broker.runtime, runId: scope.runId, origin: url.origin, method,
      pageOrigin: site.pageOrigin, navigation: req.navigation, hasOriginAnswered: o => site.broker.hasOriginAnswered(o),
      admission: admitted, signal: site.signal, onWait: err => site.onHopWait?.(url.href, err),
    }, send))
    // Only responses that rotate the jar (`Set-Cookie`) need a Playwright cookie mirror; a guarded
    // visit's hop bound no jar (`brokerScopeOf`), so there is none to mirror (never the persona's live jar).
    if (!assetHydration && site.requestGuard.kind !== 'guarded' && rotatesJar(exchange)) {
      await mirrorJarCookies(context, site, persona, url.origin, lease)
    }
    if (responseBodyCeilingCut(exchange)) {
      admitCutResponse(req.resourceType, requireCanonicalOrigin(req.url.origin), exchange, capture.raw)
    }
    const upstream = pageResponseOf(exchange, capture.raw)
    // The page's copy only: the record, the frame and the raw capture keep the header the app sent.
    const page = { ...upstream, headers: loadLabPagesOverHttp(isGrantedLabOrigin(site))(url, upstream.headers) }
    admitVisitSecrets(site.secrets, page.secrets)
    if (cacheKey) rememberStaticChunk(site.grant, cacheKey, exchange, page)
    const redirectTarget = documentRedirectTarget(site, req, exchange.status, page.headers)
    const redirect = subresourceRedirectOf(site, req, exchange.status, page.headers)
    if (redirect.kind !== 'refused') tap?.({ disposition: 'sent', delivery: 'fulfilled' }, speaker)
    else tap?.({ disposition: 'denied_policy', denyReason: 'broker_denied' }, speaker)
    const previewEligible = url.origin === site.pageOrigin || (!assetHydration && site.grant.canRead(url.origin))
    let frame: WireTapCapturedFrame | undefined
    if (!assetHydration && previewEligible) {
      if (isStaticResourceType(resourceType)) emitJsChunk(site, req, exchange)
      else if (site.onCapturedFrame) {
        frame = buildCapturedFrame(site, req, forwardedHeaders, exchange, speaker)
        try { site.onCapturedFrame(frame) } catch (err) { reportCustodyFailure('capture_sink')(err) } // never breaks the page
      }
    }
    if (!assetHydration) hop.bind(exchange) // the recorder closes `hop`
    bindDocumentNavigation(exchange, req.navigation, url, redirectTarget ?? null)
    site.onRecord({
      ...base,
      url: redact(url.href, site.secrets),
      status: exchange.status,
      ...(isXhrRecord(req) ? captureXhrJsonBody(exchange, previewEligible, site.secrets, site.xhrBodyBudget) : {}),
    }, {
      url, exchange, assetHydration, redirect: redirectTarget ?? null,
      hop: { ...facts, admission }, ...(frame ? { frame } : {}),
    }, assetHydration ? null : capture.raw)
    if (redirect.kind === 'refused') {
      site.onDenied(deniedRequestOf(url.href, req.navigation, {
        kind: 'broker_failed', code: redirect.code, detail: `redirect refused (${redirect.code})`,
      }))
      await route.abort('blockedbyclient').catch(onAbortFailed)
      return
    }
    const next = redirect.kind === 'followed' ? redirect.target : redirectTarget
    if (await redirectedWriteRefused(site.requestGuard, method, exchange.status, next)) {
      site.onDenied(deniedRequestOf(next!.href, req.navigation, { kind: 'request_guard', code: 'request_guard_refused' }))
      await route.abort('blockedbyclient').catch(onAbortFailed)
      return
    }
    await route.fulfill({
      status: exchange.status,
      headers: corsFulfillHeaders(route.request(), url, safeFulfillHeaders(page.headers, redirectTarget)),
      contentType: page.contentType,
      body: page.body,
    }).catch(onFulfillFailed)
  } catch (err) {
    const failure = hopFailureOf(err)
    tap?.(failure.outcome, speaker)
    site.onDenied(deniedRequestOf(url.href, req.navigation, { kind: 'broker_failed', code: failure.code, detail: failure.detail }))
    site.onRecord({ ...base, url: redact(url.href, site.secrets), status: null }, {
      url, exchange: null, assetHydration, redirect: null, error: err, hop: { ...facts, admission },
    }, null)
    await route.abort('blockedbyclient').catch(onAbortFailed)
  } finally { lifetime.end() } // EP-W0 pre-send span: unadmitted = no trace; admitted, never recorded = abandoned span
}

/** The single interception pipeline shared by every scoped-browser context (see module doc). */
export async function interceptBrowserRequest(route: WireTapRoute, context: WireTapContext, deps: WireTapDeps, site: WireTapSite | null): Promise<void> {
  if (!site) { await route.abort('blockedbyclient').catch(onAbortFailed); return }
  const request = route.request()
  const rawUrl = request.url()
  const method = request.method().toUpperCase()
  const navigation = tappedNavigationOf(request, method)
  // Every host-produced answer (local fulfill or abort) reaches the site's `onDenied` as a full `DeniedRequest`.
  const deny = (reason: DenyReason): void => site.onDenied(deniedRequestOf(rawUrl, navigation, reason))
  const scheme = syntheticSchemeOf(rawUrl)
  if (scheme !== null) {
    deny({ kind: 'synthetic_fulfill', scheme })
    await route.fulfill({ status: 200, contentType: 'text/plain', body: '' }).catch(onFulfillFailed)
    return
  }
  const url = URL.parse(rawUrl)
  if (url === null) { deny({ kind: 'malformed_url' }); await route.abort('blockedbyclient').catch(onAbortFailed); return }
  const headers = withoutMarkers(request.headers())
  const wireBody = tappedBodyOf(method, headers, request)
  if (wireBody.kind === 'unavailable') {
    // B5: a declared body Chromium neither exposes nor attests empty is never sent body-less (fail closed).
    deny({ kind: 'policy', code: 'request_body_unavailable', offGrant: false })
    await route.abort('blockedbyclient').catch(onAbortFailed)
    return
  }
  const req: TappedRequest = {
    url, method, headers, body: tappedBodyText(wireBody), wireBody, resourceType: request.resourceType(), navigation,
  }
  // A faked vendor page of the lab: answered through the lab gate, outside the broker (`wire-tap-lab-vendor.ts`).
  if (await answerLabVendorRequest(route, context, site, req)) return
  const tap = openLedgerTap(site, req)
  const { grant } = site

  const apq = classifyApqTier1Negotiation({
    method: req.method, pathAndQuery: url.pathname + url.search, body: req.body, tier: site.tier,
  })
  if (apq.kind === 'negotiate' && grant.canRead(url.origin)) {
    tap?.({ disposition: 'negotiated', denyReason: 'apq_persisted_query_not_found' }, site.persona)
    deny({ kind: 'apq_negotiated' })
    await route.fulfill({ status: 200, contentType: 'application/json', body: APQ_NOT_FOUND_BODY }).catch(onFulfillFailed)
    return
  }

  const decision = deps.classify({
    method: req.method, url: rawUrl, body: req.body, tier: site.tier, canRead: origin => grant.canRead(origin),
    allowLocalLab: site.allowLocalLab, assetScope: site.assetScope, scopePolicy: grant.scopePolicy,
    headers: req.headers, ...(site.harvestMode ? { harvestMode: site.harvestMode } : {}),
  })
  const { allowed } = decision
  const assetHydration = allowed && decision.assetHydration
  const persona = allowed ? deps.resolvePersona({
    persona: site.persona, pageOrigin: site.pageOrigin, targetOrigin: url.origin, grant, assetHydration,
    // With the markers: a request Chromium attaches cookies to speaks for the persona, whatever loads it.
    resourceType: req.resourceType, requestHeaders: shownHeadersOf(request), validatedFetch: site.validatedFetch ?? null,
  }) : undefined
  let denyReason = allowed ? null : (decision.reason ?? 'denied')
  if (!denyReason && persona && site.readOnlyPrivileged && url.href !== site.readOnlyPrivileged.primaryHref) {
    denyReason = evaluateReadOnlyPrivilegedGuard({
      method: req.method, origin: url.origin, pathAndQuery: url.pathname + url.search, body: req.body, headers: req.headers,
      sessionEndRoutes: site.broker.sessionEndRoutes(site.brokerScope.runId, grant),
      readOperation: decision.readOnlyGraphql || (req.method === 'POST' && isReadOnlyIntent(req)),
    }).reason
  }
  if (!denyReason && persona && spendsPersonaRefresh(grant.personas?.get(persona), req)) denyReason = 'persona_refresh_custody'
  if (denyReason) {
    deny({ kind: 'policy', code: denyReason, offGrant: !grant.canRead(url.origin) })
    grant.audit('denied', url.origin)
    tap?.({ disposition: 'denied_policy', denyReason }, persona ?? site.persona)
    await route.abort('blockedbyclient').catch(onAbortFailed)
    return
  }
  // Pre-send: a guarded visit's refused request never reaches the broker (nor the target).
  if (await wireGuardRefuses(site.requestGuard, { method: req.method, url: url.href })) {
    tap?.({ disposition: 'denied_policy', denyReason: 'request_guard_refused' }, persona ?? site.persona)
    deny({ kind: 'request_guard', code: 'request_guard_refused' })
    await route.abort('blockedbyclient').catch(onAbortFailed)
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
  return { ...site, onRecord: (rec, ev, raw) => site.onRecord(stamp(rec), ev, raw) }
}

/**
 * Install the ONE `context.route('**\/*')` handler for this context. Each install mints one host-side `wireTapContextId` (never page-visible) that attributes this context's same-origin XHR/fetch.
 */
export async function installWireTap(context: WireTapContext, deps: WireTapDeps, resolveSite: () => WireTapSite | null): Promise<void> {
  const wireTapContextId = randomUUID()
  await context.route('**/*', route =>
    interceptBrowserRequest(route, context, deps, withContextProvenance(resolveSite(), wireTapContextId)))
}
