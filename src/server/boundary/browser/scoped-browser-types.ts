import type { BrowserBuiltinCheck, CsrfBind } from '../../../replay-spec.ts'
import type {
  RuntimeBrowserShortAlias,
  RuntimeBrowserSubresources,
} from '../../core/ports/kovo-scan-runtime.ts'
import type { BrokerExchangeResult } from '../transport/broker.ts'
import type { SecondOrderStore } from '../transport/canary-broker.ts'
import type { NamedSecret } from '../../redact.ts'
import type { BrowserSeedCookie } from './scoped-browser.ts'
import type { BrowserQuiesceOf, WireTapCapturedFrame, WireTapJsChunk } from './wire-tap.ts'

/** Structural wire frame forwarded by the WireTap capture sink (redacted, bounded). */
export type BrowserCapturedFrame = WireTapCapturedFrame
/** Same-grant script chunk forwarded by the WireTap chunk sink (redacted, bounded). */
export type BrowserJsChunk = WireTapJsChunk

/**
 * Browser harvest mode. `read_only` (default) never submits forms and only sends read operations below Tier 2;
 * `safe_interactive` (Tier >= 2) additionally exercises navigation/modals plus bounded benign form submits and
 * permits same-origin framework RPC / create POST/PUT/PATCH, while hard-aborting every DELETE and any
 * session-destructive operation (logout, account teardown, credential reset, ...).
 */
export type BrowserHarvestMode = 'read_only' | 'safe_interactive'

export interface BrowserSameSiteFetchRequest {
  origin: string
  pathAndQuery: string
  method?: 'GET' | 'HEAD' | 'OPTIONS'
  credentials?: 'include' | 'same-origin' | 'omit'
}

/**
 * Session material for a single persona. The vault is owned by another stream, so this bundle is
 * resolved through an optional hook / structural fields and never requires a schema change here.
 */
export interface BrowserSessionBundle {
  cookies?: BrowserSeedCookie[]
  localStorage?: Record<string, string>
  sessionStorage?: Record<string, string>
  /** Pre-built storage hydration init script. */
  initScript?: string | null
  /** Per-origin request headers attached to the persona (broker still injects on the wire). */
  headers?: Record<string, string>
}

/** Passive CDN/static hydration scope. Active probing never uses this allowance. */
export interface AssetOriginScope {
  origins?: readonly string[]
  allowlist?: (origin: string) => boolean
}

export type BrowserInteractiveAction =
  | { type: 'fill'; selector: string; value: string }
  | { type: 'click'; selector: string }
  /** Pointer hover (mouseover / pointerenter) over the element: reaches tooltip and hover-rendered DOM. */
  | { type: 'hover'; selector: string }
  | { type: 'select_option'; selector: string; value: string }
  | { type: 'wait_for_selector'; selector: string; timeoutMs?: number }
  | { type: 'wait_for_xhr'; urlPattern?: string; timeoutMs?: number }
  /** Same-page navigation to an absolute in-grant URL (every request still rides the WireTap). */
  | { type: 'navigate'; url: string }
  /** Full rendered `outerHTML` (redacted) returned on the outcome `data.html` for the caller to persist. */
  | { type: 'dom_snapshot' }
  | { type: 'evaluate_builtin'; builtinCheck: BrowserBuiltinCheck }
  | { type: 'dom_xss_sink_hook' }
  /** Populate an `<input type="file">` with host-minted in-memory canary files (never host filesystem paths). */
  | { type: 'set_input_files'; selector: string; files: readonly BrowserInputFile[] }

/** One in-memory file for `set_input_files`: basename-only name, MIME type, and UTF-8 text or base64 bytes. */
export interface BrowserInputFile {
  name: string
  mimeType: string
  content: string
  encoding: 'utf8' | 'base64'
}

/** Playwright `FilePayload`: an in-memory file buffer (no path form is ever constructed). */
export interface PlaywrightFilePayload {
  name: string
  mimeType: string
  buffer: Buffer
}

export interface BrowserDomSinkTrace {
  sink:
    | 'innerHTML'
    | 'outerHTML'
    | 'document.write'
    | 'eval'
    | 'Function'
    | 'location.href'
    | 'postMessage'
  preview: string
  containsCanary: boolean
  timestamp: number
}

export interface BrowserActionOutcome {
  type: BrowserInteractiveAction['type']
  ok: boolean
  detail?: string
  data?: Record<string, unknown>
}

export interface BrowserVisitRequest {
  origin: string
  pathAndQuery: string
  persona?: string
  session?: string
  sessionGroupRole?: 'setup' | 'control' | 'probe' | 'cleanup'
  csrfBind?: CsrfBind
  runId?: string
  assignmentId?: string
  traceId?: string
  /** Origin quiesce admission of every subrequest (a proof round's held leases); absent = the visit runs for no round. */
  quiesceOf?: BrowserQuiesceOf
  checkKind?: 'dom_xss' | 'postmessage' | 'client_storage' | 'xhr_leak'
  canaryToken?: string
  /** Optional host-minted per-probe nonce for isolated `exposeBinding` execution attestation (C-8). */
  attestationNonce?: string
  selector?: string
  postMessageOrigin?: string
  postMessagePayload?: unknown
  sameSiteFetch?: BrowserSameSiteFetchRequest
  actions?: BrowserInteractiveAction[]
  enableSinkHook?: boolean
  timeoutMs?: number
  waitAfterLoadMs?: number
  secrets?: readonly NamedSecret[]
  /** Session material (HttpOnly cookies + web storage) for pooled per-persona contexts. */
  sessionBundle?: BrowserSessionBundle
  /** Per-visit passive asset hydration origins (merged with ScopedBrowserOptions.assetOrigins). */
  assetOrigins?: readonly string[]
  /** Defaults to true: never click form submits or destructive controls. */
  readOnlyMode?: boolean
  /** Defaults to `read_only`; `safe_interactive` is honored at Tier >= 2 only (pooled visits). */
  harvestMode?: BrowserHarvestMode
  /** Structural sink for captured operation-bearing wire frames (request body/headers + response body). */
  onCapturedFrame?: (frame: BrowserCapturedFrame) => void
  /** Structural sink for same-grant script chunks (route/action discovery). */
  onJsChunk?: (chunk: BrowserJsChunk) => void
  /** Replace fixed settle sleeps with network-idle + DOM-stability waits. Defaults to true when pooled. */
  waitForNetworkIdle?: boolean
  onExchange?: (exchange: BrokerExchangeResult) => string | void
}

export interface BrowserFormSummary {
  action: string
  method: string
  inputNames: string[]
}

export interface BrowserXhrRecord {
  method: string
  url: string
  origin: string
  resourceType: string
  status: number | null
  /**
   * Response media type for same-origin XHR/fetch calls whose body was captured for discovery.
   * Headers are never copied into the record.
   */
  mediaType?: string
  /** Bounded, redacted JSON-ish response preview for same-origin XHR/fetch (no headers, no secrets). */
  bodyPreview?: string
  /** `true` when the preview was cut (per-record cap) or skipped (per-visit preview budget spent). */
  bodyPreviewTruncated?: boolean
}

/** Shown vs total items of one capped visit-report list; `totalIsLowerBound` when the collector itself was full. */
export interface BrowserListWindow {
  shown: number
  total: number
  totalIsLowerBound: boolean
}

/** Capped visit-report lists that dropped items (keys absent when the whole list fit). */
export type BrowserListTruncation = Partial<
  Record<'links' | 'forms' | 'xhrRequests' | 'allRequests' | 'blockedOrigins', BrowserListWindow>
>

/**
 * Raw `message` handler source (`Function.prototype.toString`) as advisory evidence for the reader. The preview is
 * bounded by a registered ceiling; `sourceChars` is the full source length and `previewTruncated` marks a clip.
 */
export interface BrowserPostMessageHandlerPreview {
  preview: string
  sourceChars: number
  previewTruncated: boolean
}

export interface BrowserPostMessageSummary {
  count: number
  hasOnMessage: boolean
  handlers: BrowserPostMessageHandlerPreview[]
  observedEvents: number
  /** True only when the untrusted-origin canary message produced an observed effect (canary newly in DOM / sink). */
  canaryHandledWithoutOriginCheck: boolean
}

export interface BrowserSelectorResult {
  selector: string
  matched: boolean
  count: number
  textPreview: string
}

export interface BrowserFetchResult {
  url: string
  origin: string
  method: string
  credentials: string
  ok: boolean
  status: number | null
  contentType: string | null
  bodyPreview: string
  bodyBytes: number
  error: string | null
}

export interface BrowserRedirectSummary {
  initialUrl: string
  finalUrl: string
  redirected: boolean
  finalOrigin: string
  redirectOrigins: string[]
  blockedRedirectAttempt: boolean
}

export interface BrowserExecutionAttestation {
  /** Cryptographically random per-probe nonce minted on the host (never deterministic). */
  nonce: string
  /** Playwright `exposeBinding` callback name registered on the page. */
  bindingName: string
  /** True ONLY when the host-side `exposeBinding` callback received an exact matching nonce. */
  verified: boolean
  /** Number of valid host-attested callback invocations received with the matching nonce. */
  callbackCount: number
  /** Rejected/forged callback attempts (wrong nonce, missing nonce, cross-origin frame, etc.). */
  rejectedAttempts: number
  /** Distinct verified sink/execution tags reported through the host-attested binding callback, up to the ceiling. */
  attestedSinks: string[]
  /**
   * Verified callbacks whose not-yet-recorded sink tag arrived after `attestedSinks` hit the attestor's registered
   * ceiling (`HOST_EXECUTION_ATTESTATION_BUDGETS.maxSinkTags`) and was dropped; `0` when nothing was clipped.
   */
  sinkTagsOmitted: number
  /**
   * Origin of the first verified callback that carried one (its executing-context `runtimeOrigin` when attested,
   * else its URL-derived origin); `attestedAt` is that SAME callback's clock whenever this is non-null.
   */
  frameOrigin: string | null
  /** Host timestamp (ms) of the callback `frameOrigin` came from (the first verified callback when none carried one). */
  attestedAt: number | null
  /**
   * Every verified callback's `(frameUrl, runtimeOrigin)` tuple in arrival order, up to the attestor's sink ceiling;
   * `callbackCount > callbacks.length` marks the overflow (never a silent drop). Always set by the host attestor;
   * absent only on a snapshot re-derived from recorded custody (which keeps no per-callback tuples).
   */
  callbacks?: BrowserAttestedCallback[]
  /** The C-8 short alias outcome; a `collided` alias voids even nonce-matching alias calls (`voidedCalls`). */
  shortAlias: RuntimeBrowserShortAlias
}

/** C-8 short-alias collision-check state (see {@link RuntimeBrowserShortAlias}). */
export type ShortBindingStatus = RuntimeBrowserShortAlias['status']

/** One verified C-8 binding callback: the invoking frame's URL and the origin its script actually executed in. */
export interface BrowserAttestedCallback {
  frameUrl: string
  /**
   * The executing context's `self.origin`, read host-side from the invoking Playwright frame (a sandboxed frame reads
   * `"null"` and never verifies); `null` only for a structural source handle with no `evaluate` (no runtime reading).
   */
  runtimeOrigin: string | null
  attestedAt: number
}

/**
 * Host-side runtime-origin reading of one binding call's invoking frame: `attested` carries the executing context's
 * `self.origin` verbatim (`"null"` for an opaque origin); `unreadable` = the frame detached / the read threw.
 */
export type BindingRuntimeOrigin =
  | { readonly kind: 'attested'; readonly origin: string }
  | { readonly kind: 'unreadable' }

export interface BrowserVisitResult {
  origin: string
  finalUrl: string
  title: string
  status: number | null
  domSnippet: string
  /** True when the registered DOM snapshot ceiling clipped `domSnippet`; absent on producers without a ceiling. */
  domSnippetTruncated?: boolean
  links: string[]
  forms: BrowserFormSummary[]
  xhrRequests: BrowserXhrRecord[]
  allRequests?: BrowserXhrRecord[]
  blockedOrigins: string[]
  consoleMessages: Array<{ type: 'error' | 'warning'; text: string }>
  postMessageListeners: BrowserPostMessageSummary
  cookieNames: string[]
  localStorageKeys: string[]
  sessionStorageKeys: string[]
  canaryCheck: {
    token: string | null
    triggered: boolean
    detail: string | null
    attested?: boolean
    nonce?: string | null
  }
  /** Host-minted isolated-world `exposeBinding` execution attestation (C-8). */
  attestation?: BrowserExecutionAttestation
  /** Verified trace sinks backed strictly by host-attested binding callbacks (never unverified sentinels). */
  attestedSinks?: string[]
  domSinkTraces: BrowserDomSinkTrace[]
  actionResults?: BrowserActionOutcome[]
  builtinResults?: Record<string, Record<string, unknown>>
  selectorResult?: BrowserSelectorResult | null
  fetchResult?: BrowserFetchResult | null
  redirectSummary?: BrowserRedirectSummary
  /** Present when a capped list (links/forms/xhr/requests/blocked origins) dropped items: never a silent loss. */
  listTruncation?: BrowserListTruncation
  exchangeIds: string[]
  exchanges: BrokerExchangeResult[]
  durationMs: number
  /** Isolated-visit passive subresource gate facts; absent on hand-built results without the gate. */
  subresources?: RuntimeBrowserSubresources
}

interface PlaywrightRoute {
  request(): {
    url(): string
    method(): string
    headers(): Record<string, string>
    postData(): string | null
    resourceType(): string
  }
  abort(errorCode?: string): Promise<void>
  fulfill(response: {
    status?: number
    headers?: Record<string, string>
    contentType?: string
    body?: string | Buffer
  }): Promise<void>
}

export interface PlaywrightBindingSource {
  context?: unknown
  page?: unknown
  /** `evaluate` reads the executing context's `self.origin` (every real Playwright `Frame` exposes it). */
  frame?: { url?(): string; evaluate?(expression: string): Promise<unknown> }
}

export interface PlaywrightPage {
  on(event: 'console', listener: (msg: { type(): string; text(): string }) => void): void
  on(event: 'pageerror', listener: (err: Error) => void): void
  exposeBinding?(
    name: string,
    callback: (source: PlaywrightBindingSource, ...args: unknown[]) => unknown,
    options?: { handle?: boolean },
  ): Promise<void>
  goto(
    url: string,
    options?: { waitUntil?: 'load' | 'domcontentloaded' | 'networkidle'; timeout?: number },
  ): Promise<{ status(): number } | null>
  waitForTimeout(ms: number): Promise<void>
  waitForLoadState?(
    state?: 'load' | 'domcontentloaded' | 'networkidle',
    options?: { timeout?: number },
  ): Promise<void>
  fill?(selector: string, value: string, options?: { timeout?: number }): Promise<void>
  click?(selector: string, options?: { timeout?: number }): Promise<void>
  hover?(selector: string, options?: { timeout?: number }): Promise<void>
  selectOption?(selector: string, values: string, options?: { timeout?: number }): Promise<string[]>
  waitForSelector?(selector: string, options?: { timeout?: number }): Promise<unknown>
  /** Absent on structural fakes only: `set_input_files` then fails closed (no DOM-side fallback path). */
  setInputFiles?(
    selector: string,
    files: PlaywrightFilePayload[],
    options: { strict: true; timeout: number },
  ): Promise<void>
  url(): string
  title(): Promise<string>
  evaluate<T, A = undefined>(fn: (arg: A) => T | Promise<T>, arg?: A): Promise<T>
  close(): Promise<void>
}

export interface PlaywrightContext {
  addInitScript(script: string | (() => void)): Promise<void>
  exposeBinding?(
    name: string,
    callback: (source: PlaywrightBindingSource, ...args: unknown[]) => unknown,
    options?: { handle?: boolean },
  ): Promise<void>
  addCookies?(
    cookies: Array<{
      name: string
      value: string
      domain: string
      path: string
      secure?: boolean
      httpOnly?: boolean
      sameSite?: 'Strict' | 'Lax' | 'None'
      expires?: number
    }>,
  ): Promise<void>
  setExtraHTTPHeaders?(headers: Record<string, string>): Promise<void>
  route(url: string, handler: (route: PlaywrightRoute) => Promise<void> | void): Promise<void>
  routeWebSocket?(
    url: string,
    handler: (ws: PlaywrightWebSocketRoute) => Promise<void> | void,
  ): Promise<void>
  newPage(): Promise<PlaywrightPage>
  close(): Promise<void>
}

export interface PlaywrightBrowserLike {
  newContext(options?: Record<string, unknown>): Promise<PlaywrightContext>
  close(): Promise<void>
}

export interface ScopedBrowserOptions {
  launchBrowser?: () => Promise<PlaywrightBrowserLike>
  storage?: SecondOrderStore
  /** Passive CDN/static GET hydration allowlist (active probing stays on target origins). */
  assetOrigins?: readonly string[]
  assetOriginAllowlist?: (origin: string) => boolean
  /** Optional injectable DNS resolver for deterministic EgressGateway loopback proxy tests. */
  proxyResolveHost?: (hostname: string) => Promise<string[]>
}

export interface PlaywrightWebSocketRoute {
  url(): string
  close(options?: { code?: number; reason?: string }): Promise<void> | void
  connectToServer?(): Promise<void> | void
}

export interface HostExecutionAttestor {
  readonly nonce: string
  readonly bindingName: string
  /**
   * Process a host-side binding callback invocation from Playwright `page.exposeBinding`. `runtimeOrigin` is the
   * invoking frame's host-read executing origin; omitting it for a source frame that exposes `evaluate` fails closed.
   */
  handleBindingCall(
    source: PlaywrightBindingSource | undefined,
    rawNonce: unknown,
    rawSink?: unknown,
    runtimeOrigin?: BindingRuntimeOrigin,
  ): { attested: boolean }
  /** Attach the isolated binding to a Playwright page. Returns false (fail-closed) when unsupported. */
  attachToPage(page: PlaywrightPage): Promise<boolean>
  /** Immutable host-owned attestation state snapshot. */
  snapshot(): BrowserExecutionAttestation
  /** Compute verified `trace.sinks` backed strictly by a matching host-minted callback nonce. */
  verifySinks(input?: {
    executedSentinels?: readonly string[]
    title?: string | null
    domSinkTraces?: readonly BrowserDomSinkTrace[]
  }): string[]
}

export interface BrowserRequestClassification {
  allowed: boolean
  assetHydration: boolean
  readOnlyGraphql: boolean
  reason: string | null
}
