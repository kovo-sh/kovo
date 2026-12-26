import type { BrowserBuiltinCheck, CsrfBind } from '../../../replay-spec.ts'
import type {
  RuntimeBrowserBindingAttachment,
  RuntimeBrowserBindingChannel,
  RuntimeBrowserDocumentLoad,
  RuntimeBrowserInputFile,
  RuntimeBrowserPriorNonceCalls,
  RuntimeBrowserShortAlias,
  RuntimeBrowserSubresources,
} from '../../core/ports/kovo-scan-runtime.ts'
import type { RuntimeForkDial } from '../../core/ports/kovo-scan-runtime-http.ts'
import type { VisitExchangeSink } from './wire-tap-page-response.ts'
import type { BrokerExchangeResult } from '../transport/broker.ts'
import type { SecondOrderStore } from '../transport/canary-broker.ts'
import type { NamedSecret } from '../../redact.ts'
import type { HostCdpSession } from './browser-witness-cdp.ts'
import type { CommittedDocumentUrl } from './frame-committed-url-tracker.ts'
import type { ObservedDialog } from './scoped-browser-attestor.ts'
import type { BrowserQuiesceOf, WireTapCapturedFrame, WireTapJsChunk } from './wire-tap.ts'
import type { BrowserRequestGuard } from './wire-tap-request-guard.ts'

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
  /**
   * Genuine top-level `<form method="post">` navigation submitted by Chromium from the current document, which must sit
   * on `declaredOrigin` (the visit origin): `Origin`, `Sec-Fetch-*` and `SameSite` cookie semantics are the browser's.
   */
  | {
      type: 'form_post_navigate'
      url: string
      fields: Readonly<Record<string, string>>
      declaredOrigin: string
    }
  /** Full rendered `outerHTML` (redacted) returned on the outcome `data.html` for the caller to persist. */
  | { type: 'dom_snapshot' }
  | { type: 'evaluate_builtin'; builtinCheck: BrowserBuiltinCheck }
  | { type: 'dom_xss_sink_hook' }
  /** Populate an `<input type="file">` with host-minted in-memory canary files (never host filesystem paths). */
  | { type: 'set_input_files'; selector: string; files: readonly BrowserInputFile[] }

/** One in-memory file for `set_input_files`: the runtime port's upload file (one definition across the seam). */
export type BrowserInputFile = RuntimeBrowserInputFile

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

/**
 * One interactive action's outcome: a success may carry action output (`data`, e.g. `dom_snapshot`'s redacted
 * `html`); a failure always names why (redacted `detail`) and never carries output.
 */
export type BrowserActionOutcome =
  | {
      type: BrowserInteractiveAction['type']
      ok: true
      detail?: string
      data?: Record<string, unknown>
    }
  | { type: BrowserInteractiveAction['type']; ok: false; detail: string; data?: never }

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
  /** The one lab fork every hop of the visit dials (`BrokerHttpRequest.forkDial`); absent = the live target. */
  forkDial?: RuntimeForkDial
  /** Origin quiesce admission of every subrequest (a proof round's held leases); absent = the visit runs for no round. */
  quiesceOf?: BrowserQuiesceOf
  /** Pre-send per-request WireTap guard (a render sweep's safety fence); an unfenced visit names `unguarded`. */
  requestGuard: BrowserRequestGuard
  checkKind?: 'dom_xss' | 'postmessage' | 'client_storage' | 'xhr_leak'
  canaryToken?: string
  /** Optional host-minted per-probe nonce for host CDP binding execution attestation (C-8). */
  attestationNonce?: string
  selector?: string
  postMessageOrigin?: string
  postMessagePayload?: unknown
  sameSiteFetch?: BrowserSameSiteFetchRequest
  actions?: BrowserInteractiveAction[]
  enableSinkHook?: boolean
  timeoutMs?: number
  /** Caller-requested extra dwell after structural hydration quiescence (absent = none), within the visit budget. */
  waitAfterLoadMs?: number
  secrets?: readonly NamedSecret[]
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
  onExchange?: (...hop: Parameters<VisitExchangeSink>) => string | void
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
  /** The in-page preview window cut the matched text (the host redacts a clipped preview fail closed). */
  textPreviewTruncated: boolean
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
  /** Install receipt of the binding on the attestor's root page (its first `page` target). */
  binding: RuntimeBrowserBindingAttachment
  /** Cryptographically random per-probe nonce minted on the host (never deterministic). */
  nonce: string
  /** Page-visible C-8 long binding name (host CDP binding shim). */
  bindingName: string
  /** True ONLY when the host CDP binding received an exact matching nonce from an attested frame. */
  verified: boolean
  /** Number of valid host-attested callback invocations received with the matching nonce. */
  callbackCount: number
  /**
   * Rejected/forged callback attempts (wrong nonce, missing nonce, cross-origin / detached frame, etc.); calls that
   * presented another armed nonce of the run are tallied in `priorNonceCalls` instead.
   */
  rejectedAttempts: number
  /**
   * The `rejectedAttempts` that presented the exact armed nonce but attested nothing (context gone, frame unreadable,
   * origin not admitted): the payload DID execute, so a twin that reports any is never a clean twin.
   */
  armedNonceRefused: number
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
  /** Whether the C-8 short alias was installed beside the long binding. */
  shortAlias: RuntimeBrowserShortAlias
  /** Settled-nonce ledger tally of calls presenting a prior armed nonce of the run (C94 M1). */
  priorNonceCalls: RuntimeBrowserPriorNonceCalls
}

/** Binding a verified C-8 callback came through (the kernel's `browser_exec` witness channel). */
export type BrowserBindingChannel = RuntimeBrowserBindingChannel

/** One verified C-8 binding callback: the invoking frame's URL and the origin its script actually executed in. */
export interface BrowserAttestedCallback {
  /** URL the calling frame's document was committed at (the frame the call's `executionContextId` was bound to). */
  frameUrl: string
  /**
   * The invoking frame's Chromium security origin read host-side by frameId (opaque / sandboxed never verifies);
   * `null` only on a record re-derived without one.
   */
  runtimeOrigin: string | null
  attestedAt: number
  channel: BrowserBindingChannel
}

/** A live attestor's verified callback with its host CDP frame binding (never re-derived from recorded custody). */
export interface FrameBoundAttestedCallback extends BrowserAttestedCallback {
  readonly frameUrl: CommittedDocumentUrl
  /** The frame's URL when its ancestry was read: a client-side route when page script moved it (diagnostic only). */
  readonly routeUrl: string
  /** Chromium frame id the call's `executionContextId` was bound to (the host CDP session's own frame tree). */
  readonly frameId: string
  /** Main frame of the target that frame lives in: Chromium's id of the window (or OOPIF) itself. */
  readonly pageFrameId: string
  /** Which host CDP session carried the call: the visit's page, a popup it opened, or an out-of-process iframe. */
  readonly target: BrowserAttestTarget
}

/**
 * An attestor's calls once every one that arrived is judged. `unsettled`: the signal aborted with `pendingReads`
 * armed-nonce calls still unjudged, so neither silence nor the callback list proves anything.
 */
export type AttestedCalls =
  | {
      readonly kind: 'settled'
      readonly callbacks: readonly FrameBoundAttestedCallback[]
      readonly armedNonceRefused: number
    }
  | {
      readonly kind: 'unsettled'
      readonly pendingReads: number
      readonly callbacks: readonly FrameBoundAttestedCallback[]
    }

/** The host CDP target an attestor session is attached to (`attachToCdp`). */
export type BrowserAttestTarget = 'page' | 'popup' | 'oopif'

/**
 * Facts every rendered visit carries, whatever its settlement. Never consumed bare: the producer wraps them into a
 * {@link BrowserVisitResult} whose `kind` says whether the page was observed settled.
 */
export interface BrowserVisitFacts {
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
  /** Host-minted CDP-binding execution attestation (C-8). */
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
  /**
   * The visit's top-level document load, walked over the WireTap-attested navigation exchanges while their identity is
   * still live (before egress sanitization copies `exchanges`); `null` when the `page.goto` request was never brokered
   * as a top-level navigation.
   */
  documentLoad: RuntimeBrowserDocumentLoad | null
  durationMs: number
  /** Isolated-visit passive subresource gate facts; absent on hand-built results without the gate. */
  subresources?: RuntimeBrowserSubresources
}

/** One visit outcome: the facts plus the hydration report whose quiescence the outcome `kind` names. */
type BrowserVisitOf<Q extends BrowserHydrationQuiescence> = BrowserVisitFacts & {
  readonly kind: Q['kind']
  readonly hydration: { readonly quiescence: Q; readonly csp: BrowserCspTelemetry }
}

/**
 * Closed visit outcome, keyed by the visit's structural hydration quiescence. Only a `quiesced` visit was observed
 * settled, so only there is silence (zero binding callbacks, no attested / canary sink) evidence of absence. Every other
 * visit keeps its positive facts (an attested callback still happened) but its silence proves nothing: every consumer
 * switches on `kind` (with `assertNever`) before it reads sinks or callbacks
 * (`scripts/static-invariants/no-unchecked-browser-visit-sinks.mts`).
 */
export type BrowserVisitResult =
  | BrowserVisitOf<Extract<BrowserHydrationQuiescence, { kind: 'quiesced' }>>
  | BrowserVisitOf<Extract<BrowserHydrationQuiescence, { kind: 'dom_idle_network_unobserved' }>>
  | BrowserVisitOf<Extract<BrowserHydrationQuiescence, { kind: 'budget_exhausted' }>>
  | BrowserVisitOf<Extract<BrowserHydrationQuiescence, { kind: 'unreadable' }>>

/**
 * Structural hydration quiescence of one isolated visit, bounded by the visit's own `timeoutMs` (no invented window):
 * `quiesced` = a full DOM idle cycle with zero mutations and zero in-flight requests; `dom_idle_network_unobserved` = the
 * same DOM idle cycle on a page whose requests the host could not watch (`reason`), so one may still be in flight;
 * `budget_exhausted` = the visit budget ran out first; `unreadable` = the page's cycle read failed or returned a
 * malformed result on the same document.
 */
export type BrowserHydrationQuiescence =
  | {
      readonly kind: 'quiesced'
      readonly cycles: number
      readonly revealedDetails: number
      readonly elapsedMs: number
    }
  | {
      readonly kind: 'dom_idle_network_unobserved'
      readonly cycles: number
      readonly revealedDetails: number
      readonly reason: string
      readonly elapsedMs: number
    }
  | {
      readonly kind: 'budget_exhausted'
      readonly cycles: number
      readonly revealedDetails: number
      readonly inflightRequests: number
      readonly elapsedMs: number
    }
  | { readonly kind: 'unreadable'; readonly reason: string; readonly elapsedMs: number }

/**
 * Node-bound CDP CSP telemetry (`Audits.issueAdded`): `nonceNodeBlocked` counts ONLY enforced violations whose
 * violating DOM node itself (attributes / own text) carries the visit's minted attestation nonce; `unresolved` counts
 * node reads that failed or were still pending when the visit budget closed. Telemetry only: never proof.
 */
export type BrowserCspTelemetry =
  | { readonly kind: 'unarmed' }
  | { readonly kind: 'unavailable'; readonly reason: string }
  | {
      readonly kind: 'observed'
      readonly issues: number
      readonly nonceNodeBlocked: number
      readonly unresolved: number
    }

export interface BrowserHydrationReport {
  readonly quiescence: BrowserHydrationQuiescence
  readonly csp: BrowserCspTelemetry
}

interface PlaywrightRoute {
  request(): {
    url(): string
    method(): string
    headers(): Record<string, string>
    postData(): string | null
    resourceType(): string
    isNavigationRequest(): boolean
    frame(): object
  }
  abort(errorCode?: string): Promise<void>
  fulfill(response: {
    status?: number
    headers?: Record<string, string>
    contentType?: string
    body?: string | Buffer
  }): Promise<void>
}

export interface PlaywrightPage {
  on(event: 'console', listener: (msg: { type(): string; text(): string }) => void): void
  on(event: 'pageerror', listener: (err: Error) => void): void
  /** The host's passive dialog observer is the ONE `dialog` listener (`attachPassiveDialogObserver`). */
  on(event: 'dialog', listener: (dialog: ObservedDialog) => void): void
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
  /** Absent on structural fakes only: `form_post_navigate` then fails closed (no navigation-less fallback). */
  waitForNavigation?(options: {
    waitUntil: 'domcontentloaded'
    timeout: number
  }): Promise<{ status(): number } | null>
  /** Required: `set_input_files` has no DOM-side fallback path, so every page (and fake) must carry it. */
  setInputFiles(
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
  /** Playwright `Browser.isConnected()`: `false` once the process crashed / disconnected (pool eviction). */
  isConnected(): boolean
  close(): Promise<void>
}

export interface ScopedBrowserOptions {
  /** Launches the run's ONE pooled Chromium (lazily, relaunched after a crash); defaults to `launchChromium`. */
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
   * Install the host CDP binding (+ main-world shim) on a page via its own CDP session. The receipt is `failed` when
   * the page exposes no CDP channel or the install is rejected: no caller may drop it.
   */
  attachToPage(page: PlaywrightPage): Promise<RuntimeBrowserBindingAttachment>
  /**
   * Install the same binding over an already-open host CDP session (a popup's, or an auto-attached OOPIF's child
   * session BEFORE it resumes); callbacks carry `target`. `attachToPage` is this over the page's own session.
   */
  attachToCdp(
    session: HostCdpSession,
    target: BrowserAttestTarget,
  ): Promise<RuntimeBrowserBindingAttachment>
  /**
   * Wait until every call that arrived is judged (its frame read), bounded by `signal`. Run it before `snapshot`: a
   * snapshot alone never tells an unjudged armed-nonce call from silence.
   */
  settle(signal: AbortSignal): Promise<AttestedCalls>
  /** Immutable host-owned attestation state snapshot. */
  snapshot(): BrowserExecutionAttestation
  /** Every verified callback with its CDP frame binding, in arrival order (the snapshot's `callbacks`, frame-bound). */
  frameBoundCallbacks(): readonly FrameBoundAttestedCallback[]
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
