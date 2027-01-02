/**
 * Script-facing surface of a long-lived persona browser page (`ScopedBrowserRuntime.openLivePage`): the Playwright
 * `Page` / `Locator` / `FrameLocator` / `Route` / `Dialog` idioms over ONE real page whose every request still rides
 * the host WireTap + broker (persona custody, origin allowlist, exchange recording). Text that leaves the page is
 * scrubbed of grant secrets and wire placeholders; nothing here can forge a response or an attestation.
 */
import type { SentMessages } from './page-sent-messages.ts'
import type { LoginUniverse } from '../../broker-session-isolation.ts'
import type { LiveExecWitness } from './scoped-browser-live-attest.ts'
import type { PlaywrightLivePage as Page, PlaywrightLocator as Locator } from './launch.ts'
import type { VisitExchangeSink } from './wire-tap-page-response.ts'
import type { BrokerExchangeResult } from '../transport/broker.ts'
import type { ExactWireView } from '../transport/broker-exact-wire-view.ts'
import type { ObservedDialog } from './scoped-browser-attestor.ts'
import type { BrowserInputFile } from './scoped-browser-types.ts'
import type { RawCallerHeaders } from '../../core/http/header-planes.ts'
import type { BrowserQuiesceOf, WireTapHopFacts } from './wire-tap.ts'
import type { TappedBody } from './wire-tap-resource-types.ts'
import type { BrowserRequestGuard } from './wire-tap-request-guard.ts'
import type { RootNavAttempt, SubmitResponseFact } from './wire-tap-nav-ledger.ts'
import type { NamedSecret } from '../../redact.ts'
import type { WireTapCapturedFrame, WireTapJsChunk } from './wire-tap.ts'

/** Playwright `timeout` option bag shared by every live call (Playwright's own default when absent). */
export interface LiveTimeoutOptions {
  readonly timeout?: number
}

export type LiveLoadState = 'load' | 'domcontentloaded' | 'networkidle'

export interface LiveNavigationOptions extends LiveTimeoutOptions {
  readonly waitUntil?: LiveLoadState | 'commit'
}

/** A browser response the page received through the WireTap (headers + body scrubbed). */
export interface ScopedLiveResponse {
  readonly status: number
  readonly ok: boolean
  readonly url: string
  headers(): Record<string, string>
  text(): Promise<string>
  json(): Promise<unknown>
  /** Playwright `response.body()`: the body bytes (scrubbed like `text`). */
  body(): Promise<Uint8Array>
  /** The request this response answered (Playwright `response.request()`, scrubbed like the response). */
  request(): ScopedLiveRequest
}

/** The read-only projection of an intercepted browser request (every text and byte view scrubbed). */
export interface ScopedLiveRequest {
  url(): string
  method(): string
  headers(): Record<string, string>
  postData(): string | null
  /** Playwright `request.postDataBuffer()`: the body bytes (scrubbed like `postData`), `null` without a body. */
  postDataBuffer(): Uint8Array | null
  resourceType(): string
}

/**
 * Host-only custody of one browser request a live page issued (`capturedLiveRequestOf`): the pre-redaction header
 * fields Chromium sent and the exact body, plus the secrets the page's persona custody held when it was captured. Never
 * handed to a script: a replay (`user.fetch(req)`) re-sanitizes it for the replaying persona's own jar.
 */
export interface CapturedLiveRequestCustody {
  readonly url: string
  readonly method: string
  readonly resourceType: string
  readonly rawHeaders: RawCallerHeaders
  /** The exact body (`unavailable`: Chromium exposed no lossless body, so no replay can send it). */
  readonly wireBody: TappedBody | { readonly kind: 'unavailable' }
  /** Every secret the page scrubs (persona, grant and run-registered jar cookie / CSRF custody) at capture. */
  readonly sourceSecrets: readonly NamedSecret[]
}

/**
 * Request overrides `route.continue` forwards to the host WireTap (scope + destructive screen re-applied there).
 * `headers` is any Web Platform `HeadersInit` (normalized through `new Headers`; invalid names throw).
 */
export interface LiveContinueOverrides {
  readonly url?: string
  readonly method?: string
  readonly headers?: ConstructorParameters<typeof Headers>[0]
  readonly postData?: string
}

/**
 * A script route: `continue` hands the request to the host WireTap (never the network directly), `abort` refuses it,
 * and `fulfill` always throws `route_fulfill_forbidden` (a script can never forge a response into the page).
 */
export interface ScopedLiveRoute {
  request(): ScopedLiveRequest
  continue(overrides?: LiveContinueOverrides): Promise<void>
  abort(errorCode?: string): Promise<void>
  fulfill(response?: unknown): Promise<never>
}

export type ScopedLiveRouteHandler = (route: ScopedLiveRoute) => unknown

export type LiveRole = Parameters<Page['getByRole']>[0]
export type LiveRoleOptions = Parameters<Page['getByRole']>[1]
export type LiveTextOptions = Parameters<Page['getByText']>[1]

/** Playwright `locator(selector, options)` / `locator.filter(options)`; inner locators are this page's own. */
export interface LiveLocatorOptions {
  readonly hasText?: string | RegExp
  readonly hasNotText?: string | RegExp
  readonly has?: ScopedLiveLocator
  readonly hasNot?: ScopedLiveLocator
}

/** Locator factories shared by pages, frame locators and locators (Playwright's own names and arguments). */
export interface ScopedLiveLocatorFactory {
  locator(selector: string, options?: LiveLocatorOptions): ScopedLiveLocator
  getByRole(role: LiveRole, options?: LiveRoleOptions): ScopedLiveLocator
  getByText(text: string | RegExp, options?: LiveTextOptions): ScopedLiveLocator
  getByLabel(text: string | RegExp, options?: LiveTextOptions): ScopedLiveLocator
  getByPlaceholder(text: string | RegExp, options?: LiveTextOptions): ScopedLiveLocator
  getByTestId(testId: string | RegExp): ScopedLiveLocator
  frameLocator(selector: string): ScopedLiveFrameLocator
}

export type ScopedLiveFrameLocator = ScopedLiveLocatorFactory

export interface LiveClickOptions extends LiveTimeoutOptions {
  readonly noWaitAfter?: boolean
}

export type LiveWaitForState = NonNullable<NonNullable<Parameters<Locator['waitFor']>[0]>['state']>

export interface ScopedLiveLocator extends ScopedLiveLocatorFactory {
  first(): ScopedLiveLocator
  last(): ScopedLiveLocator
  nth(index: number): ScopedLiveLocator
  filter(options?: LiveLocatorOptions): ScopedLiveLocator
  /** Playwright `noWaitAfter`: resolve once the click dispatched (a submit the script aborts never navigates). */
  click(options?: LiveClickOptions): Promise<void>
  fill(value: string, options?: LiveTimeoutOptions): Promise<void>
  clear(options?: LiveTimeoutOptions): Promise<void>
  hover(options?: LiveTimeoutOptions): Promise<void>
  check(options?: LiveTimeoutOptions): Promise<void>
  uncheck(options?: LiveTimeoutOptions): Promise<void>
  press(key: string, options?: LiveTimeoutOptions): Promise<void>
  pressSequentially(text: string, options?: LiveTimeoutOptions): Promise<void>
  selectOption(values: string | readonly string[], options?: LiveTimeoutOptions): Promise<string[]>
  /** In-memory files only (the visit's `set_input_files` screen); no host filesystem path form exists. */
  setInputFiles(files: readonly BrowserInputFile[], options?: LiveTimeoutOptions): Promise<void>
  textContent(options?: LiveTimeoutOptions): Promise<string | null>
  allTextContents(): Promise<string[]>
  innerText(options?: LiveTimeoutOptions): Promise<string>
  inputValue(options?: LiveTimeoutOptions): Promise<string>
  getAttribute(name: string, options?: LiveTimeoutOptions): Promise<string | null>
  count(): Promise<number>
  isVisible(options?: LiveTimeoutOptions): Promise<boolean>
  isHidden(options?: LiveTimeoutOptions): Promise<boolean>
  isEnabled(options?: LiveTimeoutOptions): Promise<boolean>
  isChecked(options?: LiveTimeoutOptions): Promise<boolean>
  waitFor(options?: LiveTimeoutOptions & { readonly state?: LiveWaitForState }): Promise<void>
}

export type LiveUrlMatcher = string | RegExp | ((url: URL) => boolean)
export type LiveResponseMatcher =
  | string
  | RegExp
  | ((response: ScopedLiveResponse) => boolean | Promise<boolean>)
export type LiveRequestMatcher =
  | string
  | RegExp
  | ((request: ScopedLiveRequest) => boolean | Promise<boolean>)

/** A page console message (scrubbed). Its `JSHandle` args never leave the host: a handle can evaluate in the page. */
export interface LiveConsoleMessage {
  type(): string
  text(): string
  location(): { readonly url: string; readonly lineNumber: number; readonly columnNumber: number }
}

/** An uncaught page error (scrubbed). */
export interface LivePageError {
  readonly name: string
  readonly message: string
  readonly stack: string | null
}

/** The payload of each page event a script may listen to. */
export interface LivePageEvents {
  readonly dialog: ObservedDialog
  readonly console: LiveConsoleMessage
  readonly pageerror: LivePageError
}

/** One live persona page (or a popup it opened): Playwright `Page` idioms, host-custodied wire. */
export interface ScopedLivePage extends ScopedLiveLocatorFactory {
  goto(url: string, options?: LiveNavigationOptions): Promise<ScopedLiveResponse | null>
  reload(options?: LiveNavigationOptions): Promise<ScopedLiveResponse | null>
  goBack(options?: LiveNavigationOptions): Promise<ScopedLiveResponse | null>
  goForward(options?: LiveNavigationOptions): Promise<ScopedLiveResponse | null>
  title(): Promise<string>
  /** Playwright `page.consoleMessages()`: what the page logged since it opened, no listener needed. */
  consoleMessages(): Promise<readonly LiveConsoleMessage[]>
  /** Playwright `page.pageErrors()`: every uncaught error since the page opened. */
  pageErrors(): Promise<readonly LivePageError[]>
  url(): string
  content(): Promise<string>
  waitForURL(url: LiveUrlMatcher, options?: LiveNavigationOptions): Promise<void>
  waitForLoadState(state?: LiveLoadState, options?: LiveTimeoutOptions): Promise<void>
  waitForResponse(
    matcher: LiveResponseMatcher,
    options?: LiveTimeoutOptions,
  ): Promise<ScopedLiveResponse>
  /** Playwright `page.waitForRequest`: the next request the page issues (before any route handler settles it). */
  waitForRequest(
    matcher: LiveRequestMatcher,
    options?: LiveTimeoutOptions,
  ): Promise<ScopedLiveRequest>
  /** `'popup'`: the next page this page opens; `'close'`: this page, once it has closed (at once if it already has). */
  waitForEvent(event: 'popup' | 'close', options?: LiveTimeoutOptions): Promise<ScopedLivePage>
  keyboardPress(key: string): Promise<void>
  route(url: string | RegExp, handler: ScopedLiveRouteHandler): Promise<void>
  /** Script listener; a `dialog` one runs after the host's passive observer recorded the dialog, never racing it. */
  on<E extends keyof LivePageEvents>(
    event: E,
    listener: (payload: LivePageEvents[E]) => unknown,
  ): void
  isClosed(): boolean
  /** Closes this page; the root page's `close` tears down its whole Chromium lease (idempotent). */
  close(): Promise<void>
}

/** One sealed response a host-rendered arm lease loads as its root entry document (exact sealed bytes, no refetch). */
export interface SealedEntryDocument {
  /** `signedExchangeId` of the sealed exchange (the arm's `exchangeRef` in the live navigation witness). */
  readonly exchangeRef: string
  /** Absolute http(s) URL of the sealed request (the lease's first `goto` target). */
  readonly url: string
  readonly status: number
  /** Sealed response header fields (lower-cased name, value), repeated names kept. */
  readonly headers: readonly (readonly [string, string])[]
  readonly body: string | Buffer
}

/**
 * How the lease's root page gets its entry document: `navigate` = the first `goto` is brokered live (script pages);
 * `sealed` = the first root top-level `GET` of exactly `document.url` is answered with the sealed bytes by the host,
 * every later request still rides the WireTap.
 */
export type LivePageEntry =
  | { readonly kind: 'navigate' }
  | { readonly kind: 'sealed'; readonly document: SealedEntryDocument }

/**
 * Host-only navigation custody of one live page lease (never handed to a script): the lease's forked jar id, the
 * sealed entry it served, every request the WireTap refused (stamped by the lease's {@link WireTapNavLedger}: root
 * main-frame document navigations as `top_level_document`, everything else, popups and frames included, as
 * `not_top_level_document`), and the canonical transcript of every non-entry action driven on the lease.
 */
export interface LiveNavCustody {
  /** Broker session id of the lease's forked jar (never shared with a sibling lease). */
  readonly jarRef: string
  /**
   * `exchangeRef` of the lease's entry document: the sealed entry once Chromium was served it, or (a `navigate` lease)
   * the run-recorded id of the first brokered root document Chromium committed; `null` before.
   */
  entryExchangeRef(): string | null
  /** A `navigate` lease's brokered entry exchange ({@link BrokeredLiveEntry}); `null` for a `sealed` lease or before. */
  brokeredEntry(): BrokeredLiveEntry | null
  /**
   * Round exchange id of every hop this lease brokered that its round committed ({@link LiveRoundTap.commit}), entry
   * included, in commit order; `[]` for a lease with no round ledger.
   */
  leaseExchangeRefs(): readonly string[]
  rootNavAttempts(): readonly RootNavAttempt[]
  /** Every delivered submit (`xhr` / `fetch`, non-read) response of the lease, in lease-clock order. */
  submitResponses(): readonly SubmitResponseFact[]
  actions(): readonly string[]
  /** Append one canonically serialized non-entry action (`recordArmActionTranscript`). */
  recordAction(action: string): void
  /** The C-8 execution witness of the lease (`unarmed` for a page no live lease backs). */
  execWitness(): LiveExecWitness
}

/** The first root document a `navigate` lease brokered and Chromium committed, as the run recorder persisted it. */
export interface BrokeredLiveEntry {
  readonly exchangeRef: string
  readonly exchange: BrokerExchangeResult
}

/** The root page of a live lease as the HOST holds it: the script surface plus its host-only nav custody. */
export interface HostScopedLivePage extends ScopedLivePage {
  readonly navCustody: LiveNavCustody
}

/**
 * One brokered, operation-bearing hop of a round-bound live page (never a static resource or asset hydration),
 * handed to its proof round's exchange ledger with the round's own host order stamps.
 */
export interface LiveRoundHop {
  readonly url: URL
  /** The request the WireTap forwarded (unredacted host custody: method, headers, exact body). */
  readonly request: Omit<WireTapHopFacts, 'admission' | 'preflightSentAtMs'>
  readonly exchange: BrokerExchangeResult
  /**
   * The response's own wire bytes, only Kovo's persona secrets scrubbed (`pageHopWireView`), so the body still matches
   * its `Content-Length`; `null`: no raw capture, so only `exchange`'s redacted projection exists.
   */
  readonly wireView: ExactWireView | null
  /** The run recorder's id of the exchange (`onExchange`), `null` when the run has no recorder. */
  readonly exchangeRef: string | null
  /** Round host tick taken when the hop was handed to the broker (its admission resolved). */
  readonly sentOrder: number
  /** Round host tick taken when its response landed, before Chromium was fulfilled with it. */
  readonly doneOrder: number
  /**
   * Round exchange id of the committed hop of the same lease this hop is Chromium's redirect of (Playwright
   * `request.redirectedFrom()`), `null` for a hop no committed hop redirected to.
   */
  readonly redirectedFrom: string | null
}

/**
 * One operation-bearing round-bound page hop at its pre-send point (admitted to the broker, not yet sent): the request
 * Chromium issued, its headers credential-less (`browserForwardedHeaders`), handed to the round's `beforeSend` hook.
 */
export interface LiveRoundPendingHop {
  readonly url: URL
  /** The lease's persona, `null` for the unauthenticated persona. */
  readonly persona: string | null
  readonly method: string
  readonly headers: RawCallerHeaders
  readonly body: TappedBody
}

/** The request bytes of a page hop that gets no round exchange. */
export type LiveUncommittedHop = Pick<LiveRoundPendingHop, 'url' | 'headers' | 'body'>

/** A hop the broker never answered, told once it failed: `sentAtMs` is the host clock just before it was sent. */
export interface LiveUnansweredHop extends LiveRoundPendingHop {
  readonly resourceType: string
  readonly sentAtMs: number
}

/**
 * A hop that never left the host, though its CORS preflight may have shown the app its URL (`preflightSentAtMs`: host
 * clock just before that; `null`: none was sent). `preflight_refused`: the app does not permit it, so no browser sends it;
 * `before_send_refused`: the round's own `beforeSend` refused it; `host_refused`: the host withheld it for another reason.
 */
export interface LiveUnsentHop extends LiveRoundPendingHop {
  readonly resourceType: string
  readonly cause: 'preflight_refused' | 'before_send_refused' | 'host_refused'
  readonly preflightSentAtMs: number | null
}

/** One client frame of a page socket, told to the round before it is forwarded ({@link LiveRoundTap.onExposedSocketFrame}). */
export interface LiveExposedSocketFrame {
  /** The sink nonces the script had handed the lease by then: the frame may carry any of them. */
  readonly nonces: readonly string[]
  /** What the page had sent while the script was still typing each of them, never told before (no entry: nothing). */
  readonly sentWhileTyped: ReadonlyMap<string, SentMessages>
  /** The socket's `http(s):` origin and path, its query left out (`null`: the host never saw it open). */
  readonly url: URL | null
  /**
   * `text`: the whole message, as it may be recorded (`text`: the host's secrets cut out) and as it was sent (`wireText`:
   * only ever searched for a nonce). `binary`: bytes no one reads.
   */
  readonly body:
    | {
        readonly kind: 'text'
        readonly text: string
        readonly wireText: string
        readonly byteLength: number
      }
    | { readonly kind: 'binary' }
}

/** The round jar's broker assignment ({@link LiveRoundTap.assignment}). */
export type LiveRoundJarAssignment =
  | { readonly kind: 'bound'; readonly assignmentId: string }
  | { readonly kind: 'unavailable'; readonly reason: string }

/**
 * The jar a round page opened in the calling async context rides ({@link LiveRoundTap.jarFork}): the round jar itself,
 * or the broker's fork of it under `sessionGroupRole` (`forkFromRound`: a `kovo.diff` `control` / `probe` phase page),
 * seeded from the round jar's cookies and anti-forgery tokens and never writing back into it or a sibling fork.
 */
export type LiveRoundJarFork =
  | { readonly kind: 'round' }
  | { readonly kind: 'fork'; readonly sessionGroupRole: 'control' | 'probe' }

/**
 * A proof round's tap on a live page lease: the round jar the lease's hops ride (`scopeRef`, the round's broker session
 * handle: explicit, never inferred), the round's host order clock, the shared round exchange ledger commit, and the
 * round's jar-rotation feed (a round `kovo.http` hop that rotated the jar re-mirrors it into the page).
 */
export interface LiveRoundTap {
  readonly scopeRef: string
  /**
   * The broker assignment the round's `kovo.http` hops and `user.loginAs` mints key the round jar under (`bound`); the
   * jar key is `(runId, assignmentId, session)`, so a page hop on any admission (round lease or per-hop lease) rides
   * that same jar. `unavailable` (no round broker custody): the round jar's key is unknown, so a round page fails
   * closed rather than ride a split jar.
   */
  readonly assignment: LiveRoundJarAssignment
  /** Read once in the async context that opens the lease: whether its page rides the round jar or a fork of it. */
  readonly jarFork: () => LiveRoundJarFork
  readonly tick: () => number
  /** Commit one hop into the round ledger: its round exchange id, `null` when the tap keeps no ledger. */
  readonly commit: (hop: LiveRoundHop) => string | null
  /**
   * Hook 1, awaited before the hop's send tick and after its CORS preflight: the round's host-brokered pre-probe arms for the hop. Runs in the async
   * context that opened the lease, like `commit`.
   */
  readonly beforeSend: (hop: LiveRoundPendingHop) => Promise<void>
  /** An admitted operation-bearing hop the broker never answered (it may have reached the wire); like `commit`. */
  readonly onUnrecorded: (hop: LiveUnansweredHop) => void
  /** An operation-bearing hop that never left the host; like `commit`. */
  readonly onUnsent: (hop: LiveUnsentHop) => void
  /** A passive sub-resource hop, told just before it is sent: only read for a sink nonce (`commit` gets answered dynamic media). */
  readonly onStaticHop: (hop: LiveUncommittedHop) => void
  /** A page socket is about to send a client frame, and the script had already handed the lease a sink nonce. */
  readonly onExposedSocketFrame: (frame: LiveExposedSocketFrame) => void
  /** Subscribe to the round's jar rotations (the rotated origin); returns the unsubscribe. */
  readonly onJarRotated: (listener: (origin: string) => void) => () => void
}

/**
 * The broker jar a live page lease's hops ride: `lease` = its own jar forked from the persona's baseline (a sealed
 * proof arm: one arm's rotations never reach a sibling), released on teardown, and no round ledger; `round` = the
 * round's own jar (`tap.scopeRef`, shared with the round's `kovo.http` hops and owned / released by the round), every
 * operation-bearing hop committed into the round's exchange ledger (an unauthenticated page rides its own fork of the
 * round jar instead: `livePageJarOf`).
 */
export type LiveJarBinding =
  | { readonly jar: 'lease' }
  | { readonly jar: 'round'; readonly tap: LiveRoundTap }

/** The script's standard context options of a live page (`null`: Chromium's own default). */
export interface LivePageEmulation {
  readonly viewport: { readonly width: number; readonly height: number } | null
  readonly locale: string | null
}

/** A page opened with no context option set. */
export const DEFAULT_LIVE_EMULATION: LivePageEmulation = Object.freeze({
  viewport: null,
  locale: null,
})

/** Where a lease's captured frames and script chunks go: an isolated visit's own sinks, or nowhere. */
export type LiveCaptureSinks =
  | { readonly kind: 'none' }
  | {
      readonly kind: 'scratch'
      readonly onCapturedFrame: (frame: WireTapCapturedFrame) => void
      readonly onJsChunk: (chunk: WireTapJsChunk) => void
    }

/** Boundary request of one live page lease (built by the grant binder; every field is required). */
export interface LivePageRequest {
  /** Credentialed persona handle, `null` for the unauthenticated persona (zero credentials attach). */
  readonly persona: string | null
  readonly runId: string | null
  /** The copy of the target every hop, socket and jar of the page belongs to: the live one, or one lab fork. */
  readonly universe: LoginUniverse
  readonly quiesceOf: BrowserQuiesceOf
  readonly requestGuard: BrowserRequestGuard
  /**
   * The host-minted nonces so far. The execution witness arms the latest one at the root page's first `goto`; the passive
   * dialog observer reads them at each dialog (`dialog_nonce_seen` diagnostics only).
   */
  readonly dialogNonces: () => readonly string[]
  /** The page wanted to change data in the lab's Firestore, and that did not leave ({@link ScanBrowser.onHeldBack}). */
  readonly onHeldBack: (reason: string) => void
  /** Run exchange recorder (host fact log) every brokered page exchange persists through; `null` = no run store. */
  readonly onExchange: VisitExchangeSink | null
  /** Grant-level egress scrub layered over the page's own secret redaction. */
  readonly scrub: (text: string) => string
  readonly entry: LivePageEntry
  readonly jar: LiveJarBinding
  readonly emulation: LivePageEmulation
  readonly capture: LiveCaptureSinks
}

/** A live page lease: the root page plus the promise that settles once its Chromium lease is torn down. */
export interface LivePageSession {
  readonly page: ScopedLivePage
  readonly navCustody: LiveNavCustody
  readonly closed: Promise<void>
}
