/**
 * Live-page navigation ledger (split from `wire-tap.ts`): the host-side record of every response the HOST (not the
 * target) produced for one live page lease, and of every root-document navigation attempt the WireTap refused.
 *
 * - {@link DeniedRequest}: the full refused request (URL with userinfo, path, query and fragment; its Chromium frame
 *   fact; the closed {@link DenyReason}) the WireTap hands its site's `onDenied` sink — never an origin-only string.
 * - `hostInterventionsBeforeNav`: every host-produced response the lease observed before a root navigation attempt
 *   (policy / off-grant aborts, request-guard refusals, refused redirects, broker failures — timeouts and truncations
 *   included —, synthetic `about:` / `data:` / `blob:` / APQ fulfills, pre-navigation aborts, script `page.route`
 *   installs and script aborts). A consumer reading a nonzero count must treat the navigation as host-influenced.
 * - Per-document raw user activation: a script `click` / `press` / `fill` (any input verb) stamps `user_activated` on
 *   the root page's CURRENT document; a fresh committed root document starts `unactivated`. Over-stamping only weakens
 *   a navigation claim, so every input verb stamps; a document is fresh only once the WireTap brokered its root
 *   document response AND Chromium committed the main frame (same-document `pushState` / hash navigations keep theirs).
 * - Lease clock: every ledger event (a host intervention, a refused request, a script input verb, a delivered submit
 *   response) takes the next lease sequence number, so a root attempt's `navAtSeq` orders it against each
 *   {@link SubmitResponseFact}'s `deliveredAtSeq` and every later input (`inputsAfterDelivery`) on ONE host clock.
 * - `requested`: Chromium's own classification of how a root navigation began ({@link CdpNavRequestListener}).
 */
import { assertNever } from '../../../shared/run-status.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import type { TappedNavigation } from './browser-session-hydration.ts'
import { hostCdpSessionOf } from './browser-witness-cdp.ts'
import { cdpObj, cdpStr, type CdpJson } from './browser-witness-wire-ledger.ts'

/** How Chromium says a root-page navigation began (closed union; `unattested` = no CDP fact for it). */
export type NavRequested =
  | 'script_initiated'
  | 'anchor_click'
  | 'form_submission'
  | 'refresh'
  | 'interstitial'
  | 'other'
  | 'unattested'

/** Attach outcome of one lease's listener (`unavailable` leaves every lookup `unattested`). */
export type CdpNavAttach =
  | { readonly kind: 'attached' }
  | { readonly kind: 'unavailable'; readonly reason: string }

/** `Page.frameRequestedNavigation` `reason` -> {@link NavRequested} (CDP `ClientNavigationReason`, closed). */
function requestedOfReason(reason: unknown): NavRequested {
  switch (reason) {
    case 'scriptInitiated':
      return 'script_initiated'
    case 'anchorClick':
      return 'anchor_click'
    case 'formSubmissionGet':
    case 'formSubmissionPost':
      return 'form_submission'
    case 'httpHeaderRefresh':
    case 'metaTagRefresh':
      return 'refresh'
    case 'pageBlockInterstitial':
      return 'interstitial'
    default:
      return 'other'
  }
}

/** A navigation URL without its fragment (Chromium never puts the fragment on the wire). */
export function wireHref(raw: string): string | null {
  const u = URL.parse(raw)
  if (u === null) return null
  u.hash = ''
  return u.href
}

interface RequestedNavigation {
  readonly href: string
  readonly requested: NavRequested
}

/**
 * Host custody of WHO started a root-page navigation: every `Page.frameRequestedNavigation` of the root page's main frame
 * (Chromium's own `reason` + `disposition`), so a refused attempt carries Chromium's classification, never a host guess.
 * Without a CDP fact {@link requestedOf} answers `unattested`, never `script_initiated`. One listener per lease.
 */
export class CdpNavRequestListener {
  private readonly log: RequestedNavigation[] = []
  private mainFrameId: string | null = null

  /** Subscribe to the root page's CDP session and record its main frame's navigation requests from now on. */
  async attach(context: unknown, page: object): Promise<CdpNavAttach> {
    const session = await hostCdpSessionOf(context, page)
    if (session === null) return { kind: 'unavailable', reason: 'page_exposes_no_cdp_session' }
    session.on('Page.frameRequestedNavigation', params => this.observe(cdpObj(params)))
    await session.send('Page.enable')
    const tree = cdpObj(cdpObj(await session.send('Page.getFrameTree')).frameTree)
    const id = cdpStr(cdpObj(tree.frame).id)
    if (id === null || id === '') return { kind: 'unavailable', reason: 'main_frame_id_unreadable' }
    this.mainFrameId = id
    return { kind: 'attached' }
  }

  private observe({ frameId, url, disposition, reason }: CdpJson): void {
    if (this.mainFrameId === null || frameId !== this.mainFrameId || typeof url !== 'string') return
    const href = wireHref(url)
    if (href === null) return
    // A navigation into another tab / window / download is never the root page's own document navigation.
    const requested = disposition === 'currentTab' ? requestedOfReason(reason) : 'other'
    this.log.push({ href, requested })
  }

  /** Chromium's classification of the LATEST main-frame navigation request to `rawUrl`; `unattested` when none. */
  requestedOf(rawUrl: string): NavRequested {
    const href = wireHref(rawUrl)
    if (href === null) return 'unattested'
    return this.log.findLast(r => r.href === href)?.requested ?? 'unattested'
  }
}

/** Scheme of a request the WireTap answers with an empty local body (never forwarded). */
export type SyntheticScheme = 'about' | 'data' | 'blob'

/** Why the host refused to forward a request to its target as Chromium sent it (closed union). */
export type DenyReason =
  /** Classifier / read-only guard refusal; `offGrant` = the origin is outside the grant (third-party / CDN). */
  | { readonly kind: 'policy'; readonly code: string; readonly offGrant: boolean }
  /** The visit's pre-send request guard (or its jar-rotating response refusal). */
  | { readonly kind: 'request_guard'; readonly code: string }
  /** A document 3xx whose `Location` was out of grant, non-http(s) or unparseable: dropped before Chromium. */
  | { readonly kind: 'redirect_refused' }
  /** Broker failure (timeout, network error, circuit, budget, body-ceiling truncation): the page got an abort. */
  | {
      readonly kind: 'broker_failed'
      readonly code: string
      /** The concrete error behind `code`; it may quote target text, so redact it before egress. */
      readonly detail: string
    }
  | { readonly kind: 'synthetic_fulfill'; readonly scheme: SyntheticScheme }
  /** Hash-only Apollo APQ answered locally with `PersistedQueryNotFound`. */
  | { readonly kind: 'apq_negotiated' }
  | { readonly kind: 'malformed_url' }

/** A denial as one diagnostic line (its `detail` is not yet redacted). */
export function denyReasonText(reason: DenyReason): string {
  switch (reason.kind) {
    case 'policy':
      return `host policy ${reason.code}${reason.offGrant ? ', origin outside the grant' : ''}`
    case 'request_guard':
      return `request guard ${reason.code}`
    case 'redirect_refused':
      return 'redirect target refused'
    case 'broker_failed':
      return `broker_failed ${reason.code}: ${reason.detail}`
    case 'synthetic_fulfill':
      return `${reason.scheme}: answered by the host`
    case 'apq_negotiated':
      return 'persisted query answered by the host'
    case 'malformed_url':
      return 'malformed URL'
    default:
      return assertNever(reason, 'DenyReason')
  }
}

/** One request the host refused (or answered itself), as the WireTap saw it. */
export interface DeniedRequest {
  /** The full refused URL (userinfo, path, query and fragment retained); host custody only, redact before egress. */
  readonly url: string
  /** WHATWG origin of {@link DeniedRequest.url} (`'null'` when opaque or unparseable). */
  readonly origin: string
  /** The URL carried userinfo (`user:pass@`). */
  readonly userinfo: boolean
  /** Chromium frame fact: only a document navigation of the root page's main frame is `top_level_document`. */
  readonly navigation: TappedNavigation
  readonly reason: DenyReason
}

export function deniedRequestOf(
  rawUrl: string,
  navigation: TappedNavigation,
  reason: DenyReason,
): DeniedRequest {
  const parsed = URL.parse(rawUrl)
  return {
    url: rawUrl,
    origin: parsed?.origin ?? 'null',
    userinfo: parsed !== null && (parsed.username !== '' || parsed.password !== ''),
    navigation,
    reason,
  }
}

/**
 * Whether a denial puts its origin on the visit's blocked-origin set (the loopback proxy backstop and the passive
 * subresource ledger): scope refusals only — never a broker failure, a guard fence or a synthetic local answer.
 */
export function deniesOrigin(denied: DeniedRequest): boolean {
  const reason = denied.reason
  switch (reason.kind) {
    case 'policy':
      return true
    case 'redirect_refused':
      return denied.origin !== 'null'
    case 'request_guard':
    case 'broker_failed':
    case 'synthetic_fulfill':
    case 'apq_negotiated':
    case 'malformed_url':
      return false
    default:
      return assertNever(reason, 'DenyReason')
  }
}

/** A host-produced response that never reached the WireTap's `onDenied` sink. */
export type LivePageIntervention =
  /** A request intercepted before the lease's first scope-checked `goto` (no WireTap site): aborted. */
  | 'no_site'
  | 'script_route_installed'
  /** A script route handler aborted a request (explicitly or by throwing). */
  | 'script_route_aborted'

export type InterventionKind = DenyReason['kind'] | LivePageIntervention

export type DocumentActivation = 'unactivated' | 'user_activated'

/** One refused root-document navigation, stamped with the lease state it happened in. */
export interface RootNavAttempt {
  readonly denied: DeniedRequest
  /** 1-based sequence of the root document the attempt left (0 = the initial `about:blank`). */
  readonly documentSeq: number
  readonly activation: DocumentActivation
  /** Host-produced responses the lease observed strictly before this attempt. */
  readonly hostInterventionsBeforeNav: number
  readonly interventionsByKind: Readonly<Partial<Record<InterventionKind, number>>>
  /** Lease-clock sequence of the attempt itself. */
  readonly navAtSeq: number
  /** Chromium's classification of how the navigation began (`unattested` for a non-root request or no CDP fact). */
  readonly requested: NavRequested
}

/**
 * One delivered submit response of the lease: an `xhr` / `fetch` exchange ({@link isSubmitRequest}) the WireTap
 * brokered, classified `ok` (2xx) or `failed`, stamped with the lease-clock sequence it was handed to Chromium at.
 */
export interface SubmitResponseFact {
  readonly method: string
  /** WHATWG origin of the request URL. */
  readonly origin: string
  /** URL path (no query, no fragment). */
  readonly path: string
  readonly initiator: 'xhr_fetch'
  readonly outcome: 'ok' | 'failed'
  readonly deliveredAtSeq: number
  /** Script input verbs the lease ran after the delivery (read at custody time). */
  readonly inputsAfterDelivery: number
}

/** Whether a brokered page request is a submit (`xhr` / `fetch`, not a replay-safe `GET` / `HEAD` / `OPTIONS` read). */
export function isSubmitRequest(method: string, resourceType: string): boolean {
  return (resourceType === 'xhr' || resourceType === 'fetch') && !isReplaySafeReadMethod(method)
}

/**
 * The nav ledger of ONE live page lease (one arm). Pure in-memory state owned by the lease and dropped with it; the
 * `onRootNavAttempt` sink is the lease's run event log.
 */
export class WireTapNavLedger {
  private interventions = 0
  private readonly byKind: Partial<Record<InterventionKind, number>> = {}
  private documentSeq = 0
  private activation: DocumentActivation = 'unactivated'
  private rootDocumentPending = false
  /** Lease clock: the sequence of the latest ledger event (0 = none yet). */
  private clock = 0
  private readonly inputSeqs: number[] = []
  private readonly submits: Omit<SubmitResponseFact, 'inputsAfterDelivery'>[] = []

  private readonly onRootNavAttempt: (attempt: RootNavAttempt) => void
  private readonly requestedOf: (url: string) => NavRequested

  /** `requestedOf`: the lease's CDP navigation-request log (`CdpNavRequestListener.requestedOf`). */
  constructor(
    onRootNavAttempt: (attempt: RootNavAttempt) => void,
    requestedOf: (url: string) => NavRequested,
  ) {
    this.onRootNavAttempt = onRootNavAttempt
    this.requestedOf = requestedOf
  }

  recordIntervention(kind: InterventionKind): void {
    this.clock += 1
    this.interventions += 1
    this.byKind[kind] = (this.byKind[kind] ?? 0) + 1
  }

  /**
   * The WireTap's `onDenied`: the denial stamped as {@link attemptOf} (its own denial is not "before" it), emitted to
   * the run event sink when it is a root-document attempt, then counted as an intervention. Returns the stamped attempt.
   */
  recordDenied(denied: DeniedRequest): RootNavAttempt {
    const attempt = this.attemptOf(denied)
    if (denied.navigation.kind === 'top_level_document') this.onRootNavAttempt(attempt)
    this.recordIntervention(denied.reason.kind)
    return attempt
  }

  /** `denied` stamped with the lease state it happens in, at the clock tick recording it takes (pure read). */
  attemptOf(denied: DeniedRequest): RootNavAttempt {
    return {
      denied,
      documentSeq: this.documentSeq,
      activation: this.activation,
      hostInterventionsBeforeNav: this.interventions,
      interventionsByKind: { ...this.byKind },
      navAtSeq: this.clock + 1,
      requested:
        denied.navigation.kind === 'top_level_document'
          ? this.requestedOf(denied.url)
          : 'unattested',
    }
  }

  /** A script input verb ran on the root page: its current document is user-activated. */
  stampUserActivation(): void {
    this.clock += 1
    this.inputSeqs.push(this.clock)
    this.activation = 'user_activated'
  }

  /** The WireTap is handing a brokered submit response ({@link isSubmitRequest}) with `status` to Chromium. */
  recordSubmitResponse(
    fact: Pick<SubmitResponseFact, 'method' | 'origin' | 'path'>,
    status: number,
  ): void {
    this.clock += 1
    const outcome = status >= 200 && status < 300 ? 'ok' : 'failed'
    this.submits.push({ ...fact, initiator: 'xhr_fetch', outcome, deliveredAtSeq: this.clock })
  }

  /** Every delivered submit response in lease order, each with the input verbs that ran after it. */
  submitResponses(): readonly SubmitResponseFact[] {
    return this.submits.map(s => ({
      ...s,
      inputsAfterDelivery: this.inputSeqs.filter(seq => seq > s.deliveredAtSeq).length,
    }))
  }

  /** The WireTap brokered a root-document response Chromium may commit (non-3xx, non-204/205). */
  noteRootDocumentResponse(): void {
    this.rootDocumentPending = true
  }

  /** Chromium navigated the root main frame: a fresh document only after a brokered root-document response. */
  noteRootFrameNavigated(): void {
    if (!this.rootDocumentPending) return
    this.rootDocumentPending = false
    this.documentSeq += 1
    this.activation = 'unactivated'
  }
}

/** The scheme of a request URL the WireTap answers locally with an empty body, else `null`. */
export function syntheticSchemeOf(rawUrl: string): SyntheticScheme | null {
  if (rawUrl.startsWith('about:')) return 'about'
  if (rawUrl.startsWith('data:')) return 'data'
  if (rawUrl.startsWith('blob:')) return 'blob'
  return null
}
