/**
 * Post-load page capture for {@link ScopedBrowser} (split from `scoped-browser.ts`): the in-page snapshot (DOM, links,
 * forms, cookie/storage key NAMES only, postMessage listeners, canary-first sink traces, selector / same-site fetch
 * probes) and the host-side, egress-sanitized assembly of the {@link BrowserVisitFacts}. Execution attestation is
 * verified strictly on the host via the facade-owned `buildVerifiedTraceSinks`.
 */
import { SEEDED_MARK } from '../custody/session-snapshot-codec.ts'
import type { BrokerExchangeResult } from '../transport/broker.ts'
import type { SecondOrderStore } from '../transport/canary-broker-types.ts'
import { nonceHtmlExcerpt } from '../../core/http/excerpt-redaction.ts'
import type { RuntimeBrowserNonceDom } from '../../core/ports/kovo-scan-runtime-browser.ts'
import { createEgressSanitizer } from '../egress/sanitizer.ts'
import { DOM_SINK_TRACE_PREVIEW_CHARS } from './scoped-browser-launch-guards.ts'
import { documentLoadOf, followedRedirectOf } from './browser-session-hydration.ts'
import type { NamedSecret } from '../../redact.ts'
import type { InteractiveActionResults } from './scoped-browser-interactive.ts'
import type {
  BrowserDomSinkTrace,
  BrowserExecutionAttestation,
  BrowserFetchResult,
  BrowserListTruncation,
  BrowserListWindow,
  BrowserPostMessageHandlerPreview,
  BrowserRedirectSummary,
  BrowserSelectorResult,
  BrowserVisitFacts,
  BrowserXhrRecord,
  PlaywrightPage,
} from './scoped-browser-types.ts'
import { reportCustodyFailure } from './browser-custody-failure.ts'

const maxDomSnippetChars = 16_384

/** Redacted DOM clipped to the registered snippet ceiling, with the clip surfaced (never a silent cut). */
function clippedDomSnippet(html: string): { domSnippet: string; domSnippetTruncated: boolean } {
  return {
    domSnippet: html.slice(0, maxDomSnippetChars),
    domSnippetTruncated: html.length > maxDomSnippetChars,
  }
}

/** The armed nonce in the whole rendered DOM, read before {@link clippedDomSnippet} cuts it. */
function nonceDomOf(
  html: string,
  nonce: string,
  scrub: (text: string) => string,
): { nonceDom?: RuntimeBrowserNonceDom } {
  if (nonce === '') return {}
  const excerpt = nonceHtmlExcerpt(html, nonce, scrub)
  return { nonceDom: excerpt === null ? { kind: 'not_found' } : { kind: 'found', excerpt } }
}

/** `{ shown, total }` window of one capped visit-report list (`totalIsLowerBound`: the collector itself was full). */
function listWindow(total: number, cap: number, totalIsLowerBound: boolean): BrowserListWindow {
  return { shown: Math.min(total, cap), total, totalIsLowerBound }
}

/** Only lists that actually dropped (or may have dropped) items are reported, so a missing item is never silent. */
export function visitListTruncation(windows: Required<BrowserListTruncation>): {
  listTruncation?: BrowserListTruncation
} {
  const out = new Map<keyof BrowserListTruncation, BrowserListWindow>()
  for (const key of Object.keys(windows) as Array<keyof BrowserListTruncation>) {
    const w = windows[key]
    if (w.shown < w.total || w.totalIsLowerBound) out.set(key, w)
  }
  return out.size > 0 ? { listTruncation: Object.fromEntries(out) } : {}
}

/** Facade-owned C-8 verified-sink builder (`buildVerifiedTraceSinks` in `scoped-browser.ts`). */
export type VerifiedTraceSinkBuilder = (input: {
  attestation: BrowserExecutionAttestation | null | undefined
  domSinkTraces?: readonly BrowserDomSinkTrace[]
}) => string[]

/** Canary occurrences in the live DOM and in hooked DOM-sink trace previews, and the sink values no one could read. */
export interface PostMessageCanaryCounts {
  dom: number
  sinks: number
  unreadSinks: number
}

/** Raw in-page observation around one untrusted-origin canary `message` dispatch (counts before / after). */
export interface PostMessageCanaryObservation {
  origin: string
  before: PostMessageCanaryCounts
  after: PostMessageCanaryCounts
}

export interface PostMessageCanaryEffect {
  triggered: boolean
  detail: string | null
}

/**
 * postMessage canary verdict from OBSERVED effects only: the untrusted-origin message must newly put the canary
 * into the DOM or a hooked sink. Listener presence or handler source text never triggers it (the raw handler source
 * is advisory evidence on `postMessageListeners.handlers`). No dispatch → not triggered, no detail.
 */
export function evaluatePostMessageCanaryEffect(
  observation: PostMessageCanaryObservation | null | undefined,
): PostMessageCanaryEffect {
  if (!observation) return { triggered: false, detail: null }
  const domDelta = observation.after.dom - observation.before.dom
  const sinkDelta = observation.after.sinks - observation.before.sinks
  if (domDelta <= 0 && sinkDelta <= 0) {
    const unread = observation.after.unreadSinks - observation.before.unreadSinks
    if (unread > 0) {
      return {
        triggered: false,
        detail: `postMessage canary from ${observation.origin}: effect unknown, ${unread} new sink value(s) could not be read.`,
      }
    }
    return {
      triggered: false,
      detail: `postMessage canary from ${observation.origin} produced no observed effect (DOM/sink canary counts unchanged).`,
    }
  }
  return {
    triggered: true,
    detail:
      `postMessage canary from ${observation.origin} produced an observed effect: ` +
      `${Math.max(domDelta, 0)} new DOM occurrence(s), ${Math.max(sinkDelta, 0)} new sink trace(s).`,
  }
}

export interface ProbeSnapshotOptions {
  checkKind?: string | undefined
  canaryToken: string | null
  selector: string | null
  postMessageOrigin: string | null
  postMessagePayload: unknown
  hasCustomPostMessage: boolean
  sameSiteFetch: {
    url: string
    origin: string
    method: string
    credentials: RequestCredentials
  } | null
}

/** In-page snapshot for isolated visits and session steps (postMessage canary, same-site fetch, selector probe). */
export function captureProbeSnapshot(
  page: Pick<PlaywrightPage, 'evaluate'>,
  probeOptions: ProbeSnapshotOptions,
) {
  return page.evaluate(async (opts: ProbeSnapshotOptions) => {
    const probe = (
      window as unknown as {
        __kovoBrowserProbe?: {
          handlers: BrowserPostMessageHandlerPreview[]
          hasOnMessage: boolean
          observedEvents: number
          domCanaryTriggered?: boolean
          sinkTraces?: BrowserDomSinkTrace[]
          unreadSinks: number
        }
      }
    ).__kovoBrowserProbe

    // kovo-cap: render:browser-snapshot-window (bounded page capture returned in the visit report)
    const handlers = (probe?.handlers ?? []).slice(0, 30)

    let postMessageCanary: PostMessageCanaryObservation | null = null

    if ((opts.checkKind === 'postmessage' || opts.hasCustomPostMessage) && handlers.length > 0) {
      const pmToken = opts.canaryToken || 'kovo-pm-canary'
      const pmOrigin = opts.postMessageOrigin ?? 'https://untrusted-origin.invalid'
      const pmData =
        opts.hasCustomPostMessage && opts.postMessagePayload !== undefined
          ? opts.postMessagePayload
          : { kovoCanary: pmToken, type: 'kovo-probe' }
      // Observed-effect baseline: canary occurrences in the DOM and in hooked sink traces before dispatch.
      const countToken = (text: string) => text.split(pmToken).length - 1
      const observeEffects = () => ({
        dom: countToken(document.documentElement?.outerHTML ?? ''),
        sinks: (probe?.sinkTraces ?? []).filter(t => t.preview.includes(pmToken)).length,
        unreadSinks: probe?.unreadSinks ?? 0,
      })
      const before = observeEffects()
      let dispatched = true
      try {
        window.dispatchEvent(
          new MessageEvent('message', {
            data: pmData,
            origin: pmOrigin,
          }),
        )
      } catch {
        dispatched = false
      }
      await new Promise(resolve => setTimeout(resolve, 40))
      // An undelivered message has no observed effect to report, in either direction.
      if (dispatched) postMessageCanary = { origin: pmOrigin, before, after: observeEffects() }
    }

    let fetchResult: BrowserFetchResult | null = null
    if (opts.sameSiteFetch) {
      try {
        const resp = await window.fetch(opts.sameSiteFetch.url, {
          method: opts.sameSiteFetch.method,
          credentials: opts.sameSiteFetch.credentials,
        })
        let unread: string | null = null
        const text = await resp.text().catch((err: unknown) => {
          unread = `response body unread: ${err instanceof Error ? err.message : String(err)}`
          return ''
        })
        fetchResult = {
          url: opts.sameSiteFetch.url,
          origin: opts.sameSiteFetch.origin,
          method: opts.sameSiteFetch.method,
          credentials: opts.sameSiteFetch.credentials,
          ok: resp.ok,
          status: resp.status,
          contentType: resp.headers.get('content-type'),
          bodyPreview: text.slice(0, 4096),
          bodyBytes: text.length,
          error: unread,
        }
      } catch (err) {
        fetchResult = {
          url: opts.sameSiteFetch.url,
          origin: opts.sameSiteFetch.origin,
          method: opts.sameSiteFetch.method,
          credentials: opts.sameSiteFetch.credentials,
          ok: false,
          status: null,
          contentType: null,
          bodyPreview: '',
          bodyBytes: 0,
          error: err instanceof Error ? err.message : String(err),
        }
      }
    }

    // C-8: Do NOT trust main-world `window.__kovoDomCanary`, `[data-kovo-canary]` markers,
    // `document.title`, or mutable `probe.domCanaryTriggered` as execution proof; execution
    // attestation is verified strictly on the host via `page.exposeBinding` nonce matching.
    // kovo-cap: render:browser-snapshot-window (bounded page capture returned in the visit report)
    const sinkTraces = [...(probe?.sinkTraces ?? [])]
      .sort((a, b) => Number(b.containsCanary) - Number(a.containsCanary))
      .slice(0, 80) // canary-first

    let selectorResult: BrowserSelectorResult | null = null
    if (opts.selector) {
      try {
        // kovo-cap: render:browser-snapshot-window (bounded page capture returned in the visit report)
        const matchedNodes = Array.from(document.querySelectorAll(opts.selector)).slice(0, 50)
        const joined = matchedNodes
          .map(node => (node.textContent || node.outerHTML || '').trim())
          .filter(Boolean)
          .join(' | ')
        selectorResult = {
          selector: opts.selector,
          matched: matchedNodes.length > 0,
          count: matchedNodes.length,
          textPreview: joined.slice(0, 1000),
          textPreviewTruncated: joined.length > 1000,
        }
      } catch {
        selectorResult = {
          selector: opts.selector,
          matched: false,
          count: 0,
          textPreview: '',
          textPreviewTruncated: false,
        }
      }
    }

    const domHtml = document.documentElement?.outerHTML ?? ''
    // kovo-cap: render:browser-snapshot-window (bounded page capture returned in the visit report)
    const allLinks = [
      ...new Set(
        Array.from(document.querySelectorAll('a[href]'))
          .map(el => el.getAttribute('href') || '')
          .filter(Boolean),
      ),
    ] // dedupe BEFORE the physical cap so repeated nav links never crowd out distinct ones
    // kovo-cap: render:browser-snapshot-window (bounded page capture returned in the visit report)
    const links = allLinks.slice(0, 120)
    const formTotal = document.querySelectorAll('form').length

    // kovo-cap: render:browser-snapshot-window (bounded page capture returned in the visit report)
    const forms = Array.from(document.querySelectorAll('form'))
      .slice(0, 40)
      .map(form => ({
        action: form.getAttribute('action') || '',
        method: (form.getAttribute('method') || 'GET').toUpperCase(),
        inputNames: Array.from(form.querySelectorAll('input, select, textarea'))
          .map(el => el.getAttribute('name') || el.getAttribute('id') || '')
          .filter(Boolean)
          .slice(0, 30),
      }))

    // Capture ONLY cookie & storage key names — never raw values! Sandboxed / opaque-origin documents throw
    // `SecurityError` on `document.cookie`; that must never fail the visit.
    let cookieJar = ''
    try {
      cookieJar = document.cookie || ''
    } catch {
      /* opaque origin */
    }
    // kovo-cap: render:browser-snapshot-window (bounded page capture returned in the visit report)
    const cookieNames = cookieJar
      .split(';')
      .map(pair => pair.split('=', 1)[0]?.trim() || '')
      .filter(Boolean)
      .slice(0, 64)

    let localStorageKeys: string[] = []
    let sessionStorageKeys: string[] = []
    try {
      // kovo-cap: render:browser-snapshot-window (bounded page capture returned in the visit report)
      localStorageKeys = Object.keys(window.localStorage).slice(0, 64)
    } catch {
      /* opaque origin */
    }
    try {
      // kovo-cap: render:browser-snapshot-window (bounded page capture returned in the visit report)
      sessionStorageKeys = Object.keys(window.sessionStorage).slice(0, 64)
    } catch {
      /* opaque origin */
    }

    return {
      domHtml,
      links,
      linkTotal: allLinks.length,
      forms,
      formTotal,
      cookieNames,
      localStorageKeys,
      sessionStorageKeys,
      postMessageListeners: {
        count: handlers.length,
        hasOnMessage: Boolean(probe?.hasOnMessage),
        handlers,
        observedEvents: probe?.observedEvents ?? 0,
      },
      postMessageCanary,
      sinkTraces,
      selectorResult,
      fetchResult,
    }
  }, probeOptions)
}

export type ProbeSnapshot = Awaited<ReturnType<typeof captureProbeSnapshot>>

/** Egress-redacted handler source preview; the clip accounting (`sourceChars`, `previewTruncated`) is preserved. */
function redactHandlerPreview(
  egress: ReturnType<typeof createEgressSanitizer>,
  handler: BrowserPostMessageHandlerPreview,
): BrowserPostMessageHandlerPreview {
  return {
    preview: egress.redactPreview(handler.preview, handler.previewTruncated),
    sourceChars: handler.sourceChars,
    previewTruncated: handler.previewTruncated,
  }
}

/** Live per-visit (or per-session-step) collectors and identity feeding {@link assembleProbeVisitResult}. */
export interface ProbeVisitResultInput {
  page: Pick<PlaywrightPage, 'url' | 'title'>
  snapshot: ProbeSnapshot
  runtimeSecrets: NamedSecret[]
  origin: string
  /** Absolute URL of the visited (or current session) path, before redirects. */
  initialHref: string
  identity: {
    runId?: string | undefined
    assignmentId?: string | undefined
    persona?: string | undefined
  }
  secondOrderStorage: SecondOrderStore | undefined
  canaryToken: string | null
  /** Evaluated when the result is assembled (after the title read), like the inline original. */
  status: () => number | null
  /** Snapshot (and, for sessions, retire) the host execution attestor. */
  takeAttestation: () => BrowserExecutionAttestation
  verifyTraceSinks: VerifiedTraceSinkBuilder
  exchanges: BrokerExchangeResult[]
  exchangeIds: string[]
  xhrRequests: BrowserXhrRecord[]
  allRequests: BrowserXhrRecord[]
  blockedOrigins: Set<string>
  consoleMessages: Array<{ type: 'error' | 'warning'; text: string }>
  actions: InteractiveActionResults
  startedAt: number
}

/**
 * Egress-sanitized visit facts for isolated visits and session steps (C-8 host attestation decides the canary); the
 * visit wraps them with its hydration outcome into the closed `BrowserVisitResult`.
 */
export async function assembleProbeVisitResult(
  input: ProbeVisitResultInput,
): Promise<BrowserVisitFacts> {
  const { page, snapshot, origin, exchanges, exchangeIds, blockedOrigins } = input
  const { actionResults } = input.actions
  const finalUrlRaw = page.url()
  const egress = createEgressSanitizer({ secrets: input.runtimeSecrets })
  const finalUrl = egress.redactText(finalUrlRaw, 'browser_result')
  // kovo-cap: render:browser-result-title (bounded page title in the visit report)
  const title = egress
    .redactText(
      (await page.title().catch(reportCustodyFailure('page_title'))) ?? '',
      'browser_result',
    )
    .slice(0, 300)
  // Walked over the live WireTap exchanges: `sanitizeBrowserResult` copies every object, so the navigation facts bound
  // to exchange identity are unreachable from its output. The visit opens with `page.goto(initialHref)` (a GET).
  const documentLoad =
    documentLoadOf(exchanges, { method: 'GET', url: new URL(input.initialHref) }, s => s) ?? null
  const primaryExchange = exchanges[0]
  const finalOrigin = URL.parse(finalUrlRaw)?.origin ?? origin
  const redirectOrigins = primaryExchange?.redirectOrigins ?? [origin]
  const initialRedactedUrl = egress.redactText(input.initialHref, 'browser_result')
  const redirectSummary: BrowserRedirectSummary = {
    initialUrl: initialRedactedUrl,
    finalUrl,
    // A server redirect only: script moving the page (`pushState`, a later navigation) is `finalUrl`, never a redirect.
    redirected: exchanges.some(e => followedRedirectOf(e) !== null) || redirectOrigins.length > 1,
    finalOrigin,
    redirectOrigins,
    blockedRedirectAttempt: blockedOrigins.size > 0,
  }

  const safeSelectorResult: BrowserSelectorResult | null = snapshot.selectorResult
    ? {
        ...snapshot.selectorResult,
        textPreview: egress.redactPreview(
          snapshot.selectorResult.textPreview,
          snapshot.selectorResult.textPreviewTruncated,
        ),
      }
    : null
  const safeFetchResult: BrowserFetchResult | null = snapshot.fetchResult
    ? {
        ...snapshot.fetchResult,
        url: egress.redactText(snapshot.fetchResult.url, 'browser_result'),
        // The page clips the body to its preview window before the host sees it: a secret cut there is masked whole.
        bodyPreview: egress.redactPreview(
          snapshot.fetchResult.bodyPreview,
          snapshot.fetchResult.bodyBytes > snapshot.fetchResult.bodyPreview.length,
        ),
        error: snapshot.fetchResult.error
          ? egress.redactText(snapshot.fetchResult.error, 'browser_result')
          : null,
      }
    : null
  const safeSinkTraces: BrowserDomSinkTrace[] = (snapshot.sinkTraces ?? []).map(t => ({
    ...t,
    // kovo-cap: render:dom-sink-trace-preview (bounded sink excerpt in the visit report)
    preview: egress
      .redactPreview(t.preview, t.preview.length >= DOM_SINK_TRACE_PREVIEW_CHARS)
      .slice(0, DOM_SINK_TRACE_PREVIEW_CHARS),
  }))
  const attestation = input.takeAttestation()
  const attestedSinks = input.verifyTraceSinks({ attestation, domSinkTraces: safeSinkTraces })
  const postMessageEffect = evaluatePostMessageCanaryEffect(snapshot.postMessageCanary)
  const canaryTriggered = attestation.verified || postMessageEffect.triggered
  const canaryDetail = attestation.verified
    ? 'Host-attested isolated binding callback verified.'
    : postMessageEffect.detail

  const linkPool = [...new Set(snapshot.links.map(l => egress.redactText(l, 'browser_result')))]
  // kovo-cap: render:browser-visit-report-windows (links / requests / blocked origins returned to the caller)
  const links = linkPool.slice(0, 120)
  // kovo-cap: render:browser-visit-report-windows (links / requests / blocked origins returned to the caller)
  return egress.sanitizeBrowserResult({
    origin,
    finalUrl,
    title,
    status: input.status(),
    ...clippedDomSnippet(egress.redactText(snapshot.domHtml, 'browser_result')),
    ...nonceDomOf(snapshot.domHtml, attestation.nonce, t => egress.redactText(t, 'browser_result')),
    links,
    forms: snapshot.forms,
    xhrRequests: input.xhrRequests.slice(0, 100),
    allRequests: input.allRequests.slice(0, 150),
    blockedOrigins: [...blockedOrigins].slice(0, 100),
    ...visitListTruncation({
      links: {
        shown: links.length,
        total: linkPool.length + snapshot.linkTotal - snapshot.links.length,
        totalIsLowerBound: false,
      },
      forms: { shown: snapshot.forms.length, total: snapshot.formTotal, totalIsLowerBound: false },
      xhrRequests: listWindow(input.xhrRequests.length, 100, false),
      // The isolated-visit collector stops at the same 150-record window: a full window may hide more requests.
      allRequests: listWindow(input.allRequests.length, 150, input.allRequests.length >= 150),
      blockedOrigins: listWindow(blockedOrigins.size, 100, false),
    }),
    consoleMessages: input.consoleMessages,
    postMessageListeners: {
      ...snapshot.postMessageListeners,
      handlers: snapshot.postMessageListeners.handlers.map(h => redactHandlerPreview(egress, h)),
      canaryHandledWithoutOriginCheck: postMessageEffect.triggered,
    },
    cookieNames: snapshot.cookieNames,
    localStorageKeys: snapshot.localStorageKeys,
    sessionStorageKeys: snapshot.sessionStorageKeys.filter(key => key !== SEEDED_MARK),
    canaryCheck: {
      token: input.canaryToken,
      triggered: canaryTriggered,
      detail: canaryDetail,
      attested: attestation.verified,
      nonce: attestation.nonce,
    },
    attestation,
    attestedSinks,
    domSinkTraces: safeSinkTraces,
    ...(actionResults.length > 0 ? { actionResults } : {}),
    selectorResult: safeSelectorResult,
    fetchResult: safeFetchResult,
    redirectSummary,
    exchangeIds,
    exchanges,
    // Hop URLs ride the same browser_result egress redaction as every other result string.
    documentLoad,
    durationMs: Date.now() - input.startedAt,
  })
}
