/**
 * Post-load page capture for {@link ScopedBrowser} (split from `scoped-browser.ts`): the in-page snapshot (DOM, links,
 * forms, cookie/storage key NAMES only, postMessage listeners, canary-first sink traces) and the host-side,
 * egress-sanitized assembly of the {@link BrowserVisitFacts}. Execution attestation is verified strictly on the host via
 * the facade-owned `buildVerifiedTraceSinks`.
 */
import { SEEDED_MARK } from '../custody/session-snapshot-codec.ts'
import type { BrokerExchangeResult } from '../transport/broker.ts'
import type { SecondOrderStore } from '../transport/canary-broker-types.ts'
import { nonceHtmlExcerpt } from '../../core/http/excerpt-redaction.ts'
import type { RuntimeBrowserNonceDom } from '../../core/ports/kovo-scan-runtime-browser.ts'
import { createEgressSanitizer } from '../egress/sanitizer.ts'
import { DOM_SINK_TRACE_PREVIEW_CHARS } from './scoped-browser-launch-guards.ts'
import { documentLoadOf } from './browser-session-hydration.ts'
import type { NamedSecret } from '../../redact.ts'
import type { InteractiveActionResults } from './scoped-browser-interactive.ts'
import type {
  BrowserDomSinkTrace,
  BrowserExecutionAttestation,
  BrowserListTruncation,
  BrowserListWindow,
  BrowserPostMessageHandlerPreview,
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

/** In-page snapshot of an isolated visit: it reads the page and changes nothing in it. */
export function captureProbeSnapshot(page: Pick<PlaywrightPage, 'evaluate'>) {
  return page.evaluate(() => {
    const probe = (
      window as unknown as {
        __kovoBrowserProbe?: {
          handlers: BrowserPostMessageHandlerPreview[]
          hasOnMessage: boolean
          observedEvents: number
          domCanaryTriggered?: boolean
          sinkTraces?: BrowserDomSinkTrace[]
        }
      }
    ).__kovoBrowserProbe

    // kovo-cap: render:browser-snapshot-window (bounded page capture returned in the visit report)
    const handlers = (probe?.handlers ?? []).slice(0, 30)

    // C-8: Do NOT trust main-world `window.__kovoDomCanary`, `[data-kovo-canary]` markers,
    // `document.title`, or mutable `probe.domCanaryTriggered` as execution proof; execution
    // attestation is verified strictly on the host via `page.exposeBinding` nonce matching.
    // kovo-cap: render:browser-snapshot-window (bounded page capture returned in the visit report)
    const sinkTraces = [...(probe?.sinkTraces ?? [])]
      .sort((a, b) => Number(b.containsCanary) - Number(a.containsCanary))
      .slice(0, 80) // canary-first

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
      sinkTraces,
    }
  })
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
    persona?: string | undefined
  }
  secondOrderStorage: SecondOrderStore | undefined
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
 * Egress-sanitized visit facts for isolated visits and session steps (C-8 host attestation decides what executed); the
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

  const safeSinkTraces: BrowserDomSinkTrace[] = (snapshot.sinkTraces ?? []).map(t => ({
    ...t,
    // kovo-cap: render:dom-sink-trace-preview (bounded sink excerpt in the visit report)
    preview: egress
      .redactPreview(t.preview, t.preview.length >= DOM_SINK_TRACE_PREVIEW_CHARS)
      .slice(0, DOM_SINK_TRACE_PREVIEW_CHARS),
  }))
  const attestation = input.takeAttestation()
  const attestedSinks = input.verifyTraceSinks({ attestation, domSinkTraces: safeSinkTraces })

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
    },
    cookieNames: snapshot.cookieNames,
    localStorageKeys: snapshot.localStorageKeys,
    sessionStorageKeys: snapshot.sessionStorageKeys.filter(key => key !== SEEDED_MARK),
    attestation,
    attestedSinks,
    domSinkTraces: safeSinkTraces,
    ...(actionResults.length > 0 ? { actionResults } : {}),
    exchangeIds,
    exchanges,
    // Hop URLs ride the same browser_result egress redaction as every other result string.
    documentLoad,
    durationMs: Date.now() - input.startedAt,
  })
}
