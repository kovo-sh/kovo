/**
 * Post-load page capture for {@link ScopedBrowser} (split from `scoped-browser.ts`): the in-page snapshot (DOM, links,
 * forms, cookie/storage key NAMES only, postMessage listeners, canary-first sink traces, selector / same-site fetch
 * probes) and the host-side, egress-sanitized assembly of the {@link BrowserVisitResult}. Execution attestation is
 * verified strictly on the host via the facade-owned `buildVerifiedTraceSinks`.
 */
import { scanSecondOrderMarkers } from '../transport/canary-broker.ts'
import type { BrokerExchangeResult } from '../transport/broker.ts'
import type { SecondOrderStore } from '../transport/canary-broker-types.ts'
import { createEgressSanitizer } from '../egress/sanitizer.ts'
import type { NamedSecret } from '../../redact.ts'
import type { InteractiveActionResults } from './scoped-browser-interactive.ts'
import type { PooledVisitState } from './scoped-browser-pool.ts'
import type { BrowserWebSocketRecord } from './scoped-browser-context-capture.ts'
import { raceDeadline } from './scoped-browser-deadline.ts'
import type {
  BrowserDomSinkTrace,
  BrowserExecutionAttestation,
  BrowserFetchResult,
  BrowserListTruncation,
  BrowserListWindow,
  BrowserPostMessageHandlerPreview,
  BrowserRedirectSummary,
  BrowserSelectorResult,
  BrowserVisitResult,
  BrowserXhrRecord,
  PlaywrightPage,
} from './scoped-browser-types.ts'

const maxDomSnippetChars = 16_384

/** Redacted DOM clipped to the registered snippet ceiling, with the clip surfaced (never a silent cut). */
function clippedDomSnippet(html: string): { domSnippet: string; domSnippetTruncated: boolean } {
  return {
    domSnippet: html.slice(0, maxDomSnippetChars),
    domSnippetTruncated: html.length > maxDomSnippetChars,
  }
}

/** `{ shown, total }` window of one capped visit-report list (`totalIsLowerBound`: the collector itself was full). */
function listWindow(total: number, cap: number, totalIsLowerBound: boolean): BrowserListWindow {
  return { shown: Math.min(total, cap), total, totalIsLowerBound }
}

/** Only lists that actually dropped (or may have dropped) items are reported, so a missing item is never silent. */
export function visitListTruncation(windows: Required<BrowserListTruncation>): {
  listTruncation?: BrowserListTruncation
} {
  const out: BrowserListTruncation = {}
  for (const key of Object.keys(windows) as Array<keyof BrowserListTruncation>) {
    const w = windows[key]
    if (w.shown < w.total || w.totalIsLowerBound) out[key] = w
  }
  return Object.keys(out).length > 0 ? { listTruncation: out } : {}
}

/** Facade-owned C-8 verified-sink builder (`buildVerifiedTraceSinks` in `scoped-browser.ts`). */
export type VerifiedTraceSinkBuilder = (input: {
  attestation: BrowserExecutionAttestation | null | undefined
  domSinkTraces?: readonly BrowserDomSinkTrace[]
}) => string[]

/** Canary occurrences counted in the live DOM and in hooked DOM-sink trace previews. */
export interface PostMessageCanaryCounts {
  dom: number
  sinks: number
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
export function captureProbeSnapshot(page: PlaywrightPage, probeOptions: ProbeSnapshotOptions) {
  return page.evaluate(async (opts: ProbeSnapshotOptions) => {
    const probe = (
      window as unknown as {
        __kovoBrowserProbe?: {
          handlers: BrowserPostMessageHandlerPreview[]
          hasOnMessage: boolean
          observedEvents: number
          canaryObserved: boolean
          domCanaryTriggered?: boolean
          sinkTraces?: BrowserDomSinkTrace[]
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
      })
      const before = observeEffects()
      try {
        window.dispatchEvent(
          new MessageEvent('message', {
            data: pmData,
            origin: pmOrigin,
          }),
        )
      } catch {
        /* ignore */
      }
      await new Promise(resolve => setTimeout(resolve, 40))
      postMessageCanary = { origin: pmOrigin, before, after: observeEffects() }
    }

    let fetchResult: BrowserFetchResult | null = null
    if (opts.sameSiteFetch) {
      try {
        const resp = await window.fetch(opts.sameSiteFetch.url, {
          method: opts.sameSiteFetch.method,
          credentials: opts.sameSiteFetch.credentials,
        })
        const text = await resp.text().catch(() => '')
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
          error: null,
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
        const preview = matchedNodes
          .map(node => (node.textContent || node.outerHTML || '').trim())
          .filter(Boolean)
          .join(' | ')
          .slice(0, 1000)
        selectorResult = {
          selector: opts.selector,
          matched: matchedNodes.length > 0,
          count: matchedNodes.length,
          textPreview: preview,
        }
      } catch {
        selectorResult = {
          selector: opts.selector,
          matched: false,
          count: 0,
          textPreview: '',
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

/** In-page snapshot for pooled visits (no probes; key names only), settled no later than the visit `deadline`. */
export function capturePooledSnapshot(page: PlaywrightPage, deadline?: AbortSignal) {
  return raceDeadline(pooledSnapshotEvaluate(page), deadline)
}

function pooledSnapshotEvaluate(page: PlaywrightPage) {
  return page.evaluate(() => {
    const probe = (
      window as unknown as {
        __kovoBrowserProbe?: {
          handlers: BrowserPostMessageHandlerPreview[]
          hasOnMessage: boolean
          observedEvents: number
        }
      }
    ).__kovoBrowserProbe
    const domHtml = document.documentElement?.outerHTML ?? ''
    // kovo-cap: render:browser-snapshot-window (bounded page capture returned in the visit report)
    const allLinks = [
      ...new Set(
        Array.from(document.querySelectorAll('a[href]')) // dedupe BEFORE the physical cap
          .map(el => el.getAttribute('href') || '')
          .filter(Boolean),
      ),
    ]
    // kovo-cap: render:browser-snapshot-window (bounded page capture returned in the visit report)
    const links = allLinks.slice(0, 160)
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
    let cookieJar = ''
    try {
      cookieJar = document.cookie || '' // sandboxed / opaque-origin documents throw `SecurityError`
    } catch {
      /* opaque origin */
    }
    // kovo-cap: render:browser-snapshot-window (bounded page capture returned in the visit report)
    const cookieNames = cookieJar
      .split(';')
      .map(pair => pair.split('=', 1)[0]?.trim() || '')
      .filter(Boolean)
      .slice(0, 64)
    // Drain the WireTap router-history trail: client-side router states (pathname + hash route, value-free).
    const routerTrail: string[] = []
    try {
      const trail = (
        window as unknown as { __kovoRouterTrail?: Array<{ path?: unknown; hashRoute?: unknown }> }
      ).__kovoRouterTrail
      if (Array.isArray(trail)) {
        for (const entry of trail.splice(0, trail.length)) {
          const route = `${typeof entry.path === 'string' ? entry.path : ''}${typeof entry.hashRoute === 'string' ? entry.hashRoute : ''}`
          if (route.startsWith('/') && !routerTrail.includes(route)) routerTrail.push(route)
        }
      }
    } catch {
      /* never break the snapshot */
    }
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
      routerTrail,
      forms,
      formTotal,
      cookieNames,
      localStorageKeys,
      sessionStorageKeys,
      postMessageListeners: {
        count: probe?.handlers.length ?? 0,
        hasOnMessage: Boolean(probe?.hasOnMessage),
        // kovo-cap: render:browser-snapshot-window (bounded page capture returned in the visit report)
        handlers: (probe?.handlers ?? []).slice(0, 30),
        observedEvents: probe?.observedEvents ?? 0,
        canaryHandledWithoutOriginCheck: false,
      },
    }
  })
}

export type PooledSnapshot = Awaited<ReturnType<typeof pooledSnapshotEvaluate>>

/** Egress-redacted handler source preview; the clip accounting (`sourceChars`, `previewTruncated`) is preserved. */
function redactHandlerPreview(
  egress: ReturnType<typeof createEgressSanitizer>,
  handler: BrowserPostMessageHandlerPreview,
): BrowserPostMessageHandlerPreview {
  return {
    preview: egress.redactText(handler.preview, 'browser_result'),
    sourceChars: handler.sourceChars,
    previewTruncated: handler.previewTruncated,
  }
}

/** Live per-visit (or per-session-step) collectors and identity feeding {@link assembleProbeVisitResult}. */
export interface ProbeVisitResultInput {
  page: PlaywrightPage
  snapshot: ProbeSnapshot
  runtimeSecrets: NamedSecret[]
  origin: string
  /** Absolute URL of the visited (or current session) path, before redirects. */
  initialHref: string
  /** Second-order marker scan: endpoint label + request identity + optional store. */
  endpoint: string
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

/** Egress-sanitized visit result for isolated visits and session steps (C-8 host attestation decides the canary). */
export async function assembleProbeVisitResult(
  input: ProbeVisitResultInput,
): Promise<BrowserVisitResult> {
  const { page, snapshot, origin, exchanges, exchangeIds, blockedOrigins } = input
  const { actionResults, builtinResults } = input.actions
  const finalUrlRaw = page.url()
  const egress = createEgressSanitizer({ secrets: input.runtimeSecrets })
  const finalUrl = egress.redactText(finalUrlRaw, 'browser_result')
  // kovo-cap: render:browser-result-title (bounded page title in the visit report)
  const title = egress
    .redactText(await page.title().catch(() => ''), 'browser_result')
    .slice(0, 300)
  const primaryExchange = exchanges[0]
  let finalOrigin = origin
  try {
    finalOrigin = new URL(finalUrlRaw).origin
  } catch {
    /* keep the visit origin */
  }
  const redirectOrigins = primaryExchange?.redirectOrigins ?? [origin]
  const initialRedactedUrl = egress.redactText(input.initialHref, 'browser_result')
  const redirectSummary: BrowserRedirectSummary = {
    initialUrl: initialRedactedUrl,
    finalUrl,
    redirected: finalUrl !== initialRedactedUrl || redirectOrigins.length > 1,
    finalOrigin,
    redirectOrigins,
    blockedRedirectAttempt: blockedOrigins.size > 0,
  }

  if (input.secondOrderStorage && input.identity.runId && snapshot.domHtml) {
    scanSecondOrderMarkers({
      text: snapshot.domHtml,
      runId: input.identity.runId,
      ...(input.identity.assignmentId !== undefined
        ? { assignmentId: input.identity.assignmentId }
        : {}),
      origin: finalOrigin,
      endpoint: input.endpoint,
      persona: input.identity.persona ?? null,
      exchangeId: exchangeIds[0] ?? null,
      storage: input.secondOrderStorage,
    })
  }

  const safeSelectorResult: BrowserSelectorResult | null = snapshot.selectorResult
    ? {
        ...snapshot.selectorResult,
        textPreview: egress.redactText(snapshot.selectorResult.textPreview, 'browser_result'),
      }
    : null
  const safeFetchResult: BrowserFetchResult | null = snapshot.fetchResult
    ? {
        ...snapshot.fetchResult,
        url: egress.redactText(snapshot.fetchResult.url, 'browser_result'),
        bodyPreview: egress.redactText(snapshot.fetchResult.bodyPreview, 'browser_result'),
        error: snapshot.fetchResult.error
          ? egress.redactText(snapshot.fetchResult.error, 'browser_result')
          : null,
      }
    : null
  const safeSinkTraces: BrowserDomSinkTrace[] = (snapshot.sinkTraces ?? []).map(t => ({
    ...t,
    // kovo-cap: render:dom-sink-trace-preview (bounded sink excerpt in the visit report)
    preview: egress.redactText(t.preview, 'browser_result').slice(0, 400),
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
    sessionStorageKeys: snapshot.sessionStorageKeys,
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
    ...(Object.keys(builtinResults).length > 0 ? { builtinResults } : {}),
    selectorResult: safeSelectorResult,
    fetchResult: safeFetchResult,
    redirectSummary,
    exchangeIds,
    exchanges,
    durationMs: Date.now() - input.startedAt,
  })
}

/** Pooled-visit collectors + identity feeding {@link assemblePooledVisitResult}. */
export interface PooledVisitResultInput {
  page: PlaywrightPage
  snapshot: PooledSnapshot
  runtimeSecrets: NamedSecret[]
  state: PooledVisitState
  sockets: Map<string, BrowserWebSocketRecord>
  socketAttribution:
    | { kind: 'anonymous' }
    | { kind: 'session'; canCarryCredentials: (socketOrigin: string) => boolean }
  initialOrigin: string
  targetHref: string
  navResponse: { status(): number } | null
  canaryToken: string | null
  attestation: () => BrowserExecutionAttestation
  verifyTraceSinks: VerifiedTraceSinkBuilder
  startedAt: number
}

/** Egress-sanitized pooled visit result with CDP diagnostics and eligible handshake request summaries. */
export async function assemblePooledVisitResult(
  input: PooledVisitResultInput,
): Promise<BrowserVisitResult> {
  const { page, snapshot, state, initialOrigin, navResponse, socketAttribution } = input
  const finalUrlRaw = page.url()
  const egress = createEgressSanitizer({ secrets: input.runtimeSecrets })
  const finalUrl = egress.redactText(finalUrlRaw, 'browser_result')
  // kovo-cap: render:browser-result-title (bounded page title in the visit report)
  const title = egress
    .redactText(await raceDeadline(page.title(), state.signal).catch(() => ''), 'browser_result')
    .slice(0, 300)
  let finalOrigin = initialOrigin
  try {
    finalOrigin = new URL(finalUrlRaw).origin
  } catch {
    /* keep initial */
  }
  const primaryExchange = state.exchanges[0]
  const redirectOrigins = primaryExchange?.redirectOrigins ?? [initialOrigin]
  const initialRedactedUrl = egress.redactText(input.targetHref, 'browser_result')
  const webSockets = [...input.sockets.values()].map(socket => ({
    ...socket,
    credentialed:
      socketAttribution.kind === 'session' &&
      socket.origin !== '' &&
      socketAttribution.canCarryCredentials(socket.origin),
    frames: socket.frames.map(frame => ({
      ...frame,
      preview: egress.redactText(frame.preview, 'browser_result'),
    })),
  }))
  let droppedSockets = 0
  for (const socket of webSockets) {
    // A summary row inherits the visit's session attribution. Uncredentialed sockets remain in CDP diagnostics.
    if (socketAttribution.kind === 'session' && !socket.credentialed) continue
    if (state.allRequests.length >= 200) {
      droppedSockets += 1
      continue
    }
    state.allRequests.push({
      method: 'GET',
      url: socket.url,
      origin: socket.origin || finalOrigin,
      resourceType: 'websocket',
      status: socket.handshakeStatus,
    })
  }
  const attestation = input.attestation()
  const attestedSinks = input.verifyTraceSinks({ attestation })
  // Router-trail states lead so the page's own link window never crowds out real client-side navigations.
  const linkPool = [
    ...new Set(
      [...(snapshot.routerTrail ?? []), ...snapshot.links].map(link =>
        egress.redactText(link, 'browser_result'),
      ),
    ),
  ]
  // kovo-cap: render:browser-visit-report-windows (links / requests / blocked origins returned to the caller)
  const links = linkPool.slice(0, 160)
  // kovo-cap: render:browser-visit-report-windows (links / requests / blocked origins returned to the caller)
  return egress.sanitizeBrowserResult({
    origin: initialOrigin,
    finalUrl,
    title,
    status: navResponse ? navResponse.status() : (primaryExchange?.status ?? null),
    ...clippedDomSnippet(egress.redactText(snapshot.domHtml, 'browser_result')),
    links,
    forms: snapshot.forms,
    xhrRequests: state.xhrRequests.slice(0, 100),
    allRequests: state.allRequests.slice(0, 200),
    blockedOrigins: [...state.blockedOrigins].slice(0, 100),
    ...visitListTruncation({
      links: {
        shown: links.length,
        total: linkPool.length + snapshot.linkTotal - snapshot.links.length,
        totalIsLowerBound: false,
      },
      forms: { shown: snapshot.forms.length, total: snapshot.formTotal, totalIsLowerBound: false },
      xhrRequests: listWindow(state.xhrRequests.length, 100, false),
      // The pooled collector stops at the same 200-record window: a full window may hide more requests.
      allRequests: listWindow(
        state.allRequests.length + droppedSockets,
        200,
        state.allRequests.length >= 200,
      ),
      blockedOrigins: listWindow(state.blockedOrigins.size, 100, false),
    }),
    consoleMessages: state.consoleMessages,
    postMessageListeners: {
      ...snapshot.postMessageListeners,
      handlers: snapshot.postMessageListeners.handlers.map(handler =>
        redactHandlerPreview(egress, handler),
      ),
    },
    cookieNames: snapshot.cookieNames,
    localStorageKeys: snapshot.localStorageKeys,
    sessionStorageKeys: snapshot.sessionStorageKeys,
    canaryCheck: {
      token: input.canaryToken,
      triggered: attestation.verified,
      detail: attestation.verified ? 'Host-attested isolated binding callback verified.' : null,
      attested: attestation.verified,
      nonce: attestation.nonce,
    },
    attestation,
    attestedSinks,
    domSinkTraces: [],
    ...(webSockets.length > 0 ? { webSockets } : {}),
    selectorResult: null,
    fetchResult: null,
    redirectSummary: {
      initialUrl: initialRedactedUrl,
      finalUrl,
      redirected: finalUrl !== initialRedactedUrl || redirectOrigins.length > 1,
      finalOrigin,
      redirectOrigins,
      blockedRedirectAttempt: state.blockedOrigins.size > 0,
    },
    exchangeIds: state.exchangeIds,
    exchanges: state.exchanges,
    durationMs: Date.now() - input.startedAt,
  })
}
