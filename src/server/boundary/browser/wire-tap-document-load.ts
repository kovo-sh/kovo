/**
 * Top-level document navigation custody (split from `wire-tap.ts` / `scoped-browser-grant.ts`). The WireTap reads the
 * genuine Chromium navigation fact of each intercepted request (`isNavigationRequest()`, `resourceType === 'document'`,
 * the ROOT page's main frame by identity — never a `window.open()` popup's or a child `<iframe>`'s) and binds it to the
 * brokered exchange it hands its record sink. A visit's `documentLoad` is then walked
 * ONLY over those exchanges, so a page XHR / fetch (or an iframe navigation) to the requested URL can never stand in
 * for the top-level document. Method semantics follow RFC 9110 §15.4: hop 0 carries the declared method; a 307 / 308
 * keeps the previous hop's method; every other 3xx is followed as a `GET`. Keyed weakly by exchange identity, so the walk
 * runs over the visit's live exchanges (`assembleProbeVisitResult`), never over an egress-sanitized copy of them.
 */
import type {
  RuntimeBrowserDocumentHop,
  RuntimeBrowserDocumentLoad,
} from '../../core/ports/kovo-scan-runtime.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { BrokerExchangeResult } from '../transport/broker.ts'

/** Structural Playwright `Request` members the navigation fact is read from. */
export interface NavigationRequestFacts {
  resourceType(): string
  isNavigationRequest(): boolean
  frame(): object
}

/** The Chromium navigation fact of one intercepted request. */
export type TappedNavigation =
  | { readonly kind: 'top_level_document'; readonly method: string }
  | { readonly kind: 'not_top_level_document' }

/** The request that opened a visit's document load: the declared method and URL of hop 0. */
export interface DeclaredDocumentRequest {
  readonly method: 'GET' | 'POST'
  readonly url: URL
}

/**
 * The tapped navigation's method and RAW request target (origin + `pathname` + `search`), host facts read from the
 * request the WireTap itself brokered, plus the RAW 3xx target the WireTap handed Chromium to follow (`null` = none).
 * The walk joins raw-to-raw on every hop, never on the exchange's projected `pathAndQuery` / `respHeaders.location`,
 * which the broker already redacted (`?token=…` → `?token=[redacted]`).
 */
interface BoundNavigation {
  readonly method: string
  readonly origin: string
  readonly pathAndQuery: string
  readonly redirect: URL | null
}

const topLevelNavigations = new WeakMap<BrokerExchangeResult, BoundNavigation>()
/** The run recorder's sealed id of each recorded exchange (absent = never recorded). */
const recordedExchangeIds = new WeakMap<BrokerExchangeResult, string>()
/** Main frames of the pages bound as their context's root document (Playwright frames are identity-stable). */
const rootDocumentFrames = new WeakSet<object>()

/**
 * Bind `page` as its context's root document page: only requests of ITS main frame (`request.frame() ===
 * page.mainFrame()`) are top-level navigations. A structural page without `mainFrame` binds nothing (fail closed: no
 * request of its context is ever attested as the top-level document).
 */
export function bindRootDocumentPage(page: object): void {
  const mainFrame = (page as { readonly mainFrame?: unknown }).mainFrame
  if (typeof mainFrame !== 'function') return
  const frame: unknown = mainFrame.call(page)
  if (typeof frame === 'object' && frame !== null) rootDocumentFrames.add(frame)
}

/**
 * Read the request's navigation fact. `frame()` is consulted only for navigation requests (Playwright throws for
 * frame-less service-worker requests, which are never navigations, and for a navigation issued before its frame
 * exists: a `window.open()` popup's initial navigation). A frame-less navigation is never the bound root page's main
 * frame (that frame exists from `newPage()`), so it is `not_top_level_document`.
 */
export function tappedNavigationOf(
  request: NavigationRequestFacts,
  method: string,
): TappedNavigation {
  if (request.resourceType() !== 'document' || !request.isNavigationRequest()) {
    return { kind: 'not_top_level_document' }
  }
  return rootDocumentFrames.has(frameOrNull(request))
    ? { kind: 'top_level_document', method: method.toUpperCase() }
    : { kind: 'not_top_level_document' }
}

/** A navigation's frame, or {@link FRAMELESS} when Playwright has none for it (never the bound root frame). */
function frameOrNull(request: NavigationRequestFacts): object {
  try {
    return request.frame()
  } catch {
    // Fail closed: a navigation without a frame is classified away from the root document, never into it.
    return FRAMELESS
  }
}
const FRAMELESS: object = Object.freeze({})

/** The exchange served a root-page top-level document navigation. */
export function isTopLevelDocumentExchange(exchange: BrokerExchangeResult): boolean {
  return topLevelNavigations.has(exchange)
}

/**
 * Bind a top-level document navigation's method, raw request `target` and the raw `redirect` target Chromium was
 * fulfilled with (`null` when the response is not a followed document 3xx) to the exchange that served it (no-op for
 * any other request).
 */
export function bindDocumentNavigation(
  exchange: BrokerExchangeResult,
  nav: TappedNavigation,
  target: URL,
  redirect: URL | null,
): void {
  switch (nav.kind) {
    case 'top_level_document':
      topLevelNavigations.set(exchange, {
        method: nav.method,
        origin: target.origin,
        pathAndQuery: `${target.pathname}${target.search}`,
        redirect,
      })
      return
    case 'not_top_level_document':
      return
    default:
      return assertNever(nav, 'TappedNavigation')
  }
}

/**
 * Bind the run recorder's sealed id to the exchange it recorded, so a document hop the exchange served carries it. An
 * empty id binds nothing (fail closed: an unrecorded exchange never gains an id).
 */
export function bindRecordedExchangeId(exchange: BrokerExchangeResult, exchangeId: string): void {
  if (exchangeId !== '') recordedExchangeIds.set(exchange, exchangeId)
}

/** One document hop: the scrubbed URL, the status, and the sealed exchange id when one was recorded. */
export function documentHopOf(
  url: string,
  status: number,
  exchangeId: string | null | undefined,
): RuntimeBrowserDocumentHop {
  return exchangeId ? { url, status, exchangeId } : { url, status }
}

/** The method Chromium sends on the hop following a `status` redirect of a `method` hop. */
function redirectedMethod(method: string, status: number): string {
  return status === 307 || status === 308 ? method : 'GET'
}

/**
 * The visit's top-level document load from its brokered exchanges: the WireTap keeps document 3xx responses so
 * Chromium follows each `Location` as a fresh brokered navigation; the chain is walked hop by hop from the declared
 * request over WireTap-attested top-level navigations only (each hop consumes one distinct exchange, so it is bounded
 * by the visit's exchange list). `undefined` when the declared request itself was never brokered as a navigation.
 */
export function documentLoadOf(
  exchanges: readonly BrokerExchangeResult[],
  declared: DeclaredDocumentRequest,
  scrub: (text: string) => string,
): RuntimeBrowserDocumentLoad | undefined {
  const used = new Set<BrokerExchangeResult>()
  const hops: RuntimeBrowserDocumentHop[] = []
  let target: URL | null = declared.url
  let method: string = declared.method
  while (target !== null) {
    const pathAndQuery: string = `${target.pathname}${target.search}`
    const origin: string = target.origin
    const expected = method
    const hop: BrokerExchangeResult | undefined = exchanges.find(e => {
      const bound = topLevelNavigations.get(e)
      return (
        !used.has(e) &&
        bound !== undefined &&
        bound.method === expected &&
        e.method === expected &&
        bound.origin === origin &&
        e.origin === origin &&
        bound.pathAndQuery === pathAndQuery
      )
    })
    const bound = hop === undefined ? undefined : topLevelNavigations.get(hop)
    if (!hop || !bound) break
    used.add(hop)
    const url = scrub(`${hop.origin}${hop.pathAndQuery}`)
    hops.push(documentHopOf(url, hop.status, recordedExchangeIds.get(hop)))
    // The next hop is the RAW target Chromium was handed (never the redacted `respHeaders.location`).
    target = hop.status >= 300 && hop.status < 400 ? bound.redirect : null
    method = redirectedMethod(expected, hop.status)
  }
  const first = hops[0]
  const last = hops.at(-1)
  if (!first || !last) return undefined
  return { url: first.url, finalUrl: last.url, status: last.status, hops }
}

/** A visit's document load with every hop URL passed through `scrub` (statuses and exchange ids are host facts). */
export function scrubDocumentLoad(
  load: RuntimeBrowserDocumentLoad,
  scrub: (text: string) => string,
): RuntimeBrowserDocumentLoad {
  return {
    url: scrub(load.url),
    finalUrl: scrub(load.finalUrl),
    status: load.status,
    hops: load.hops.map(h => documentHopOf(scrub(h.url), h.status, h.exchangeId)),
  }
}
