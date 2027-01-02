/**
 * Document-load custody and session seeding of every scoped browser context.
 *
 * Document loads: the WireTap reads the genuine Chromium navigation fact of each intercepted request
 * (`isNavigationRequest()`, `resourceType === 'document'`, the ROOT page's main frame by identity, never a
 * `window.open()` popup's or a child `<iframe>`'s) and binds it to the brokered exchange it hands its record sink. A
 * visit's `documentLoad` is walked ONLY over those exchanges, so a page XHR / fetch (or an iframe navigation) to the
 * requested URL can never stand in for the top-level document. Method semantics follow RFC 9110 §15.4: hop 0 carries
 * the declared method; a 307 / 308 keeps the previous hop's method; every other 3xx is followed as a `GET`. Keyed weakly
 * by exchange identity, so the walk runs over the visit's live exchanges (`assembleProbeVisitResult`), never over an
 * egress-sanitized copy. A live page keeps every root document it loaded, in order ({@link DocumentNavigationLog}),
 * and a popup's under the popup ({@link PopupDocumentPool}).
 *
 * Session seeding: what a context opens with of a persona's session, and how an open page follows the broker jar. A
 * Mode 1 context gets the client-readable state alone: the cookies `document.cookie` may show, web storage and
 * IndexedDB. `HttpOnly` cookies and auth headers never enter Chromium; the request broker puts them on the wire.
 */
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type {
  RuntimeBrowserDocumentHop,
  RuntimeBrowserDocumentLoad,
} from '../../core/ports/kovo-scan-runtime.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { recordedCookieAdmitsHost } from '../../core/http/cookie-scope.ts'
import type { NamedSecret } from '../../redact.ts'
import { canonicalOrigin, type CustodyCookie } from '../custody/persona-session-snapshot.ts'
import {
  custodyCookieOfRecord,
  playwrightCookieOf,
  recordedDomainOf,
  sessionStorageInitScript,
} from '../custody/session-snapshot-codec.ts'
import {
  cookieAppliesToOrigin,
  frameForSessionOrigin,
  isTrustworthyCookieOrigin,
} from '../custody/vault-bundle.ts'
import type {
  PlaywrightStorageCookie,
  PlaywrightStorageState,
  ResolvedPersona,
} from '../custody/vault-types.ts'
import type { ClearedCookieSlot, JarRotationDelta } from '../transport/broker-jar-types.ts'
import type { BrokerExchangeResult, Grant, RequestBroker } from '../transport/broker.ts'
import type { EgressLoopbackProxy } from '../egress/gateway.ts'
import type { HardenedBrowserContextOptions } from './launch.ts'
import type { LivePageEmulation } from './scoped-browser-live-page-types.ts'
import type { BrowserSeedCookie } from './scoped-browser.ts'
import type { BrowserRequestGuard } from './wire-tap-request-guard.ts'
import type { WireTapBrokerScope } from './wire-tap.ts'
import { wireHref } from './wire-tap-nav-ledger.ts'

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

/** One document hop: the scrubbed URL, the status, the sealed exchange id when recorded, and any withheld header names. */
export function documentHopOf(
  url: string,
  status: number,
  exchangeId: string | null | undefined,
  withheldPersonaHeaders: readonly string[] | undefined,
): RuntimeBrowserDocumentHop {
  return {
    url,
    status,
    ...(exchangeId ? { exchangeId } : {}),
    ...(withheldPersonaHeaders ? { withheldPersonaHeaders: [...withheldPersonaHeaders] } : {}),
  }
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
    const exchangeId = recordedExchangeIds.get(hop)
    hops.push(documentHopOf(url, hop.status, exchangeId, hop.withheldPersonaHeaders))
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
    hops: load.hops.map(h =>
      documentHopOf(scrub(h.url), h.status, h.exchangeId, h.withheldPersonaHeaders),
    ),
  }
}

/**
 * One document a window of a live page loaded: its wire chain (server redirects included, immutable). A route page
 * script moved it to (`history.pushState`) is no load and never appears here.
 */
export interface DocumentNavigationFact {
  readonly wire: RuntimeBrowserDocumentLoad
  /** Host clock when the final hop's response landed, before Chromium was fulfilled with it. */
  readonly respondedAtMs: number
}

/** One brokered root-document response, noted before Chromium is fulfilled with it. */
export interface RootDocumentResponse {
  readonly url: string
  readonly status: number
  /** The run recorder's exchange id; `null` = no run recorder (the hop then carries no id, never a fabricated one). */
  readonly exchangeRef: string | null
  /** The RAW 3xx target Chromium was handed to follow; `null` = the chain ends here. */
  readonly redirect: URL | null
  /** `BrokerExchangeResult.withheldPersonaHeaders` of the exchange; absent = none were left out. */
  readonly withheldPersonaHeaders?: readonly string[] | undefined
  readonly respondedAtMs: number
}

/** A brokered root-document response Chromium commits as a new document (never a 3xx hop or a 204 / 205). */
export function commitsDocument(status: number): boolean {
  return !(status >= 300 && status < 400) && status !== 204 && status !== 205
}

/** The raw 3xx target Chromium was handed for a top-level document exchange (`null` = none, or not such an exchange). */
export function followedRedirectOf(exchange: BrokerExchangeResult): URL | null {
  return topLevelNavigations.get(exchange)?.redirect ?? null
}

interface LoggedDocument {
  readonly fact: DocumentNavigationFact
  /**
   * The raw URL (no fragment) Chromium commits for it: the host-side join key against its commit events. A document that
   * ended in a followed redirect commits at the redirect target.
   */
  readonly commitsAt: string | null
  /** The last hop is a redirect Chromium was handed: a brokered response at `commitsAt` extends this chain. */
  readonly redirecting: boolean
}

/**
 * The ordered documents of one window of a live page lease. Wire loads come from the WireTap alone. Each redirect hop the
 * WireTap brokers extends its chain; were one followed past the WireTap, the load would end on its 3xx hop: a document
 * behind an unbrokered hop is never claimed as witnessed.
 */
export class DocumentNavigationLog {
  readonly #scrub: (text: string) => string
  readonly #documents: LoggedDocument[] = []

  constructor(scrub: (text: string) => string) {
    this.#scrub = scrub
  }

  /** Append one root-document response; one at the target of the redirect just handed out extends that chain. */
  noteResponse(response: RootDocumentResponse): void {
    const { url, status, exchangeRef, redirect, withheldPersonaHeaders, respondedAtMs } = response
    const href = wireHref(url)
    const extended = this.redirectsTo(href)
    const prior = extended ? (this.#documents.at(-1)?.fact.wire.hops ?? []) : []
    if (extended) this.#documents.pop()
    if (redirect === null && !commitsDocument(status)) return
    const hop = Object.freeze(
      documentHopOf(this.#scrub(url), status, exchangeRef, withheldPersonaHeaders),
    )
    const hops = Object.freeze([...prior, hop])
    const wire = Object.freeze({ url: (hops[0] ?? hop).url, finalUrl: hop.url, status, hops })
    this.#documents.push({
      fact: Object.freeze({ wire, respondedAtMs }),
      commitsAt: redirect === null ? href : wireHref(redirect.href),
      redirecting: redirect !== null,
    })
  }

  /** The last response handed Chromium a redirect to `href`, still unanswered. */
  redirectsTo(href: string | null): boolean {
    const last = this.#documents.at(-1)
    return href !== null && last?.redirecting === true && last.commitsAt === href
  }

  /** The last document answered here is the one Chromium commits at `href`. */
  endsAt(href: string | null): boolean {
    const last = this.#documents.at(-1)
    return href !== null && last?.redirecting === false && last.commitsAt === href
  }

  /** Every document so far, in wire order. */
  facts(): readonly DocumentNavigationFact[] {
    return Object.freeze(this.#documents.map(d => d.fact))
  }
}

/**
 * Whether `request` loads a document into a window other than the root page: its frame is another page's main frame, or
 * Playwright has no frame for it yet (a popup's very first navigation). An iframe has a parent frame and never matches.
 */
export function isPopupDocumentRequest(request: PopupNavigationFacts): boolean {
  if (request.resourceType() !== 'document' || !request.isNavigationRequest()) return false
  const frame = frameOrNull(request)
  if (frame === FRAMELESS) return true
  return !rootDocumentFrames.has(frame) && request.frame().parentFrame() === null
}

/** Structural Playwright `Request` members a popup's navigation is read from. */
export interface PopupNavigationFacts extends NavigationRequestFacts {
  frame(): { parentFrame(): object | null }
}

/**
 * Brokered popup documents no window committed yet. Chromium names no frame for a popup's first request, so a response
 * joins its window when that window commits its URL. Two unclaimed documents of one URL are ambiguous: neither is ever
 * claimed (fail closed).
 */
export class PopupDocumentPool {
  readonly #chains: DocumentNavigationLog[] = []
  readonly #scrub: (text: string) => string

  constructor(scrub: (text: string) => string) {
    this.#scrub = scrub
  }

  noteResponse(response: RootDocumentResponse): void {
    const href = wireHref(response.url)
    const redirecting = this.#chains.filter(c => c.redirectsTo(href))
    const [only] = redirecting
    if (only !== undefined && redirecting.length === 1) return only.noteResponse(response)
    const chain = new DocumentNavigationLog(this.#scrub)
    chain.noteResponse(response)
    this.#chains.push(chain)
  }

  /** The documents a window that just committed `url` loaded; empty when none, or more than one, answers it. */
  claim(url: string): readonly DocumentNavigationFact[] {
    const href = wireHref(url)
    const at = this.#chains.filter(c => c.endsAt(href))
    const [only] = at
    if (only === undefined || at.length !== 1) return []
    this.#chains.splice(this.#chains.indexOf(only), 1)
    return only.facts()
  }
}

/**
 * Strictly filter bundle cookies to those applicable to `targetOrigin` (H9):
 * - Host-only cookies (no leading `.`) require exact hostname match.
 * - Domain cookies (leading `.`) require domain or subdomain match (never IP suffix matches).
 * - `Secure` cookies are never hydrated onto untrustworthy origins (plain `http:` off loopback).
 */
export function filterCookiesForOrigin(
  cookies: readonly CustodyCookie[],
  targetOrigin: string,
): CustodyCookie[] {
  let parsed: URL
  try {
    parsed = new URL(targetOrigin)
  } catch {
    return []
  }
  const trustworthy = isTrustworthyCookieOrigin(parsed)
  return cookies.filter(
    cookie =>
      cookie.name !== '' &&
      !(cookie.secure && !trustworthy) &&
      recordedCookieAdmitsHost(recordedDomainOf(cookie), parsed.hostname),
  )
}

/**
 * `cookie` as Playwright's `addCookies` / `storageState` takes it on `origin`; `null` once it expired. `SameSite=None`
 * without `Secure` is repaired, since Chromium otherwise rejects the WHOLE batch: marked `Secure` on a trustworthy
 * origin (`https:` / loopback), downgraded to `Lax` elsewhere. A CHIPS partition is left out: Mode 2 seeding alone
 * places it (`crossSiteSeedCookies`).
 */
export function pageCookieOf(
  cookie: CustodyCookie,
  origin: CanonicalOrigin,
  nowMs = Date.now(),
): PlaywrightStorageCookie | null {
  if (cookie.lifetime.kind === 'until' && cookie.lifetime.at <= nowMs) return null
  const {
    partitioned: _p,
    partitionKey: _k,
    issuedSameSite: _i,
    ...seed
  } = playwrightCookieOf(cookie)
  if (seed.sameSite !== 'None' || seed.secure) return seed
  const url = URL.parse(origin)
  return url !== null && isTrustworthyCookieOrigin(url)
    ? { ...seed, secure: true }
    : { ...seed, sameSite: 'Lax' }
}

/** The client-readable state of one persona a Mode 1 context opens with. */
export interface ClientReadableSeed {
  readonly storageState: PlaywrightStorageState
  /** Seeds `sessionStorage`, which `storageState` cannot carry; `null` when the session holds none. */
  readonly initScript: string | null
}

/** Nothing to seed: an anonymous page, or a persona whose session a page cannot read. */
export const EMPTY_SEED: ClientReadableSeed = {
  storageState: { cookies: [], origins: [] },
  initScript: null,
}

/**
 * Project a persona's live session to the state its own pages could read, on its allowlisted origins the visit may
 * reach. The broker jar wins over the session's own cookies: a live jar cookie replaces one, a cleared slot drops it.
 */
export function projectClientReadableState(input: {
  readonly persona: Pick<ResolvedPersona, 'session' | 'originAllowlist' | 'headerName'> | undefined
  readonly jarDeltaOf: (origin: string) => JarRotationDelta
  readonly canRead: (origin: string) => boolean
}): ClientReadableSeed {
  const { persona } = input
  if (persona === undefined) return EMPTY_SEED
  const cookies = new Map<string, PlaywrightStorageCookie>()
  const slotOf = (slot: ClearedCookieSlot) => JSON.stringify([slot.name, slot.domain, slot.path])
  const admit = (cookie: CustodyCookie, origin: CanonicalOrigin) => {
    const seed = pageCookieOf(cookie, origin)
    if (seed) cookies.set(slotOf(seed), seed)
  }
  const origins: PlaywrightStorageState['origins'] = []
  const sessionStorage = new Map<string, Readonly<Record<string, string>>>()
  for (const entry of persona.originAllowlist) {
    const origin = canonicalOrigin(entry)
    if (origin === null || !input.canRead(origin)) continue
    const url = new URL(origin)
    const own = new Set<string>()
    for (const record of persona.session?.bundle?.cookies ?? []) {
      // The page has one jar without partitions: the first of a plain and a CHIPS cookie, the one the HTTP replay sends.
      if (record.httpOnly || !cookieAppliesToOrigin(record, url) || own.has(slotOf(record)))
        continue
      own.add(slotOf(record))
      admit(custodyCookieOfRecord(record), origin)
    }
    const { cleared, live } = input.jarDeltaOf(origin)
    for (const slot of cleared) cookies.delete(slotOf(slot))
    for (const cookie of live) admit(cookie, origin)
    const storage = frameForSessionOrigin(persona.session, [origin], origin, persona.headerName)
    const { localStorage, indexedDB, sessionStorage: tab } = storage?.storage ?? {}
    if (tab) sessionStorage.set(origin, tab)
    if (!localStorage && !indexedDB) continue
    origins.push({
      origin,
      localStorage: Object.entries(localStorage ?? {}).map(([name, value]) => ({ name, value })),
      ...(indexedDB ? { indexedDB } : {}),
    })
  }
  return {
    storageState: { cookies: [...cookies.values()], origins },
    initScript: sessionStorageInitScript(sessionStorage),
  }
}

/** The seed of one scoped page: its persona's client-readable state, or nothing for a credential-less page. */
export function pageSeedOf(
  broker: Pick<RequestBroker, 'jarRotationDeltaForBrowser'>,
  grant: Grant,
  page: {
    readonly persona: string | undefined
    readonly scope: Omit<WireTapBrokerScope, 'csrfBind' | 'traceId'>
    readonly requestGuard: BrowserRequestGuard
  },
): ClientReadableSeed {
  const { persona, scope, requestGuard } = page
  // The wire tap's own rule: a host control hop outside a phase fork carries no page-set credential.
  const isControl = scope.sessionGroupRole === 'control' && scope.forkFromRound === undefined
  if (persona === undefined || isControl) return EMPTY_SEED
  return projectClientReadableState({
    persona: grant.personas?.get(persona),
    // A guarded visit binds no broker jar (`brokerScopeOf`), so its page never observes one either.
    jarDeltaOf: origin =>
      requestGuard.kind === 'guarded'
        ? { cleared: [], live: [] }
        : broker.jarRotationDeltaForBrowser({ persona, ...scope }, origin, grant),
    canRead: origin => grant.canRead(origin),
  })
}

/** Hardened BrowserContext options shared by every scoped context (pooled and isolated). */
export function scopedContextOptions(
  proxy: EgressLoopbackProxy['proxyConfig'],
  userAgent: string,
): HardenedBrowserContextOptions {
  return {
    ignoreHTTPSErrors: false,
    javaScriptEnabled: true,
    bypassCSP: false,
    serviceWorkers: 'block' as const,
    proxy,
    userAgent,
  }
}

/** Context options with the script's viewport and locale; one it did not set keeps Chromium's default. */
export const emulatedContextOptions = (
  options: HardenedBrowserContextOptions,
  { viewport, locale }: LivePageEmulation,
): HardenedBrowserContextOptions => ({
  ...options,
  ...(viewport === null ? {} : { viewport }),
  ...(locale === null ? {} : { locale }),
})

/** Context options that open the context on `seed`. */
export const seededContextOptions = (
  options: HardenedBrowserContextOptions,
  { storageState }: ClientReadableSeed,
): HardenedBrowserContextOptions =>
  storageState.cookies.length + storageState.origins.length > 0
    ? { ...options, storageState }
    : options

/** Context cookie writers of a Playwright context. */
export interface CookieMirrorContext {
  addCookies?(cookies: BrowserSeedCookie[]): Promise<void>
  clearCookies?(filter?: { name: string; domain: string; path: string }): Promise<void>
}

/** The jar cookies' values as redaction entries. */
export const jarMirrorSecrets = ({ live }: JarRotationDelta): NamedSecret[] =>
  live
    .filter(({ value }) => value.length >= 6)
    .map(({ name, value }) => ({ value, placeholder: `[redacted:cookie:${name}]` }))

/**
 * Bring an open context in line with the broker jar: the slots the server cleared go by exact name, domain and path (a
 * sibling path or subdomain keeps its own), then the live page-readable cookies are set.
 */
export async function mirrorJarDelta(
  context: CookieMirrorContext,
  { cleared, live }: JarRotationDelta,
  origin: CanonicalOrigin,
): Promise<void> {
  for (const { name, domain, path } of cleared) await context.clearCookies?.({ name, domain, path })
  const seeds = live.flatMap(cookie => pageCookieOf(cookie, origin) ?? [])
  if (seeds.length > 0) await context.addCookies?.(seeds)
}
