/**
 * The wire ledger of one Mode 2 page (`layer: boundary`): reduces the CDP events of the page and its OOPIFs, as the
 * witness bus (`browser-witness-cdp.ts`) feeds them, into one sealed record per HTTP hop.
 *
 * - Hops: CDP reuses one `requestId` for a whole redirect chain, and an iframe navigation's id continues from the parent
 *   session into the OOPIF's, so the chain is keyed by `requestId` across sessions. `requestWillBeSent` /
 *   `responseReceived` (renderer) and the two `...ExtraInfo` events (network service: the raw header lines) come over
 *   different pipes, each in order. They are paired only once the chain's last hop was answered, failed or finished,
 *   first in first out, and only when the counts and every status agree. `redirectResponse.headers` omits `Set-Cookie`,
 *   so it never stands in for raw lines.
 * - ExtraInfo announcements: only responses announce theirs (`redirectHasExtraInfo` / `hasExtraInfo`). Chromium reports
 *   `false` for some fetches that did reach the network, so a hop whose request ExtraInfo arrived expects one too.
 * - Failed loads: `Network.loadingFailed` says what the page got, not what the target did (a fetch CORS keeps the page
 *   from reading was still sent and answered). A hop with both raw header records seals, marked `loadFailed`, with its
 *   body unread; one blocked before dispatch, or never answered, lacks a record and stays unsealed.
 * - Retention: bounded by bytes (`witness-retention.ts`), never by a request count. Once a record or body does not fit, the
 *   ledger has overflowed: later requests are dropped and counted, and no hop seals.
 *
 * Custody: cookie values are HMAC'd at receipt (`Cookie` / `Set-Cookie` lines keep names and attributes). The proxy
 * hop's own `Proxy-*` lines never reach the target and are not recorded. A lab page's policy, which the proxy shortened for
 * Chromium, is recorded as the target sent it (`cross-site-sent-policy.ts`).
 *
 * Malformed ExtraInfo: a header record or cookie list CDP did not report whole seals its own plane `truncated`, never as
 * a shorter lossless one.
 */
import { createHmac } from 'node:crypto'
import type {
  CrossSiteAttachedCookies,
  CrossSiteHeaderLine,
  CrossSiteRecordedBody,
  CrossSiteRecordedHeaders,
  CrossSiteWireExchange,
} from '../../core/ports/browser-witness.ts'
import { responseHeadersAsSent } from './cross-site-sent-policy.ts'
import { WitnessRetention } from './witness-retention.ts'

// kovo-cap: physical:CROSS_SITE_WIRE_RESPONSE_BODY — per-exchange response entity retained (over-ceiling = truncated).
const CROSS_SITE_WIRE_RESPONSE_MAX_BYTES = 256 * 1024

export type CdpJson = Record<string, unknown>
export type CdpSend = (method: string, params?: CdpJson) => Promise<CdpJson>
export const cdpObj = (v: unknown): CdpJson =>
  typeof v === 'object' && v !== null ? (v as CdpJson) : {}
export const cdpStr = (v: unknown): string | null => (typeof v === 'string' ? v : null)
export const cdpNum = (v: unknown): number | null => (typeof v === 'number' ? v : null)
export const cdpList = (v: unknown): unknown[] => (Array.isArray(v) ? v : [])

/** The recording's cookie-value HMAC (recorder and custody share it, so equal values compare equal). */
export const crossSiteCookieHmac = (sessionKey: Buffer, value: string): string =>
  createHmac('sha256', sessionKey).update(value).digest('hex')

/** Host clock (ms): one monotonic axis shared with every host readback stamp of the same process. */
export const crossSiteHostNow = (): number => performance.timeOrigin + performance.now()

export type CdpWitnessTarget = 'page' | 'oopif'

/**
 * Whether a target can have run a script: `paused` waits for the host to resume it, `never_ran` was detached while still
 * paused, and `running` is every other target (resumed, or started by Chromium on its own).
 */
export type CdpTargetRun = 'paused' | 'running' | 'never_ran'

/** One witnessed target's CDP session: the page itself, or one auto-attached OOPIF. */
export interface CdpWitnessSession {
  readonly target: CdpWitnessTarget
  /** Unique per session of the bus (`page`, or `oopif:<sessionId>`). */
  readonly key: string
  readonly targetId: string
  readonly url: string
  /** The target's main frame id (`Page.getFrameTree`; the owning iframe element's frame for an OOPIF). */
  readonly frameId: string | null
  /** Live: read it when it is needed, never before an `await`. */
  readonly run: CdpTargetRun
  readonly send: CdpSend
  on(event: string, listener: (params: unknown) => void): void
}

/**
 * Why Chromium gave a page no whole load, in its own words (`Network.loadingFailed`): it refused the page by CORS, blocked
 * the load by another rule of its own, or names a load error, which alone does not say whether the target answered.
 */
export type CdpLoadFailure =
  | { readonly kind: 'cors_refused'; readonly corsError: string }
  | { readonly kind: 'browser_blocked'; readonly blockedReason: string }
  | { readonly kind: 'load_error'; readonly errorText: string }

/** How the load of a whole redirect chain ended, as far as Chromium reported it. */
type CdpChainEnd =
  | { readonly kind: 'open' }
  | { readonly kind: 'finished' }
  | { readonly kind: 'failed'; readonly failure: CdpLoadFailure }

/** How one hop's load ended: as its chain's, or with the redirect that led to the next hop. */
export type CdpLoadEnd = CdpChainEnd | { readonly kind: 'redirected' }

function loadFailureOf(p: CdpJson): CdpLoadFailure {
  const corsError = cdpStr(cdpObj(p.corsErrorStatus).corsError)
  if (corsError !== null) return { kind: 'cors_refused', corsError }
  const blockedReason = cdpStr(p.blockedReason)
  if (blockedReason !== null) return { kind: 'browser_blocked', blockedReason }
  return { kind: 'load_error', errorText: cdpStr(p.errorText) ?? '' }
}

/** One hop as witnessed: its sealed exchange plus the cookie decisions Chromium reported for it. */
export interface CdpWitnessedHop {
  readonly requestId: string
  readonly target: CdpWitnessTarget
  readonly exchange: CrossSiteWireExchange
  readonly redirectFollowUp: boolean
  readonly load: CdpLoadEnd
  readonly blockedCookies: readonly { readonly name: string; readonly reasons: readonly string[] }[]
}

/** `name=<hmac>; ...` for a `Cookie` value (`Set-Cookie`: the first pair only, attributes kept). */
function hmacCookiePairs(value: string, hmac: (v: string) => string, setCookie: boolean): string {
  const [head = '', ...attributes] = setCookie ? value.split(';') : [value]
  const pairs = (setCookie ? [head] : head.split(';')).map(piece => {
    const raw = piece.trim()
    const eq = raw.indexOf('=')
    if (eq < 0) return raw
    const val = raw.slice(eq + 1)
    return val === '' ? raw : `${raw.slice(0, eq)}=${hmac(val)}`
  })
  return [pairs.join('; '), ...attributes.map(a => a.trim())].join('; ')
}

/**
 * Every header line of a CDP `Headers` object (multi-value lines split), credential values HMAC'd. `truncated`: `raw` is
 * no such object, or a line of the target's wire has a non-string value.
 */
export function decodeCdpHeaderLines(
  raw: unknown,
  hmac: (v: string) => string,
): CrossSiteRecordedHeaders {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return { kind: 'truncated' }
  const lines: CrossSiteHeaderLine[] = []
  for (const [name, value] of Object.entries(raw)) {
    const lower = name.toLowerCase()
    // RFC 9110 `Proxy-*` fields ride only the hop to the loopback proxy, never the target's wire.
    if (lower.startsWith('proxy-')) continue
    if (typeof value !== 'string') return { kind: 'truncated' }
    const credential = lower === 'cookie' || lower === 'set-cookie'
    for (const line of value.split('\n'))
      lines.push({
        name,
        value: credential ? hmacCookiePairs(line, hmac, lower === 'set-cookie') : line,
      })
  }
  return { kind: 'lossless', lines }
}

type BlockedCookies = CdpWitnessedHop['blockedCookies']

/**
 * The cookies Chromium attached (`Network.AssociatedCookie` with no blocked reason), values HMAC'd. `truncated`: `raw` is
 * no list, or an entry lacks its name, value or `blockedReasons` list, so whether that cookie rode is unknown.
 */
function decodeAssociatedCookies(
  raw: unknown,
  hmac: (v: string) => string,
): CrossSiteAttachedCookies {
  if (!Array.isArray(raw)) return { kind: 'truncated' }
  const cookies: { name: string; valueHmac: string }[] = []
  for (const associated of raw.map(cdpObj)) {
    const cookie = cdpObj(associated.cookie)
    const [name, value, reasons] = [cookie.name, cookie.value, associated.blockedReasons]
    if (typeof name !== 'string' || typeof value !== 'string' || !Array.isArray(reasons))
      return { kind: 'truncated' }
    if (reasons.length === 0) cookies.push({ name, valueHmac: hmac(value) })
  }
  return { kind: 'lossless', cookies }
}

/** The cookies Chromium named a reason to withhold (diagnostic only: absence here proves nothing). */
function blockedCookiesOf(raw: unknown): BlockedCookies {
  return cdpList(raw).flatMap(entry => {
    const associated = cdpObj(entry)
    const name = cdpStr(cdpObj(associated.cookie).name)
    const reasons = cdpList(associated.blockedReasons).map(String)
    return name === null || reasons.length === 0 ? [] : [{ name, reasons }]
  })
}

const headerValue = (lines: readonly CrossSiteHeaderLine[], name: string): string =>
  lines.find(l => l.name.toLowerCase() === name)?.value ?? ''

interface RequestInfo {
  readonly headers: CrossSiteRecordedHeaders
  readonly attached: CrossSiteAttachedCookies
  readonly blocked: BlockedCookies
}

interface ResponseInfo {
  readonly headers: CrossSiteRecordedHeaders
  readonly status: number | null
}

interface Hop {
  readonly url: string | null
  readonly method: string | null
  readonly frameId: string | null
  readonly initiatorOrigin: string
  readonly resourceType: string
  readonly entity: CrossSiteRecordedBody
  readonly redirectFollowUp: boolean
  readonly sent: number
  /** The renderer's view of the response: its status and whether CDP announced a response ExtraInfo for it. */
  answer: {
    readonly status: number | null
    readonly announced: boolean
    /** Chromium's MIME type of the response (`''`: a redirect's, or unreported). */
    readonly mimeType: string
  } | null
  answeredAt: number | null
  done: number | null
  /** The delivered entity's text (`null`: a redirect hop's, a binary asset's, unread, unreadable or over-ceiling). */
  text: string | null
}

/** Every hop CDP reported under one `requestId`, and the ExtraInfo events of either kind in arrival order. */
interface Chain {
  readonly requestId: string
  target: CdpWitnessTarget
  sessionKey: string
  readonly hops: Hop[]
  readonly requestInfos: RequestInfo[]
  readonly responseInfos: ResponseInfo[]
  end: CdpChainEnd
  /** The id was issued twice without a redirect: which ExtraInfo belongs to which request is unknowable. */
  reissued: boolean
  /** The frame or session that issued it is gone: nothing more is waited for (late events still apply). */
  released: boolean
}

type HopInfo<T> =
  | { readonly kind: 'raw'; readonly info: T }
  | {
      readonly kind: 'unproven'
      readonly reason: 'pending' | 'not_announced' | 'count_mismatch' | 'status_mismatch'
    }

/**
 * Pair a chain's ExtraInfo events with its hops: every hop has one, or exactly the hops whose response announced one do
 * (a hop served from cache, or a last hop blocked before dispatch, has none). Any other count leaves the whole chain
 * unproven, because a missing or surplus event could belong to any hop.
 */
function pairInfos<T>(
  chain: Chain,
  infos: readonly T[],
  expected: number,
  agrees: (hop: Hop, info: T) => boolean,
): readonly HopInfo<T>[] {
  const { hops } = chain
  const unproven = (reason: 'pending' | 'count_mismatch' | 'status_mismatch') =>
    hops.map(() => ({ kind: 'unproven' as const, reason }))
  if (chain.reissued) return unproven('count_mismatch')
  const closed = chain.end.kind !== 'open' || (hops.at(-1)?.answer ?? null) !== null
  if (!closed || infos.length < expected) return unproven('pending')
  const carriers =
    infos.length === hops.length ? hops : hops.filter(h => h.answer?.announced === true)
  if (carriers.length !== infos.length) return unproven('count_mismatch')
  if (!carriers.every((hop, i) => agrees(hop, infos[i]!))) return unproven('status_mismatch')
  const infoOf = new Map(carriers.map((hop, i) => [hop, infos[i]!]))
  return hops.map(hop => {
    const info = infoOf.get(hop)
    return info === undefined
      ? { kind: 'unproven', reason: 'not_announced' }
      : { kind: 'raw', info }
  })
}

function pairChain(chain: Chain): {
  readonly requests: readonly HopInfo<RequestInfo>[]
  readonly responses: readonly HopInfo<ResponseInfo>[]
} {
  const announced = chain.hops.filter(h => h.answer?.announced === true).length
  const requests = pairInfos(chain, chain.requestInfos, announced, () => true)
  const answered = (hop: Hop) =>
    hop.answer !== null || (chain.end.kind === 'finished' && hop === chain.hops.at(-1))
  const expected = chain.hops.filter(
    (hop, i) => hop.answer?.announced === true || (requests[i]?.kind === 'raw' && answered(hop)),
  ).length
  const responses = pairInfos(chain, chain.responseInfos, expected, (hop, info) => {
    if (hop.answer === null || hop.answer.status === info.status) return true
    // A revalidated cache entry: the wire answered 304, the page reads the stored status.
    return info.status === 304 && hop.answer.status !== null
  })
  return { requests, responses }
}

/**
 * Answered, and its body may still arrive or never will: Chromium finishes a `fetch` only when the page reads its body
 * to the end, and an event stream or media element may stay open for good (CDP `Network.ResourceType`).
 */
function openEnded(chain: Chain): boolean {
  const last = chain.hops.at(-1)
  if (chain.end.kind !== 'open' || last === undefined || last.answer === null) return false
  const type = last.resourceType
  return type === 'fetch' || type === 'eventsource' || type === 'media'
}

/** What the ledger still waits for: a record (`wire`), or only the end of an XHR whose wire record is whole (`stream`). */
export type WirePending = 'wire' | 'stream'

/**
 * What is still expected for the chain (`null`: nothing more). Unlike an {@link openEnded} load, an XHR normally reports
 * its end, so an answered one is waited for; a streaming transport may hold it open for good.
 */
function chainPending(chain: Chain): WirePending | null {
  // Without a hop: ExtraInfo of a request issued before the witness attached, which CDP never reports.
  if (chain.released || chain.hops.length === 0) return null
  const last = chain.hops.at(-1)
  const streaming =
    chain.end.kind === 'open' && last?.resourceType === 'xhr' && (last.answer ?? null) !== null
  if (chain.end.kind === 'open' && !streaming && !openEnded(chain)) return 'wire'
  const { requests, responses } = pairChain(chain)
  if ([...requests, ...responses].some(p => p.kind === 'unproven' && p.reason === 'pending'))
    return 'wire'
  return streaming ? 'stream' : null
}

const isHttpUrl = (url: string | null): boolean =>
  url !== null && (url.startsWith('http://') || url.startsWith('https://'))

/** An image, font or media load (CDP `Network.ResourceType`) that was also answered with such bytes: no text to read. */
function binaryAsset({ resourceType, answer }: Hop): boolean {
  if (resourceType !== 'image' && resourceType !== 'font' && resourceType !== 'media') return false
  const mimeType = answer?.mimeType.toLowerCase() ?? ''
  const [type] = mimeType.split('/')
  // SVG is the one text format among them (RFC 7303 `+xml`).
  if (mimeType.endsWith('+xml')) return false
  return type === 'image' || type === 'font' || type === 'audio' || type === 'video'
}

/** The witnessed wire of one page and its OOPIFs (`onEvent` is the reducer; no CDP call but the body read). */
export class CdpWireLedger {
  private readonly chains = new Map<string, Chain>()
  private readonly issued: { readonly chain: Chain; readonly hop: Hop }[] = []
  /** Origin of the document committed in each frame. */
  private readonly committed = new Map<string, string>()
  private readonly loading = new Set<string>()
  private readonly bodyReads = new Set<Promise<void>>()
  private readonly retention = new WitnessRetention('cross-site wire ledger')
  /** Host time the first record or body past the retention ceiling was dropped. */
  private overflowedAt: number | null = null
  private omittedRequests = 0

  private readonly browserContextId: string
  private readonly hmac: (value: string) => string
  private readonly wake: () => void

  constructor(browserContextId: string, hmac: (value: string) => string, wake: () => void) {
    this.browserContextId = browserContextId
    this.hmac = hmac
    this.wake = wake
  }

  omitted(): number {
    return this.overflowedAt === null ? 0 : Math.max(this.omittedRequests, 1)
  }

  /** The requests dropped past the ceiling and when it was reached (`null`: it was not). */
  overflow(): { readonly omitted: number; readonly since: number } | null {
    return this.overflowedAt === null ? null : { omitted: this.omitted(), since: this.overflowedAt }
  }

  originOf(frameId: string | null): string {
    return (frameId === null ? undefined : this.committed.get(frameId)) ?? ''
  }

  /** Seed the committed documents of a `Page.getFrameTree` result; returns its main frame id. */
  seed(tree: CdpJson): string | null {
    this.commit(cdpObj(tree.frame))
    for (const child of cdpList(tree.childFrames)) this.seed(cdpObj(child))
    return cdpStr(cdpObj(tree.frame).id)
  }

  /** Everything still waited for (empty: settled). */
  pending(): readonly WirePending[] {
    const open = [...this.chains.values()].map(chainPending).filter(p => p !== null)
    return this.loading.size > 0 || this.bodyReads.size > 0 ? ['wire', ...open] : open
  }

  /** Whether an answered load's body may still be on its way. */
  bodiesOpen(): boolean {
    return [...this.chains.values()].some(c => !c.released && openEnded(c))
  }

  /** Whether a finished load's body is still being read. */
  readingBodies(): boolean {
    return this.bodyReads.size > 0
  }

  /** Whether a load whose body would be read may have ended without its end having arrived yet. */
  hasOpenChains(): boolean {
    // Past the ceiling no further body is read.
    if (this.overflowedAt !== null) return false
    return [...this.chains.values()].some(chain => {
      const last = chain.hops.at(-1)
      return (
        !chain.released && chain.end.kind === 'open' && last !== undefined && !binaryAsset(last)
      )
    })
  }

  /** The frame's load began in another session, and its end may have gone unreported. */
  loadUnobserved(frameId: string): void {
    this.loading.delete(frameId)
  }

  detached(session: CdpWitnessSession): void {
    // A document chain outlives the session: the frame it navigates reports its end from the next one.
    this.release(c => c.sessionKey === session.key && c.hops.at(-1)?.resourceType !== 'document')
  }

  onEvent(session: CdpWitnessSession, method: string, p: CdpJson): void {
    const id = cdpStr(p.requestId)
    const frameId = cdpStr(p.frameId)
    if (method === 'Network.requestWillBeSent' && id !== null) this.issue(session, id, p)
    else if (method === 'Network.requestWillBeSentExtraInfo' && id !== null)
      this.keepInfo(this.chainOf(session, id)?.requestInfos, this.requestInfoOf(p))
    else if (method === 'Network.responseReceivedExtraInfo' && id !== null) {
      this.keepInfo(this.chainOf(session, id)?.responseInfos, {
        status: cdpNum(p.statusCode),
        headers: responseHeadersAsSent(decodeCdpHeaderLines(p.headers, this.hmac)),
      })
    } else if (method === 'Network.responseReceived' && id !== null) {
      const hop = this.chains.get(id)?.hops.at(-1)
      if (hop === undefined) return
      const response = cdpObj(p.response)
      hop.answer = {
        status: cdpNum(response.status),
        announced: p.hasExtraInfo === true,
        mimeType: cdpStr(response.mimeType) ?? '',
      }
      hop.answeredAt ??= crossSiteHostNow()
    } else if (method === 'Network.loadingFinished' && id !== null) this.finish(session, id)
    else if (method === 'Network.loadingFailed' && id !== null) {
      const chain = this.chains.get(id)
      if (chain === undefined || chain.end.kind !== 'open') return
      chain.end = { kind: 'failed', failure: loadFailureOf(p) }
      const hop = chain.hops.at(-1)
      if (hop !== undefined) hop.done = crossSiteHostNow()
    } else if (method === 'Page.frameStartedLoading' && frameId !== null) this.loading.add(frameId)
    else if (method === 'Page.frameStoppedLoading' && frameId !== null) this.loading.delete(frameId)
    else if (method === 'Page.frameAttached' && frameId !== null) {
      // The initial empty document runs on its parent's origin, and Chromium never reports it as a navigation.
      if (!this.committed.has(frameId))
        this.committed.set(frameId, this.originOf(cdpStr(p.parentFrameId)))
    } else if (method === 'Page.frameDetached' && frameId !== null) {
      // `swap` on the page: the frame lives on as an OOPIF under the same id, and its new session ends its loads. A
      // frame swapped out of an OOPIF is never attached, so nothing would.
      if (p.reason === 'swap' && session.target === 'page') return
      this.loading.delete(frameId)
      this.release(c => c.hops.at(-1)?.frameId === frameId)
    } else if (method === 'Page.frameNavigated') {
      const frame = cdpObj(p.frame)
      const loader = cdpStr(frame.loaderId)
      this.commit(frame)
      // The replaced document's answered loads may never report an end; the new document's own request id is its loader.
      this.release(({ requestId, hops }) => {
        const last = hops.at(-1)
        if (last === undefined || last.answer === null || last.frameId !== frame.id) return false
        return last.resourceType !== 'document' || (loader !== null && requestId !== loader)
      })
    }
  }

  hops(): readonly CdpWitnessedHop[] {
    const sealed = new Map<Chain, ReturnType<typeof pairChain>>()
    const issued = this.issued.map(({ chain, hop }) => {
      const pairs = sealed.get(chain) ?? pairChain(chain)
      sealed.set(chain, pairs)
      const at = chain.hops.indexOf(hop)
      return this.witnessed(chain, hop, pairs.requests[at], pairs.responses[at])
    })
    const unissued = [...this.chains.values()]
      .filter(chain => chain.hops.length === 0)
      .map(chain => this.witnessed(chain, null, undefined, undefined))
    return [...issued.filter(h => h.exchange.url === '' || isHttpUrl(h.exchange.url)), ...unissued]
  }

  private commit(frame: CdpJson): void {
    const id = cdpStr(frame.id)
    // `securityOrigin` is the origin the document runs on (`about:blank` inherits; an opaque one does not parse).
    const origin = cdpStr(frame.securityOrigin) ?? cdpStr(frame.url)
    if (id !== null && origin !== null)
      this.committed.set(id, URL.canParse(origin) ? new URL(origin).origin : 'null')
  }

  private release(gone: (chain: Chain) => boolean): void {
    for (const chain of this.chains.values()) if (gone(chain)) chain.released = true
  }

  private requestInfoOf(p: CdpJson): RequestInfo {
    return {
      headers: decodeCdpHeaderLines(p.headers, this.hmac),
      attached: decodeAssociatedCookies(p.associatedCookies, this.hmac),
      blocked: blockedCookiesOf(p.associatedCookies),
    }
  }

  /** Hold `parts`, or overflow the ledger for good (nothing smaller is admitted later). */
  private admit(...parts: readonly string[]): boolean {
    if (this.overflowedAt === null && this.retention.admit(...parts)) return true
    this.overflowedAt ??= crossSiteHostNow()
    return false
  }

  /** A known chain's header record is kept even past the ceiling: its hop then still settles, though it never seals. */
  private keepInfo<T extends RequestInfo | ResponseInfo>(infos: T[] | undefined, info: T): void {
    if (infos === undefined) return
    if (info.headers.kind === 'lossless')
      this.admit(...info.headers.lines.flatMap(l => [l.name, l.value]))
    infos.push(info)
  }

  private chainOf(session: CdpWitnessSession, requestId: string): Chain | null {
    const known = this.chains.get(requestId)
    if (known !== undefined) return known
    if (!this.admit(requestId)) return null
    const chain: Chain = {
      requestId,
      target: session.target,
      sessionKey: session.key,
      hops: [],
      requestInfos: [],
      responseInfos: [],
      end: { kind: 'open' },
      reissued: false,
      released: false,
    }
    this.chains.set(requestId, chain)
    return chain
  }

  private issue(session: CdpWitnessSession, id: string, p: CdpJson): void {
    const request = cdpObj(p.request)
    const url = cdpStr(request.url)
    const redirected = p.redirectResponse !== undefined
    // `data:` / `blob:` loads never leave the browser: they are no part of any wire.
    if (cdpStr(p.type) === 'WebSocket' || (!redirected && !isHttpUrl(url))) return
    const postData = cdpStr(request.postData)
    const admitted = this.admit(url ?? '', postData ?? '')
    const chain = this.chainOf(session, id)
    if (chain === null) return void (this.omittedRequests += 1)
    const now = crossSiteHostNow()
    const prior = chain.hops.at(-1)
    if (prior !== undefined && redirected) {
      const status = cdpNum(cdpObj(p.redirectResponse).status)
      prior.answer = { status, announced: p.redirectHasExtraInfo === true, mimeType: '' }
      prior.answeredAt ??= now
      prior.done = now
    } else if (prior !== undefined || redirected) chain.reissued = true
    if (!admitted) return void (this.omittedRequests += 1)
    const frameId = cdpStr(p.frameId)
    const mediaType = Object.entries(cdpObj(request.headers)).find(
      ([name]) => name.toLowerCase() === 'content-type',
    )?.[1]
    const hop: Hop = {
      url,
      method: cdpStr(request.method),
      frameId,
      initiatorOrigin: this.originOf(frameId),
      resourceType: (cdpStr(p.type) ?? '').toLowerCase(),
      entity:
        request.hasPostData === true && postData === null
          ? { kind: 'truncated' }
          : { kind: 'lossless', mediaType: cdpStr(mediaType) ?? '', text: postData ?? '' },
      redirectFollowUp: redirected,
      sent: now,
      answer: null,
      answeredAt: null,
      done: null,
      text: null,
    }
    chain.target = session.target
    chain.sessionKey = session.key
    chain.hops.push(hop)
    this.issued.push({ chain, hop })
  }

  private finish(session: CdpWitnessSession, id: string): void {
    const chain = this.chains.get(id)
    // A failed navigation's error page reports its own `loadingFinished` under the same id.
    if (chain === undefined || chain.end.kind !== 'open') return
    chain.end = { kind: 'finished' }
    const hop = chain.hops.at(-1)
    if (hop === undefined) return
    hop.done = crossSiteHostNow()
    if (this.overflowedAt !== null || binaryAsset(hop)) return
    const read: Promise<void> = this.readBody(session, id, hop).finally(() => {
      this.bodyReads.delete(read)
      this.wake()
    })
    this.bodyReads.add(read)
  }

  /** The delivered entity, read from the session that finished the load; an unreadable one is never guessed. */
  private async readBody(session: CdpWitnessSession, requestId: string, hop: Hop): Promise<void> {
    try {
      const res = await session.send('Network.getResponseBody', { requestId })
      const raw = cdpStr(res.body)
      if (raw === null) return
      const bytes = Buffer.from(raw, res.base64Encoded === true ? 'base64' : 'utf8')
      if (bytes.byteLength > CROSS_SITE_WIRE_RESPONSE_MAX_BYTES) return
      const text = bytes.toString('utf8')
      if (this.admit(text)) hop.text = text
    } catch (err) {
      // CDP keeps no body for some loads (e.g. a replaced navigation): the entity stays unread.
      process.emitWarning(`cross-site wire witness: response body unread: ${String(err)}`, {
        code: 'KOVO_CROSS_SITE_RESPONSE_BODY_UNREAD',
      })
    }
  }

  private witnessed(
    chain: Chain,
    hop: Hop | null,
    request: HopInfo<RequestInfo> | undefined,
    response: HopInfo<ResponseInfo> | undefined,
  ): CdpWitnessedHop {
    const [sentInfo, gotInfo] = [
      request?.kind === 'raw' ? request.info : null,
      response?.kind === 'raw' ? response.info : null,
    ]
    const doneAt = hop?.done ?? hop?.answeredAt ?? null
    const complete =
      this.overflowedAt === null &&
      hop !== null &&
      hop.url !== null &&
      hop.method !== null &&
      sentInfo !== null &&
      gotInfo !== null &&
      gotInfo.status !== null &&
      doneAt !== null
    const load: CdpLoadEnd =
      hop === null || hop === chain.hops.at(-1) ? chain.end : { kind: 'redirected' }
    const text = hop?.text ?? null
    const requestHeaders: CrossSiteRecordedHeaders = sentInfo?.headers ?? { kind: 'truncated' }
    const responseHeaders: CrossSiteRecordedHeaders = gotInfo?.headers ?? { kind: 'truncated' }
    // A malformed record still proves the request was sent. Its entity is then not whole either, so a reader never takes
    // the hop for one refused before dispatch (whose two header planes are truncated because no record came at all).
    const sentUnread =
      (sentInfo !== null && requestHeaders.kind === 'truncated') ||
      (gotInfo !== null && gotInfo.status === null && responseHeaders.kind === 'truncated')
    return {
      requestId: chain.requestId,
      target: chain.target,
      redirectFollowUp: hop?.redirectFollowUp ?? false,
      load,
      blockedCookies: sentInfo?.blocked ?? [],
      exchange: {
        sealed: complete,
        loadFailed: hop !== null && load.kind === 'failed',
        browserContextId: this.browserContextId,
        frameId: hop?.frameId ?? null,
        initiatorOrigin: hop?.initiatorOrigin ?? '',
        resourceType: hop?.resourceType ?? '',
        method: hop?.method ?? '',
        url: hop?.url ?? '',
        requestHeaders,
        requestEntity: hop === null || sentUnread ? { kind: 'truncated' } : hop.entity,
        attachedCookies: sentInfo?.attached ?? { kind: 'truncated' },
        status: gotInfo?.status ?? hop?.answer?.status ?? 0,
        responseHeaders,
        responseEntity:
          text === null || responseHeaders.kind === 'truncated'
            ? { kind: 'truncated' }
            : {
                kind: 'lossless',
                mediaType: headerValue(responseHeaders.lines, 'content-type'),
                text,
              },
        hostSpan: { sent: hop?.sent ?? Number.NaN, done: doneAt ?? Number.NaN },
      },
    }
  }
}
