/**
 * Mode 2 cross-site wire recorder (`layer: boundary`): host-side Chrome DevTools Protocol records of what Chromium
 * itself put on the wire for one cross-site page, sealed for the browser-stack kernel oracles (never a page script's
 * claim, never a Playwright route).
 *
 * - Request: method + URL (`Network.requestWillBeSent`), EVERY raw header line Chromium sent
 *   (`Network.requestWillBeSentExtraInfo.headers`, multi-value lines split, wire order kept), the attached cookies
 *   Chromium itself associated with no blocked reason, and the request entity (`postData` + its `Content-Type`).
 * - Response: status + every raw header line (`Network.responseReceivedExtraInfo`) + the entity Chromium delivered
 *   (`Network.getResponseBody` after `loadingFinished`); a redirect hop's entity (never handed to any reader), an
 *   unreadable or over-ceiling body is `truncated`, never a guessed empty text.
 * - Resource type: Chromium's own `Network.requestWillBeSent.type` (lower-cased), so a reader can tell a passive static
 *   sub-resource from an operation-bearing request without guessing from the URL.
 * - Initiator: the origin of the document COMMITTED in the issuing frame when the request was sent (`Page.frameNavigated`
 *   / `Page.getFrameTree`): CDP reports no initiator origin for a navigation, the frame's committed document is it.
 * - Host span: host clock (`performance`, sub-ms) at `requestWillBeSent` receipt and at `loadingFinished` receipt.
 * - WebSockets: their `Network.webSocket*` events go to the page's WS recorder (`cross-site-ws-recorder.ts`), never
 *   into an HTTP exchange record (a socket emits no ExtraInfo and no `loadingFinished`).
 *
 * Custody: cookie values never leave this module (each becomes `HMAC-SHA256(sessionKey, value)`; the `Cookie` /
 * `Set-Cookie` lines keep names, values replaced by their HMACs). The proxy hop's own `Proxy-*` lines
 * (`Proxy-Authorization`, `Proxy-Connection`) never reach the target and are not recorded. Each redirect hop (CDP reuses its `requestId`)
 * becomes its own record, its response read off `redirectResponse`. An unfinished, failed, over-ceiling, duplicated or
 * ExtraInfo-less request is never sealed.
 */
import { createHmac } from 'node:crypto'
import type { PlaywrightBrowserContext, PlaywrightLivePage } from './launch.ts'
import type { ObservedWsHandshake } from '../egress/ws-handshake-wire-observer.ts'
import { CROSS_SITE_CDP_MAX_RECORDS } from './cross-site-cdp-witness.ts'
import { createCrossSiteWsRecorder, type CrossSiteWsRecord } from './cross-site-ws-recorder.ts'

/** One raw header line as Chromium put it on the wire (credential values replaced by their HMACs). */
export interface CrossSiteHeaderLine {
  readonly name: string
  readonly value: string
}

export type CrossSiteRecordedHeaders =
  | { readonly kind: 'lossless'; readonly lines: readonly CrossSiteHeaderLine[] }
  | { readonly kind: 'truncated' }

export type CrossSiteRecordedBody =
  | { readonly kind: 'lossless'; readonly mediaType: string; readonly text: string }
  | { readonly kind: 'truncated' }

/** Host clock span (ms, `performance` time origin): sent (or begun), then done. */
export interface CrossSiteHostSpan {
  readonly sent: number
  readonly done: number
}

export type CrossSiteAttachedCookies =
  | {
      readonly kind: 'lossless'
      readonly cookies: readonly { readonly name: string; readonly valueHmac: string }[]
    }
  | { readonly kind: 'truncated' }

/** One sealed CDP exchange (`sealed: false` = some fact is missing; it never proves anything). */
export interface CrossSiteWireExchange {
  readonly sealed: boolean
  readonly browserContextId: string
  /** CDP frame the request was issued for (`Network.requestWillBeSent.frameId`; an iframe navigation: the iframe). */
  readonly frameId: string | null
  readonly initiatorOrigin: string
  /** Chromium's resource type (`Network.requestWillBeSent.type`, lower-cased: `document`, `fetch`, `image`, ...; `''`). */
  readonly resourceType: string
  readonly method: string
  readonly url: string
  readonly requestHeaders: CrossSiteRecordedHeaders
  readonly requestEntity: CrossSiteRecordedBody
  readonly attachedCookies: CrossSiteAttachedCookies
  readonly status: number
  readonly responseHeaders: CrossSiteRecordedHeaders
  readonly responseEntity: CrossSiteRecordedBody
  readonly hostSpan: CrossSiteHostSpan
}

/** One recorded exchange plus whether CDP created it as a redirect follow-up of an earlier hop. */
export interface CrossSiteRecordedWireExchange {
  readonly exchange: CrossSiteWireExchange
  readonly redirectFollowUp: boolean
}

/**
 * The page's whole wire log: `overflow` once requests past the record ceiling were dropped (counted, never kept), so a
 * reader that counts unsealed records too can never mistake the kept prefix for every request the page issued.
 */
export type CrossSiteWireLog =
  | { readonly kind: 'lossless'; readonly exchanges: readonly CrossSiteRecordedWireExchange[] }
  | {
      readonly kind: 'overflow'
      readonly exchanges: readonly CrossSiteRecordedWireExchange[]
      readonly omitted: number
    }

/** Several pages' logs as one (any overflowed page overflows the whole). */
export function mergeCrossSiteWireLogs(logs: readonly CrossSiteWireLog[]): CrossSiteWireLog {
  const exchanges = logs.flatMap(l => l.exchanges)
  let omitted = 0
  for (const log of logs) if (log.kind === 'overflow') omitted += log.omitted
  return omitted > 0 ? { kind: 'overflow', exchanges, omitted } : { kind: 'lossless', exchanges }
}

export interface CrossSiteWireRecorder {
  /** Every CDP exchange recorded so far (in insertion order, sealed iff complete + lossless). */
  exchanges(): readonly CrossSiteRecordedWireExchange[]
  /** The same exchanges plus whether any request was dropped past the record ceiling. */
  wireLog(): CrossSiteWireLog
  /** Every WebSocket Chromium opened on this page (`cross-site-ws-recorder.ts`), in creation order. */
  webSockets(): readonly CrossSiteWsRecord[]
  /** The page is gone: settle every WebSocket still open on it. */
  teardown(): void
  /** Wait for every started navigation, in-flight wire request and WebSocket handshake on this page to settle. */
  drain(signal: AbortSignal): Promise<void>
}

type Json = Record<string, unknown>
const obj = (v: unknown): Json => (typeof v === 'object' && v !== null ? (v as Json) : {})
const str = (v: unknown): string | null => (typeof v === 'string' ? v : null)
const num = (v: unknown): number | null => (typeof v === 'number' ? v : null)
const list = (v: unknown): unknown[] => (Array.isArray(v) ? v : [])

/** The recording's cookie-value HMAC (recorder and custody share it, so equal values compare equal). */
export const crossSiteCookieHmac = (sessionKey: Buffer, value: string): string =>
  createHmac('sha256', sessionKey).update(value).digest('hex')

/** Host clock (ms): one monotonic axis shared with every host readback stamp of the same process. */
export const crossSiteHostNow = (): number => performance.timeOrigin + performance.now()

interface MutableRecord {
  url: string | null
  method: string | null
  frameId: string | null
  initiatorOrigin: string
  resourceType: string
  postData: string | null
  hasPostData: boolean
  requestContentType: string
  requestLines: CrossSiteHeaderLine[] | null
  attached: { name: string; valueHmac: string }[] | null
  status: number | null
  responseLines: CrossSiteHeaderLine[] | null
  responseEntity: CrossSiteRecordedBody | null
  sent: number | null
  responseAt: number | null
  done: number | null
  failed: boolean
  redirectFollowUp: boolean
}

const fresh = (redirectFollowUp = false): MutableRecord => ({
  url: null,
  method: null,
  frameId: null,
  initiatorOrigin: '',
  resourceType: '',
  postData: null,
  hasPostData: false,
  requestContentType: '',
  requestLines: null,
  attached: null,
  status: null,
  responseLines: null,
  responseEntity: null,
  sent: null,
  responseAt: null,
  done: null,
  failed: false,
  redirectFollowUp,
})

// kovo-cap: physical:CROSS_SITE_EXTRA_INFO_GRACE_MS — grace window for trailing CDP ExtraInfo after loadingFinished.
const CROSS_SITE_EXTRA_INFO_GRACE_MS = 250
// kovo-cap: physical:CROSS_SITE_WIRE_RESPONSE_BODY — per-exchange response entity retained (over-ceiling = truncated).
const CROSS_SITE_WIRE_RESPONSE_MAX_BYTES = 256 * 1024

const WS_EVENTS = [
  'Network.webSocketCreated',
  'Network.webSocketWillSendHandshakeRequest',
  'Network.webSocketHandshakeResponseReceived',
  'Network.webSocketFrameSent',
  'Network.webSocketFrameReceived',
  'Network.webSocketFrameError',
  'Network.webSocketClosed',
] as const

const originOf = (url: string): string => (URL.canParse(url) ? new URL(url).origin : '')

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

/** Every header line of a CDP `Headers` object (multi-value lines split), credential values HMAC'd. */
function headerLines(raw: unknown, hmac: (v: string) => string): CrossSiteHeaderLine[] {
  const out: CrossSiteHeaderLine[] = []
  for (const [name, value] of Object.entries(obj(raw))) {
    const lower = name.toLowerCase()
    // RFC 9110 `Proxy-*` fields ride only the hop to the loopback proxy, never the target's wire.
    if (lower.startsWith('proxy-') || typeof value !== 'string') continue
    for (const line of value.split('\n')) {
      const credential = lower === 'cookie' || lower === 'set-cookie'
      out.push({
        name,
        value: credential ? hmacCookiePairs(line, hmac, lower === 'set-cookie') : line,
      })
    }
  }
  return out
}

function sealedOf(
  r: MutableRecord,
  browserContextId: string,
  overflowed: boolean,
): CrossSiteWireExchange {
  const doneAt = r.done ?? r.responseAt
  const complete =
    !overflowed &&
    !r.failed &&
    r.url !== null &&
    r.method !== null &&
    r.requestLines !== null &&
    r.attached !== null &&
    r.status !== null &&
    r.responseLines !== null &&
    r.sent !== null &&
    doneAt !== null
  const entity: CrossSiteRecordedBody =
    r.hasPostData && r.postData === null
      ? { kind: 'truncated' }
      : { kind: 'lossless', mediaType: r.requestContentType, text: r.postData ?? '' }
  return {
    sealed: complete,
    browserContextId,
    frameId: r.frameId,
    initiatorOrigin: r.initiatorOrigin,
    resourceType: r.resourceType,
    method: r.method ?? '',
    url: r.url ?? '',
    requestHeaders:
      r.requestLines === null ? { kind: 'truncated' } : { kind: 'lossless', lines: r.requestLines },
    requestEntity: entity,
    attachedCookies:
      r.attached === null ? { kind: 'truncated' } : { kind: 'lossless', cookies: r.attached },
    status: r.status ?? 0,
    responseHeaders:
      r.responseLines === null
        ? { kind: 'truncated' }
        : { kind: 'lossless', lines: r.responseLines },
    responseEntity: r.responseEntity ?? { kind: 'truncated' },
    hostSpan: { sent: r.sent ?? Number.NaN, done: doneAt ?? Number.NaN },
  }
}

/**
 * Attach the recorder to `page` (its own CDP session). Call after the canary document committed; the issuing frame's
 * committed origin is read from the frame tree at attach and kept current through `Page.frameNavigated`.
 */
export async function attachCrossSiteWireRecorder(
  context: PlaywrightBrowserContext,
  page: PlaywrightLivePage,
  browserContextId: string,
  sessionKey: Buffer,
  /** The session proxy's wire-attested WebSocket handshakes (cookies HMAC'd under the same `sessionKey`). */
  lookupWsHandshake: (secWebSocketKey: string) => ObservedWsHandshake | null,
): Promise<CrossSiteWireRecorder> {
  const hmac = (v: string) => crossSiteCookieHmac(sessionKey, v)
  const records = new Map<string, MutableRecord>()
  const committed = new Map<string, string>()
  const loadingFrames = new Set<string>()
  const bodyReads = new Set<Promise<void>>()
  const waiters = new Set<() => void>()
  let overflowed = false
  let omittedRequests = 0
  let mainFrameId: string | null = null
  const wake = () => {
    for (const w of [...waiters]) w()
  }
  const recordOf = (requestId: string, redirectFollowUp = false): MutableRecord | null => {
    const known = records.get(requestId)
    if (known) return known
    if (records.size >= CROSS_SITE_CDP_MAX_RECORDS) {
      overflowed = true
      return null
    }
    const r = fresh(redirectFollowUp)
    records.set(requestId, r)
    return r
  }
  // WebSockets never become HTTP exchange records: their handshake and frames are the WS recorder's custody.
  const ws = createCrossSiteWsRecorder({
    browserContextId,
    hmac,
    headerLines: raw => headerLines(raw, hmac),
    lookupWsHandshake,
    hostNow: crossSiteHostNow,
    initiatorOrigin: () => (mainFrameId === null ? '' : (committed.get(mainFrameId) ?? '')),
  })
  const cdp = await context.newCDPSession(page)
  const send = async (method: string, params?: Json): Promise<Json> =>
    obj(await Reflect.apply(cdp.send, cdp, [method, params]))
  const on = (event: string, listener: (p: Json) => void): void => {
    Reflect.apply(cdp.on, cdp, [event, (payload: unknown) => listener(obj(payload))])
  }
  for (const event of WS_EVENTS)
    on(event, p => {
      ws.ingest(event, p)
      wake()
    })
  on('Page.frameStartedLoading', p => {
    const id = str(p.frameId)
    if (id !== null && (mainFrameId === null || id === mainFrameId)) loadingFrames.add(id)
  })
  on('Page.frameStoppedLoading', p => {
    const id = str(p.frameId)
    if (id !== null) loadingFrames.delete(id)
    wake()
  })
  on('Page.frameDetached', p => {
    const id = str(p.frameId)
    if (id !== null) loadingFrames.delete(id)
    wake()
  })
  on('Page.frameNavigated', p => {
    const frame = obj(p.frame)
    const id = str(frame.id)
    const url = str(frame.url)
    if (id !== null && url !== null) committed.set(id, originOf(url))
  })
  on('Network.requestWillBeSent', p => {
    const id = str(p.requestId)
    if (id === null || ws.isWebSocket(id) || str(p.type) === 'WebSocket') return
    const hop = obj(p.redirectResponse)
    const prior = records.get(id)
    const isRedirect = p.redirectResponse !== undefined && prior !== undefined
    if (isRedirect) {
      // The finished hop keeps its own record; keep raw ExtraInfo headers (incl. Set-Cookie) when already seen.
      prior.status ??= num(hop.status)
      prior.responseLines ??= headerLines(hop.headers, hmac)
      prior.done = crossSiteHostNow()
      records.delete(id)
      records.set(`${id}#${records.size}`, prior)
    }
    const r = recordOf(id, isRedirect)
    if (r === null) return void (omittedRequests += 1)
    const request = obj(p.request)
    const headers = obj(request.headers)
    const contentType = Object.entries(headers).find(([k]) => k.toLowerCase() === 'content-type')
    r.url = str(request.url)
    r.method = str(request.method)
    r.frameId = str(p.frameId)
    r.initiatorOrigin = (r.frameId !== null ? committed.get(r.frameId) : undefined) ?? ''
    r.resourceType = (str(p.type) ?? '').toLowerCase()
    r.postData = str(request.postData)
    r.hasPostData = request.hasPostData === true
    r.requestContentType = typeof contentType?.[1] === 'string' ? contentType[1] : ''
    r.sent ??= crossSiteHostNow()
    wake()
  })
  on('Network.requestWillBeSentExtraInfo', p => {
    const id = str(p.requestId)
    const r = id === null || ws.isWebSocket(id) ? null : recordOf(id)
    if (r === null) return
    r.requestLines = headerLines(p.headers, hmac)
    r.attached = list(p.associatedCookies).flatMap(raw => {
      const a = obj(raw)
      const cookie = obj(a.cookie)
      const name = str(cookie.name)
      const value = str(cookie.value)
      return name !== null && value !== null && list(a.blockedReasons).length === 0
        ? [{ name, valueHmac: hmac(value) }]
        : []
    })
    wake()
  })
  on('Network.responseReceivedExtraInfo', p => {
    const id = str(p.requestId)
    const r = id === null || ws.isWebSocket(id) ? null : recordOf(id)
    if (r === null) return
    r.status = num(p.statusCode)
    r.responseLines = headerLines(p.headers, hmac)
    r.responseAt ??= crossSiteHostNow()
    wake()
  })
  on('Network.loadingFinished', p => {
    const requestId = str(p.requestId)
    const r = requestId === null ? undefined : records.get(requestId)
    if (r === undefined || requestId === null) return wake()
    r.done = crossSiteHostNow()
    const read: Promise<void> = readResponseEntity(requestId, r).finally(() => {
      bodyReads.delete(read)
      wake()
    })
    bodyReads.add(read)
    wake()
  })
  on('Network.loadingFailed', p => {
    const r = records.get(str(p.requestId) ?? '')
    if (r) Object.assign(r, { failed: true, done: crossSiteHostNow() })
    wake()
  })
  const contentTypeOf = (r: MutableRecord): string =>
    r.responseLines?.find(l => l.name.toLowerCase() === 'content-type')?.value ?? ''
  /** The delivered entity off `Network.getResponseBody`; an unreadable or over-ceiling body stays `truncated`. */
  const readResponseEntity = async (requestId: string, r: MutableRecord): Promise<void> => {
    try {
      const res = await send('Network.getResponseBody', { requestId })
      const raw = str(res.body)
      if (raw === null) return void (r.responseEntity = { kind: 'truncated' })
      const bytes = Buffer.from(raw, res.base64Encoded === true ? 'base64' : 'utf8')
      r.responseEntity =
        bytes.byteLength > CROSS_SITE_WIRE_RESPONSE_MAX_BYTES
          ? { kind: 'truncated' }
          : { kind: 'lossless', mediaType: contentTypeOf(r), text: bytes.toString('utf8') }
    } catch (err) {
      // CDP keeps no body for some loads (e.g. a replaced navigation): the entity stays unread, never guessed.
      r.responseEntity = { kind: 'truncated' }
      process.emitWarning(`cross-site wire recorder: response body unread: ${String(err)}`, {
        code: 'KOVO_CROSS_SITE_RESPONSE_BODY_UNREAD',
      })
    }
  }
  await send('Network.enable')
  await send('Page.enable')
  const tree = obj((await send('Page.getFrameTree')).frameTree)
  const main = obj(tree.frame)
  const mainId = str(main.id)
  const mainUrl = str(main.url)
  mainFrameId = mainId
  if (mainId !== null && mainUrl !== null) committed.set(mainId, originOf(mainUrl))

  const isForeignFrame = (r: MutableRecord): boolean =>
    mainFrameId !== null && r.frameId !== null && r.frameId !== mainFrameId
  const allCompleted = (): boolean =>
    loadingFrames.size === 0 &&
    ws.pendingCount() === 0 &&
    bodyReads.size === 0 &&
    [...records.values()].every(r => isForeignFrame(r) || r.done !== null || r.responseAt !== null)
  const allSealed = (): boolean =>
    loadingFrames.size === 0 &&
    ws.pendingCount() === 0 &&
    bodyReads.size === 0 &&
    [...records.values()].every(
      r =>
        isForeignFrame(r) ||
        (r.done !== null && (r.failed || (r.requestLines !== null && r.responseLines !== null))),
    )
  const drain = (signal: AbortSignal): Promise<void> =>
    new Promise<void>(resolve => {
      let graceTimer: ReturnType<typeof setTimeout> | null = null
      const finish = (): void => {
        if (graceTimer !== null) clearTimeout(graceTimer)
        graceTimer = null
        waiters.delete(check)
        signal.removeEventListener('abort', finish)
        resolve()
      }
      const check = (): void => {
        if (signal.aborted || allSealed()) return finish()
        if (allCompleted() && graceTimer === null) {
          // Every load finished; allow a short grace window for any trailing ExtraInfo, then settle.
          graceTimer = setTimeout(finish, CROSS_SITE_EXTRA_INFO_GRACE_MS)
        }
      }
      waiters.add(check)
      signal.addEventListener('abort', finish, { once: true })
      check()
    })
  const exchanges = (): readonly CrossSiteRecordedWireExchange[] =>
    [...records.values()].map(r => ({
      exchange: sealedOf(r, browserContextId, overflowed),
      redirectFollowUp: r.redirectFollowUp,
    }))
  const wireLog = (): CrossSiteWireLog =>
    omittedRequests > 0 || overflowed
      ? { kind: 'overflow', exchanges: exchanges(), omitted: Math.max(omittedRequests, 1) }
      : { kind: 'lossless', exchanges: exchanges() }
  return {
    exchanges,
    wireLog,
    webSockets: () => ws.webSockets(),
    teardown: () => ws.teardown(),
    drain,
  }
}
