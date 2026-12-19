/**
 * Mode 2 cross-site wire recorder (`layer: boundary`): host-side Chrome DevTools Protocol records of what Chromium
 * itself put on the wire for one cross-site page, sealed for the browser-stack kernel oracles (never a page script's
 * claim, never a Playwright route).
 *
 * - Request: method + URL (`Network.requestWillBeSent`), EVERY raw header line Chromium sent
 *   (`Network.requestWillBeSentExtraInfo.headers`, multi-value lines split, wire order kept), the attached cookies
 *   Chromium itself associated with no blocked reason, and the request entity (`postData` + its `Content-Type`).
 * - Response: status + every raw header line (`Network.responseReceivedExtraInfo`).
 * - Initiator: the origin of the document COMMITTED in the issuing frame when the request was sent (`Page.frameNavigated`
 *   / `Page.getFrameTree`): CDP reports no initiator origin for a navigation, the frame's committed document is it.
 * - Host span: host clock (`performance`, sub-ms) at `requestWillBeSent` receipt and at `loadingFinished` receipt.
 *
 * Custody: cookie values never leave this module (each becomes `HMAC-SHA256(sessionKey, value)`; the `Cookie` /
 * `Set-Cookie` lines keep names, values replaced by their HMACs). The proxy hop's own `Proxy-*` lines
 * (`Proxy-Authorization`, `Proxy-Connection`) never reach the target and are not recorded. Each redirect hop (CDP reuses its `requestId`)
 * becomes its own record, its response read off `redirectResponse`. An unfinished, failed, over-ceiling, duplicated or
 * ExtraInfo-less request is never sealed.
 */
import { createHmac } from 'node:crypto'
import type { PlaywrightBrowserContext, PlaywrightLivePage } from './launch.ts'
import { CROSS_SITE_CDP_MAX_RECORDS } from './cross-site-cdp-witness.ts'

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
  readonly initiatorOrigin: string
  readonly method: string
  readonly url: string
  readonly requestHeaders: CrossSiteRecordedHeaders
  readonly requestEntity: CrossSiteRecordedBody
  readonly attachedCookies: CrossSiteAttachedCookies
  readonly status: number
  readonly responseHeaders: CrossSiteRecordedHeaders
  readonly hostSpan: CrossSiteHostSpan
}

export interface CrossSiteWireRecorder {
  /**
   * The one request for exactly `url` + `method` once it finished, else `null` on abort. Two such requests (or a
   * redirect hop) resolve as an unsealed record: the host never picks one.
   */
  settled(url: string, method: string, signal: AbortSignal): Promise<CrossSiteWireExchange | null>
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
  postData: string | null
  hasPostData: boolean
  requestContentType: string
  requestLines: CrossSiteHeaderLine[] | null
  attached: { name: string; valueHmac: string }[] | null
  status: number | null
  responseLines: CrossSiteHeaderLine[] | null
  sent: number | null
  done: number | null
  failed: boolean
}

const fresh = (): MutableRecord => ({
  url: null,
  method: null,
  frameId: null,
  initiatorOrigin: '',
  postData: null,
  hasPostData: false,
  requestContentType: '',
  requestLines: null,
  attached: null,
  status: null,
  responseLines: null,
  sent: null,
  done: null,
  failed: false,
})

const originOf = (url: string): string => (URL.canParse(url) ? new URL(url).origin : '')

/** `name=<hmac>; ...` for a `Cookie` value (`Set-Cookie`: the first pair only, attributes kept). */
function hmacCookiePairs(value: string, hmac: (v: string) => string, setCookie: boolean): string {
  const [head = '', ...attributes] = setCookie ? value.split(';') : [value]
  const pairs = (setCookie ? [head] : head.split(';')).map(piece => {
    const raw = piece.trim()
    const eq = raw.indexOf('=')
    return eq < 0 ? raw : `${raw.slice(0, eq)}=${hmac(raw.slice(eq + 1))}`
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
    r.done !== null
  const entity: CrossSiteRecordedBody =
    r.hasPostData && r.postData === null
      ? { kind: 'truncated' }
      : { kind: 'lossless', mediaType: r.requestContentType, text: r.postData ?? '' }
  return {
    sealed: complete,
    browserContextId,
    initiatorOrigin: r.initiatorOrigin,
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
    hostSpan: { sent: r.sent ?? Number.NaN, done: r.done ?? Number.NaN },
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
): Promise<CrossSiteWireRecorder> {
  const hmac = (v: string) => crossSiteCookieHmac(sessionKey, v)
  const records = new Map<string, MutableRecord>()
  const committed = new Map<string, string>()
  const waiters = new Set<() => void>()
  let overflowed = false
  const wake = () => {
    for (const w of [...waiters]) w()
  }
  const recordOf = (requestId: string): MutableRecord | null => {
    const known = records.get(requestId)
    if (known) return known
    if (records.size >= CROSS_SITE_CDP_MAX_RECORDS) {
      overflowed = true
      return null
    }
    const r = fresh()
    records.set(requestId, r)
    return r
  }
  const cdp = await context.newCDPSession(page)
  const send = async (method: string, params?: Json): Promise<Json> =>
    obj(await Reflect.apply(cdp.send, cdp, [method, params]))
  const on = (event: string, listener: (p: Json) => void): void => {
    Reflect.apply(cdp.on, cdp, [event, (payload: unknown) => listener(obj(payload))])
  }
  on('Page.frameNavigated', p => {
    const frame = obj(p.frame)
    const id = str(frame.id)
    const url = str(frame.url)
    if (id !== null && url !== null) committed.set(id, originOf(url))
  })
  on('Network.requestWillBeSent', p => {
    const id = str(p.requestId)
    if (id === null) return
    const hop = obj(p.redirectResponse)
    const prior = records.get(id)
    if (p.redirectResponse !== undefined && prior !== undefined) {
      // The finished hop keeps its own record; the follow-up request starts a fresh one under the same id.
      prior.status = num(hop.status)
      prior.responseLines = headerLines(hop.headers, hmac)
      prior.done = crossSiteHostNow()
      records.delete(id)
      records.set(`${id}#${records.size}`, prior)
    }
    const r = recordOf(id)
    if (r === null) return
    const request = obj(p.request)
    const headers = obj(request.headers)
    const contentType = Object.entries(headers).find(([k]) => k.toLowerCase() === 'content-type')
    r.url = str(request.url)
    r.method = str(request.method)
    r.frameId = str(p.frameId)
    r.initiatorOrigin = (r.frameId !== null ? committed.get(r.frameId) : undefined) ?? ''
    r.postData = str(request.postData)
    r.hasPostData = request.hasPostData === true
    r.requestContentType = typeof contentType?.[1] === 'string' ? contentType[1] : ''
    r.sent ??= crossSiteHostNow()
    wake()
  })
  on('Network.requestWillBeSentExtraInfo', p => {
    const id = str(p.requestId)
    const r = id === null ? null : recordOf(id)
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
    const r = id === null ? null : recordOf(id)
    if (r === null) return
    r.status = num(p.statusCode)
    r.responseLines = headerLines(p.headers, hmac)
    wake()
  })
  on('Network.loadingFinished', p => {
    const r = records.get(str(p.requestId) ?? '')
    if (r) r.done = crossSiteHostNow()
    wake()
  })
  on('Network.loadingFailed', p => {
    const r = records.get(str(p.requestId) ?? '')
    if (r) Object.assign(r, { failed: true, done: crossSiteHostNow() })
    wake()
  })
  await send('Network.enable')
  await send('Page.enable')
  const tree = obj((await send('Page.getFrameTree')).frameTree)
  const main = obj(tree.frame)
  const mainId = str(main.id)
  const mainUrl = str(main.url)
  if (mainId !== null && mainUrl !== null) committed.set(mainId, originOf(mainUrl))

  const matching = (url: string, method: string) =>
    [...records.values()].filter(r => r.url === url && r.method === method)
  const settled = (url: string, method: string, signal: AbortSignal) =>
    new Promise<CrossSiteWireExchange | null>(resolve => {
      const check = (): void => {
        if (signal.aborted) return finish(null)
        const hits = matching(url, method)
        const r = hits[0]
        if (r === undefined || hits.some(h => h.done === null)) return
        // ExtraInfo may trail `loadingFinished`: wait for both before sealing a lone, successful request.
        if (hits.length > 1 || r.failed || (r.requestLines !== null && r.responseLines !== null))
          finish(sealedOf(r, browserContextId, overflowed || hits.length > 1))
      }
      const finish = (out: CrossSiteWireExchange | null): void => {
        waiters.delete(check)
        signal.removeEventListener('abort', check)
        resolve(out)
      }
      waiters.add(check)
      signal.addEventListener('abort', check, { once: true })
      check()
    })
  return { settled }
}
