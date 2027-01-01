/**
 * Mode 2 cross-site WebSocket recorder (`layer: boundary`): host-side Chrome DevTools Protocol custody of every
 * WebSocket Chromium itself opened on one cross-site page (`Network.webSocket*`), never a page script's claim.
 *
 * - Handshake: the URL (`webSocketCreated`), every raw request header line Chromium put on the wire
 *   (`webSocketHandshakeResponseReceived.response.requestHeaders`, else `webSocketWillSendHandshakeRequest.request
 *   .headers`; WebSockets emit no `requestWillBeSentExtraInfo`), the cookies Chromium attached read off its own
 *   `Cookie` line(s) or, when CDP reports none, off the session proxy's wire record of the upgrade with this exact
 *   `Sec-WebSocket-Key` (no record = `truncated`, never "none attached"), and the outcome: an RFC 6455 `101`
 *   (with `Sec-WebSocket-Accept` checked against `SHA-1(key + GUID)` on the host), a refused handshake (`webSocketFrameError` `Unexpected response code: N`, a
 *   non-`101` response, or a socket closed with neither whose non-`101` answer the session proxy read off the wire),
 *   or a socket that closed with no refusal status on CDP or the wire (`blocked_by_browser`). A redirect refusal also
 *   seals its `Location`, from CDP's response headers and the wire: two readings that differ in anything are `unproven`.
 * - Frames: every data frame (`webSocketFrameSent` / `...Received`, opcode 1 text or 2 base64 binary) in CDP order,
 *   its decoded payload bytes SHA-256'd at receipt; control frames (close / ping / pong) carry no data.
 * - Close (`browser-ws-witness.ts`): `webSocketClosed` settles the socket without naming the side that closed it; one
 *   still open when its page is torn down settles as `visit_teardown`. Only a handshake is ever waited on
 *   (`pendingCount`), so a persistent socket never holds a drain.
 * - Host span: host clock (`crossSiteHostNow()`) at handshake send / response receipt and at each frame receipt.
 *
 * Custody: cookie values never leave this module (HMAC'd with the recording's session key, `crossSiteCookieHmac`).
 * Frame payload bytes stay here too: `sealCrossSiteWsSession` hands the kernel only digests and the host's own canary
 * scan (`CrossSiteWsCanaryHit`). A session past the retention ceiling is `truncated`, a payload past the byte ceiling `unreadable`,
 * and a socket whose handshake never settled is never sealed.
 */
import { createHash } from 'node:crypto'
import { isRedirectStatus } from '../egress/gateway-headers.ts'
import {
  redirectLocationOf,
  UNPROVEN_LOCATION,
  type ObservedWsHandshake,
  type WsRedirectLocation,
} from '../egress/ws-handshake-wire-observer.ts'
import {
  attachCdpWitnessBus,
  requiredHostCdpSession,
  type CdpMainDocument,
  type CdpWitnessBus,
  type CdpWitnessConsumer,
  type HostCdpSession,
  type WitnessDrain,
} from './browser-witness-cdp.ts'
import {
  crossSiteCookieHmac,
  crossSiteHostNow,
  decodeCdpHeaderLines,
  type CdpWitnessSession,
} from './browser-witness-wire-ledger.ts'
import type { PlaywrightLivePage } from './launch.ts'
import { BrowserWsCloseLedger, type WsCloseEnd } from './browser-ws-witness.ts'
import { WitnessRetention } from './witness-retention.ts'
import type {
  CrossSiteAttachedCookies,
  CrossSiteHostSpan,
  CrossSiteInitiator,
  CrossSiteRecordedHeaders,
  CrossSiteRecordedWireExchange,
  CrossSiteWireLog,
} from '../../core/ports/browser-witness.ts'
import { toCanonicalOrigin } from '../../core/ports/floor-and-load.ts'

/** The handshake outcome: an RFC 6455 upgrade, a refused handshake, or a socket that closed with no status. */
export type CrossSiteWsHandshake =
  | { readonly kind: 'upgraded'; readonly status: 101; readonly acceptVerified: boolean }
  | { readonly kind: 'refused'; readonly status: number; readonly location?: WsRedirectLocation }
  | { readonly kind: 'blocked_by_browser' }

/** The document that opened a socket (`unattested`: its origin was never reported). */
export type CrossSiteWsInitiator = CrossSiteInitiator | { readonly kind: 'unattested' }

/** A sandboxed frame of the page, on an opaque origin, whose document the page's own origin served. */
export interface OpaqueChildDocument {
  readonly origin: 'null'
  readonly embedder: CdpMainDocument
  readonly frameId: string
}

/** The host's canary scan of one frame payload (`unreadable`: over the retention ceiling, proves nothing). */
export type CrossSiteWsCanaryHit =
  | { readonly kind: 'carries' }
  | { readonly kind: 'absent' }
  | { readonly kind: 'unreadable' }

/** One sealed data frame: digest + host canary scan, never the payload. */
export interface CrossSiteSealedWsFrame {
  readonly direction: 'sent' | 'received'
  readonly opcode: 'text' | 'binary'
  readonly digest: string
  readonly canary: CrossSiteWsCanaryHit
  readonly hostSpan: CrossSiteHostSpan
}

/** The sealed socket record the verify layer brands into the kernel's `SealedWebSocketSession` (same shape). */
export interface CrossSiteSealedWsSession {
  readonly kind: 'sealed_ws_session'
  readonly handle: string
  readonly browserContextId: string
  readonly initiatorOrigin: string
  readonly initiator: CrossSiteWsInitiator
  readonly wsUrl: string
  readonly handshakeHeaders: CrossSiteRecordedHeaders
  readonly attachedCookies: CrossSiteAttachedCookies
  readonly handshake: CrossSiteWsHandshake
  readonly handshakeSpan: CrossSiteHostSpan
  readonly frames:
    | { readonly kind: 'lossless'; readonly frames: readonly CrossSiteSealedWsFrame[] }
    | { readonly kind: 'truncated'; readonly omitted: number }
}

// kovo-cap: physical:CROSS_SITE_WS_FRAME_PAYLOAD — per-frame decoded payload bytes retained for the host canary scan (over-ceiling = unreadable).
const CROSS_SITE_WS_FRAME_MAX_BYTES = 256 * 1024
/** RFC 6455 §1.3 handshake GUID. */
const WS_ACCEPT_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
/** Chromium's `webSocketFrameError` text for a non-101 handshake answer (`net/websockets`). */
const UNEXPECTED_RESPONSE_CODE = 'Unexpected response code: '

/** One data frame as recorded: its digest, and its payload bytes when within the retention ceiling. */
interface CapturedFrame {
  readonly direction: 'sent' | 'received'
  readonly opcode: 'text' | 'binary'
  readonly digest: string
  readonly bytes: Buffer | null
  readonly hostSpan: CrossSiteHostSpan
}

/** One settled WebSocket of the page (handshake answered, refused, or blocked), frames in CDP order. */
export interface CrossSiteWsCapture {
  readonly requestId: string
  readonly browserContextId: string
  readonly initiatorOrigin: string
  readonly initiator: CrossSiteWsInitiator
  readonly wsUrl: string
  readonly handshakeHeaders: CrossSiteRecordedHeaders
  readonly attachedCookies: CrossSiteAttachedCookies
  readonly handshake: CrossSiteWsHandshake
  readonly handshakeSpan: CrossSiteHostSpan
  readonly frames: readonly CapturedFrame[]
  /** Frames past the page's retention ceiling (counted, never kept: the log is then truncated). */
  readonly omitted: number
  /** How the socket ended (`open`: its page is still live, so `frames` may still grow). */
  readonly end: WsCloseEnd
}

/** A recorded socket: settled, or still awaiting its handshake outcome (never sealed). */
export type CrossSiteWsRecord =
  | { readonly kind: 'settled'; readonly capture: CrossSiteWsCapture }
  | { readonly kind: 'unsettled'; readonly requestId: string; readonly wsUrl: string }
  | { readonly kind: 'overflow'; readonly omitted: number }

export interface CrossSiteWsRecorder {
  /**
   * Feed one CDP event of the page's session (non-WebSocket events are ignored). A created socket keeps `mainDocument` as
   * its initiator (for a sandboxed frame's own session, that frame), whose origin is read with the record: a socket may
   * precede the frame tree that names it.
   */
  ingest(
    method: string,
    params: Readonly<Record<string, unknown>>,
    mainDocument: CdpMainDocument | OpaqueChildDocument,
  ): void
  /** The sandboxed frame `frameId` is gone: Chromium closed every socket its document held. */
  frameGone(frameId: string): void
  /** `requestId` names a WebSocket (its HTTP-side events belong to no HTTP exchange record). */
  isWebSocket(requestId: string): boolean
  /** Sockets still awaiting their handshake outcome (an open or half-closed socket is not pending). */
  pendingCount(): number
  /** Every socket recorded so far, in creation order. */
  webSockets(): readonly CrossSiteWsRecord[]
  /** The page is gone: every socket still open settles as `visit_teardown`. */
  teardown(): void
}

type Json = Readonly<Record<string, unknown>>
const obj = (v: unknown): Json => (typeof v === 'object' && v !== null ? (v as Json) : {})
const str = (v: unknown): string | null => (typeof v === 'string' ? v : null)
const num = (v: unknown): number | null => (typeof v === 'number' ? v : null)

interface MutableSocket {
  readonly requestId: string
  readonly wsUrl: string
  readonly initiator: CdpMainDocument | OpaqueChildDocument
  /** The two request header sets as CDP reported them, undecoded (`undefined`: not reported). */
  sendHeaders: unknown
  wireHeaders: unknown
  responseHeaders: Json | null
  status: number | null
  errorStatus: number | null
  sent: number | null
  done: number | null
  readonly ledger: BrowserWsCloseLedger<CapturedFrame>
}

/** The kernel's name for a socket's document, by the origin CDP reported for it (or for the page embedding it). */
function initiatorOf(doc: CdpMainDocument | OpaqueChildDocument): CrossSiteWsInitiator {
  if ('embedder' in doc) {
    const embedderOrigin = toCanonicalOrigin(doc.embedder.origin)
    return embedderOrigin === null
      ? { kind: 'unattested' }
      : { kind: 'opaque_child', embedderOrigin, frameId: doc.frameId }
  }
  const origin = toCanonicalOrigin(doc.origin)
  return origin === null ? { kind: 'unattested' } : { kind: 'canary', origin }
}

/** The request header set Chromium put on the wire, else the one it was about to send. */
const requestHeadersOf = (s: MutableSocket): unknown =>
  s.wireHeaders === undefined ? s.sendHeaders : s.wireHeaders

const sha256 = (bytes: Buffer): string => createHash('sha256').update(bytes).digest('hex')

/** The value of header `name` in a CDP `Headers` object (ASCII case-insensitive; multi-line values split). */
function headerOf(headers: Json, name: string): readonly string[] {
  const out: string[] = []
  for (const [k, v] of Object.entries(headers))
    if (k.toLowerCase() === name && typeof v === 'string') out.push(...v.split('\n'))
  return out
}

/** `Sec-WebSocket-Accept` is exactly `base64(SHA-1(key + GUID))` for the one key Chromium sent (RFC 6455 §4.2.2). */
function acceptVerified(request: Json, response: Json): boolean {
  const [keys, accepts] = [
    headerOf(request, 'sec-websocket-key'),
    headerOf(response, 'sec-websocket-accept'),
  ]
  if (keys.length !== 1 || accepts.length !== 1) return false
  const expected = createHash('sha1')
    .update(keys[0]!.trim() + WS_ACCEPT_GUID)
    .digest('base64')
  return accepts[0]!.trim() === expected
}

/** The handshake answer status a `webSocketFrameError` names, else `null`. */
function refusedStatusOf(errorMessage: string): number | null {
  const at = errorMessage.indexOf(UNEXPECTED_RESPONSE_CODE)
  if (at < 0) return null
  const status = Number(errorMessage.slice(at + UNEXPECTED_RESPONSE_CODE.length).trim())
  return Number.isSafeInteger(status) && status >= 100 && status <= 599 ? status : null
}

/** The session proxy's record of the one upgrade CDP and the proxy both saw (same random `Sec-WebSocket-Key`). */
function wireHandshakeOf(
  s: MutableSocket,
  lookup: (secWebSocketKey: string) => ObservedWsHandshake | null,
): ObservedWsHandshake | null {
  const [key, ...extra] = headerOf(obj(requestHeadersOf(s)), 'sec-websocket-key')
  return key === undefined || extra.length > 0 ? null : lookup(key.trim())
}

/**
 * The cookies the session proxy read off the wire. An upgrade joins only once the host verified its
 * `Sec-WebSocket-Accept` for that key; a handshake that never upgraded has none to verify and joins on the key alone
 * (it never proves a session rode the socket: that needs a verified `101`; it can only show a refused visitor sent none).
 */
function wireAttachedOf(
  handshake: CrossSiteWsHandshake,
  wire: ObservedWsHandshake | null,
): CrossSiteAttachedCookies {
  const joinable = handshake.kind !== 'upgraded' || handshake.acceptVerified
  return joinable && wire !== null ? wire.cookies : { kind: 'truncated' }
}

/**
 * Every cookie of Chromium's own `Cookie` line(s), values HMAC'd (an unparsable pair fails the whole list), or `null`
 * when CDP reports no line: Chromium 159 (headless shell) attaches cookies to the handshake yet reports no `Cookie`
 * line in either `Network.webSocket*` header set, so an absent line proves neither absence nor presence.
 */
function attachedOf(headers: Json, hmac: (v: string) => string): CrossSiteAttachedCookies | null {
  const lines = headerOf(headers, 'cookie')
  if (lines.length === 0) return null
  const cookies: { name: string; valueHmac: string }[] = []
  for (const line of lines) {
    for (const piece of line.split(';')) {
      const raw = piece.trim()
      if (raw === '') continue
      const eq = raw.indexOf('=')
      if (eq <= 0) return { kind: 'truncated' }
      cookies.push({ name: raw.slice(0, eq).trim(), valueHmac: hmac(raw.slice(eq + 1).trim()) })
    }
  }
  return { kind: 'lossless', cookies }
}

/**
 * The `Location` of a redirect refusal: what CDP's response headers say, what the wire says, or both when they agree. A
 * wire record of another answer (or of none) contradicts the refusal, so it proves no target either.
 */
function refusalLocationOf(
  status: number,
  headers: Json | null,
  wire: ObservedWsHandshake | null,
): WsRedirectLocation {
  const reported = headers === null ? null : redirectLocationOf(headerOf(headers, 'location'))
  if (wire === null) return reported ?? UNPROVEN_LOCATION
  const { response } = wire
  const observed =
    (response.kind === 'answered' && response.status === status ? response.location : null) ??
    UNPROVEN_LOCATION
  const uriOf = (l: WsRedirectLocation) => (l.kind === 'single' ? l.uri : null)
  const agree =
    reported === null || (reported.kind === observed.kind && uriOf(reported) === uriOf(observed))
  return agree ? observed : UNPROVEN_LOCATION
}

const refusalOf = (
  status: number,
  headers: Json | null,
  wire: ObservedWsHandshake | null,
): CrossSiteWsHandshake =>
  isRedirectStatus(status)
    ? { kind: 'refused', status, location: refusalLocationOf(status, headers, wire) }
    : { kind: 'refused', status }

function outcomeOf(
  s: MutableSocket,
  wire: ObservedWsHandshake | null,
): CrossSiteWsHandshake | null {
  if (s.status === 101 && s.responseHeaders !== null)
    return {
      kind: 'upgraded',
      status: 101,
      acceptVerified: acceptVerified(obj(requestHeadersOf(s)), s.responseHeaders),
    }
  if (s.status !== null) return refusalOf(s.status, s.responseHeaders, wire)
  if (s.errorStatus !== null) return refusalOf(s.errorStatus, null, wire)
  if (s.ledger.end.kind !== 'closed') return null
  // Chromium may close a refused socket without naming the status: the proxy read the server's own answer before
  // forwarding it. A wire `101` CDP never reported is Chromium failing the handshake itself, not a server refusal.
  if (wire?.response.kind === 'answered' && wire.response.status !== 101)
    return refusalOf(wire.response.status, null, wire)
  // Closed with no refusal on CDP or the wire (no request left the browser, or none was answered).
  return { kind: 'blocked_by_browser' }
}

/**
 * The WebSocket recorder of one cross-site page: feed it the page CDP session's `Network.webSocket*` events.
 */
export function createCrossSiteWsRecorder(deps: {
  readonly browserContextId: string
  readonly hmac: (value: string) => string
  /** The wire recorder's header codec (multi-value lines split, `Cookie` values HMAC'd; malformed = `truncated`). */
  readonly decodeHeaders: (raw: unknown) => CrossSiteRecordedHeaders
  readonly hostNow: () => number
  /** The session proxy's wire record of the upgrade carrying this `Sec-WebSocket-Key` (cookies HMAC'd by `hmac`). */
  readonly lookupWsHandshake: (secWebSocketKey: string) => ObservedWsHandshake | null
}): CrossSiteWsRecorder {
  const sockets = new Map<string, MutableSocket>()
  const retention = new WitnessRetention('cross-site WebSocket recorder')
  let omittedSockets = 0
  const frame = (direction: 'sent' | 'received', p: Json): void => {
    const s = sockets.get(str(p.requestId) ?? '')
    if (s === undefined) return
    const response = obj(p.response)
    const opcode = num(response.opcode)
    const payload = str(response.payloadData)
    // Control frames (close 8 / ping 9 / pong 10) carry no application data.
    if (opcode === 8 || opcode === 9 || opcode === 10) return
    if (payload === null || (opcode !== 1 && opcode !== 2)) return s.ledger.omit()
    const bytes = Buffer.from(payload, opcode === 2 ? 'base64' : 'utf8')
    const digest = sha256(bytes)
    const readable = bytes.byteLength <= CROSS_SITE_WS_FRAME_MAX_BYTES
    if (!retention.admit(digest, readable ? payload : '')) return s.ledger.omit()
    const at = deps.hostNow()
    s.ledger.retain({
      direction,
      opcode: opcode === 2 ? 'binary' : 'text',
      digest,
      bytes: readable ? bytes : null,
      hostSpan: { sent: at, done: at },
    })
  }
  const ingest = (
    method: string,
    p: Json,
    mainDocument: CdpMainDocument | OpaqueChildDocument,
  ): void => {
    const id = str(p.requestId)
    if (id === null) return
    if (method === 'Network.webSocketCreated') {
      const url = str(p.url)
      if (url === null || sockets.has(id)) return
      if (!retention.admit(id, url)) return void (omittedSockets += 1)
      sockets.set(id, {
        requestId: id,
        wsUrl: url,
        initiator: mainDocument,
        sendHeaders: undefined,
        wireHeaders: undefined,
        responseHeaders: null,
        status: null,
        errorStatus: null,
        sent: null,
        done: null,
        ledger: new BrowserWsCloseLedger(),
      })
      return
    }
    const s = sockets.get(id)
    if (s === undefined) return
    if (method === 'Network.webSocketWillSendHandshakeRequest') {
      s.sendHeaders = obj(p.request).headers
      s.sent ??= deps.hostNow()
    } else if (method === 'Network.webSocketHandshakeResponseReceived') {
      const response = obj(p.response)
      s.status = num(response.status)
      s.responseHeaders = obj(response.headers)
      s.wireHeaders = response.requestHeaders
      s.done ??= deps.hostNow()
    } else if (method === 'Network.webSocketFrameSent') {
      frame('sent', p)
    } else if (method === 'Network.webSocketFrameReceived') {
      frame('received', p)
    } else if (method === 'Network.webSocketFrameError') {
      // A pre-upgrade error is the handshake's refusal; a post-upgrade one is a frame-level fault (log kept as is).
      if (s.status === null) s.errorStatus ??= refusedStatusOf(str(p.errorMessage) ?? '')
      s.done ??= deps.hostNow()
    } else if (method === 'Network.webSocketClosed') {
      s.ledger.closeBoth('unattributed', null, null)
      s.done ??= deps.hostNow()
    }
  }
  const recordOf = (s: MutableSocket): CrossSiteWsRecord => {
    const wire = wireHandshakeOf(s, deps.lookupWsHandshake)
    const handshake = outcomeOf(s, wire)
    if (handshake === null || s.done === null)
      return { kind: 'unsettled', requestId: s.requestId, wsUrl: s.wsUrl }
    const raw = requestHeadersOf(s)
    const handshakeHeaders = deps.decodeHeaders(raw)
    // `Cookie` lines of a malformed header set may be partial: only the wire's own record can stand in for them.
    const reported = handshakeHeaders.kind === 'lossless' ? attachedOf(obj(raw), deps.hmac) : null
    return {
      kind: 'settled',
      capture: {
        requestId: s.requestId,
        browserContextId: deps.browserContextId,
        initiatorOrigin: s.initiator.origin,
        initiator: initiatorOf(s.initiator),
        wsUrl: s.wsUrl,
        handshakeHeaders,
        attachedCookies: reported ?? wireAttachedOf(handshake, wire),
        handshake,
        handshakeSpan: { sent: s.sent ?? s.done, done: s.done },
        frames: [...s.ledger.frames],
        omitted: s.ledger.omitted,
        end: s.ledger.end,
      },
    }
  }
  const frameGone = (frameId: string): void => {
    for (const s of sockets.values()) {
      if (!('embedder' in s.initiator) || s.initiator.frameId !== frameId) continue
      s.ledger.closeBoth('unattributed', null, null)
      s.done ??= deps.hostNow()
    }
  }
  return {
    ingest,
    frameGone,
    isWebSocket: requestId => sockets.has(requestId),
    pendingCount: () =>
      [...sockets.values()].filter(
        s => outcomeOf(s, wireHandshakeOf(s, deps.lookupWsHandshake)) === null,
      ).length,
    webSockets: () => [
      ...[...sockets.values()].map(recordOf),
      ...(omittedSockets > 0 ? [{ kind: 'overflow' as const, omitted: omittedSockets }] : []),
    ],
    teardown: () => sockets.forEach(s => s.ledger.teardown()),
  }
}

/** The host's canary scan of one frame (the payload bytes never leave the boundary). */
function canaryHitOf(f: CapturedFrame, canary: Buffer | null): CrossSiteWsCanaryHit {
  if (f.bytes === null) return { kind: 'unreadable' }
  return canary !== null && canary.byteLength > 0 && f.bytes.includes(canary)
    ? { kind: 'carries' }
    : { kind: 'absent' }
}

/** Seal one settled socket for the kernel, scanning every frame for `canary` (`null`: no canary in play). */
export function sealCrossSiteWsSession(
  capture: CrossSiteWsCapture,
  canary: string | null,
): CrossSiteSealedWsSession {
  const needle = canary === null ? null : Buffer.from(canary, 'utf8')
  const frames: CrossSiteSealedWsFrame[] = capture.frames.map(f => ({
    direction: f.direction,
    opcode: f.opcode,
    digest: f.digest,
    canary: canaryHitOf(f, needle),
    hostSpan: f.hostSpan,
  }))
  return {
    kind: 'sealed_ws_session',
    handle: `${capture.browserContextId}:${capture.requestId}`,
    browserContextId: capture.browserContextId,
    initiatorOrigin: capture.initiatorOrigin,
    initiator: capture.initiator,
    wsUrl: capture.wsUrl,
    handshakeHeaders: capture.handshakeHeaders,
    attachedCookies: capture.attachedCookies,
    handshake: capture.handshake,
    handshakeSpan: capture.handshakeSpan,
    frames:
      capture.omitted > 0
        ? { kind: 'truncated', omitted: capture.omitted }
        : { kind: 'lossless', frames },
  }
}

/** Everything one cross-site page put on the wire: its HTTP hops (the page's CDP witness bus) and its WebSockets. */
export interface CrossSiteWireRecorder {
  /** The page's one CDP session, which the frame witness (`cross-site-cdp-witness.ts`) joins. */
  readonly bus: CdpWitnessBus
  /**
   * Every hop of the page and its OOPIFs so far, in issue order, sealed iff complete and lossless, plus whether any
   * request was dropped or any frame went unwitnessed.
   */
  wireLog(): CrossSiteWireLog
  /** Every WebSocket Chromium opened on this page, in creation order. */
  webSockets(): readonly CrossSiteWsRecord[]
  /** The page is gone: settle every WebSocket still open on it. */
  teardown(): void
  /** Wait for every started load, issued request and WebSocket handshake of this page to settle. */
  drain(signal: AbortSignal): Promise<WitnessDrain>
}

/** The committed document of one OOPIF: its URL, and whether it runs on an opaque origin. */
interface FrameDocument {
  readonly url: string
  readonly opaque: boolean
}

function frameDocumentOf(raw: unknown): FrameDocument {
  const frame = obj(raw)
  const url = str(frame.url) ?? ''
  return { url, opaque: toCanonicalOrigin(str(frame.securityOrigin) ?? url) === null }
}

/**
 * Feeds the recorder the page's own sockets and those of its sandboxed frames. A frame counts only when the page's main
 * document embeds it directly, it runs on an opaque origin, and the page's own origin served its document (or the page
 * wrote it, `srcdoc`): every byte such a frame sends is the cross-site author's. Any other frame's sockets are its own
 * site's, a sandboxed application page's included, and are not recorded.
 */
function socketConsumer(ws: CrossSiteWsRecorder): CdpWitnessConsumer {
  let page: CdpWitnessSession | null = null
  const parents = new Map<string, string>()
  const documents = new Map<string, FrameDocument>()
  const opaqueChildOf = (
    source: CdpWitnessSession,
    embedder: CdpMainDocument,
  ): OpaqueChildDocument | null => {
    const { frameId } = source
    const doc = documents.get(source.key)
    if (frameId === null || doc === undefined || !doc.opaque) return null
    const main = page?.frameId ?? null
    if (main === null || parents.get(frameId) !== main) return null
    const served = doc.url === 'about:srcdoc' || URL.parse(doc.url)?.origin === embedder.origin
    return served ? { origin: 'null', embedder, frameId } : null
  }
  return {
    instrument: async session => {
      // A page's frames are named by its own events: a popup must not be kept waiting for one more answer.
      if (session.target === 'page') page = session
      else if (!documents.has(session.key)) {
        const { frame } = obj((await session.send('Page.getFrameTree')).frameTree)
        if (!documents.has(session.key)) documents.set(session.key, frameDocumentOf(frame))
      }
    },
    onEvent: (source, method, params, mainDocument) => {
      if (method === 'Page.frameAttached' && source.target === 'page') {
        const [id, parent] = [str(params.frameId), str(params.parentFrameId)]
        if (id !== null && parent !== null) parents.set(id, parent)
      } else if (method === 'Page.frameNavigated') {
        const frame = obj(params.frame)
        const own = source.frameId === null || str(frame.id) === source.frameId
        if (source.target === 'oopif' && own) documents.set(source.key, frameDocumentOf(frame))
      } else if (source.target === 'page') ws.ingest(method, params, mainDocument)
      else {
        const child = opaqueChildOf(source, mainDocument)
        if (child !== null) ws.ingest(method, params, child)
      }
    },
    onDetached: session => {
      documents.delete(session.key)
      if (session.frameId !== null) ws.frameGone(session.frameId)
    },
  }
}

/** Open `page`'s witness bus and record its wire. Call after the page exists and before it navigates. */
export async function attachCrossSiteWireRecorder(
  context: { newCDPSession(page: PlaywrightLivePage): Promise<HostCdpSession> },
  page: PlaywrightLivePage,
  browserContextId: string,
  sessionKey: Buffer,
  /** The session proxy's wire-attested WebSocket handshakes (cookies HMAC'd under the same `sessionKey`). */
  lookupWsHandshake: (secWebSocketKey: string) => ObservedWsHandshake | null,
): Promise<CrossSiteWireRecorder> {
  const session = await requiredHostCdpSession(context, page)
  return await recordCrossSiteWire(session, browserContextId, sessionKey, lookupWsHandshake, [])
}

/**
 * Record the wire of the page behind `session`. A popup is recorded from its creation on; `readers` are instrumented on
 * it together with the recorder, before Chromium answers anything.
 */
export async function recordCrossSiteWire(
  session: HostCdpSession,
  browserContextId: string,
  sessionKey: Buffer,
  lookupWsHandshake: (secWebSocketKey: string) => ObservedWsHandshake | null,
  readers: readonly CdpWitnessConsumer[],
): Promise<CrossSiteWireRecorder> {
  const hmac = (v: string) => crossSiteCookieHmac(sessionKey, v)
  const ws = createCrossSiteWsRecorder({
    browserContextId,
    hmac,
    decodeHeaders: raw => decodeCdpHeaderLines(raw, hmac),
    lookupWsHandshake,
    hostNow: crossSiteHostNow,
  })
  // On the bus before it opens: a popup already running may open sockets while the attach is still in flight.
  const bus = await attachCdpWitnessBus(session, browserContextId, hmac, [
    socketConsumer(ws),
    ...readers,
  ])
  return {
    bus,
    wireLog: () => bus.wireLog(),
    webSockets: () => ws.webSockets(),
    teardown: () => ws.teardown(),
    drain: signal => bus.drain(signal, () => ws.pendingCount() === 0),
  }
}
