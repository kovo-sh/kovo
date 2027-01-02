/**
 * `EgressGateway` HTTP/1.1 exchanges: the `fetch`-shaped pinned dial behind `egressFetch` / `egressFetchStream`, and
 * `exchangeHttp1`, the one recorded exchange behind `egressRawHttp1`, the proxied / mTLS route and the loopback fixture.
 */
import type { ClientRequest, IncomingHttpHeaders, IncomingMessage } from 'node:http'
import { isAbsolute } from 'node:path'
import type { Duplex } from 'node:stream'
import { TLSSocket } from 'node:tls'
import { assertNever } from '../../../shared/run-status.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import type { SseCaptureSummary, WireBodyCapture } from '../../core/http/wire-contracts.ts'
import { untilAborted } from '../../core/async/until-aborted.ts'
import { unwrapOrThrow } from '../../core/fx/result.ts'
import { assertPinnedPeer } from '../transport/broker-contracts.ts'
import { isIpLiteralHost } from '../../public-suffix.ts'
import {
  createPinnedLookup,
  resolveAndValidateHost,
  stripBracketsAndZone,
} from './gateway-address.ts'
import {
  bindEgressKillSwitchSignal,
  DEFAULT_MAX_RESPONSE_BYTES,
  DEFAULT_TIMEOUT_MS,
  headersToRecord,
  isBodilessResponse,
  isRedirectStatus,
  normalizeRequestBody,
  parseRawHeadersNullProto,
  responseBodyDecoding,
  responseHeadersFromRawHeaders,
} from './gateway-headers.ts'
import { egressDeniedError, EgressDeniedError, socketEgressIp } from './gateway-types.ts'
import { clipWireHeaders, mintWireHeaderValue } from './wire-header-value.ts'
import type {
  CompleteOrTruncatedBody,
  EgressGatewayHost,
  EgressRawHttp1Response,
  PinnedAddress,
  ResponseHeaderCustody,
} from './gateway-types.ts'
import { openPullWireReadableStream, readWireBody } from './wire-body-reader.ts'
import type { WireBodyRead } from './wire-body-reader.ts'
import { stampWireFailure, withEgressFloor } from './wire-stream.ts'
import type { WirePhase } from './wire-stream.ts'
import type { EgressPolicy, EgressRawHttp1Options } from './gateway.ts'

/** Node `http.request` accepts only `\u0021-\u00ff` request-target bytes (else `ERR_UNESCAPED_CHARACTERS` on write). */
const isValidRawWirePath = (rawPath: string): boolean =>
  rawPath.startsWith('/') && !rawPath.startsWith('//') && !/[^\u0021-\u00ff]/.test(rawPath)

/**
 * The origin-form request-target one hop is written with: its admission-approved verbatim `rawPath`, else the path of
 * `url`. Every wire writer (pinned H1, proxied H1, H2) takes `rawPath` as an explicit option of that one hop, so a
 * redirect never inherits it. An invalid one throws: it is never replaced by the normalized path.
 */
export function originFormOf(url: URL, rawPath: string | undefined): string {
  if (rawPath === undefined) return `${url.pathname}${url.search}`
  if (!isValidRawWirePath(rawPath)) {
    throw new Error(
      'Raw wire path must be a single-slash origin-form path of visible \\u0021-\\u00ff characters.',
    )
  }
  return rawPath
}

// ---------------------------------------------------------------------------
// Shared Response Readers (every Layer-1 transport: H1, H2, proxied H1, fixture)
// ---------------------------------------------------------------------------

/**
 * Header custody from a flat raw `[name, value, ...]` list (H1 `res.rawHeaders` / the H2 `response` raw pairs) plus
 * the parsed header map the reader settles (joined values are what the broker ceiling slices).
 */
export function rawHeaderCustody(
  rawPairs: readonly string[],
  parsed: IncomingHttpHeaders,
): ResponseHeaderCustody {
  let locationCount = 0
  let headerTruncated = false
  let setCookieLineTruncated = false
  for (let i = 0; i + 1 < rawPairs.length; i += 2) {
    const name = rawPairs[i]!.toLowerCase()
    if (name === 'location') locationCount += 1
    if (mintWireHeaderValue(rawPairs[i + 1]!).kind === 'complete') continue
    headerTruncated = true
    if (name === 'set-cookie') setCookieLineTruncated = true
  }
  if (clipWireHeaders(parsed).clippedNames.size > 0) headerTruncated = true
  return { locationCount, headerTruncated, setCookieLineTruncated }
}

type CappedBody = CompleteOrTruncatedBody & {
  /** Response trailer fields (H1 chunked trailer section / H2 trailing HEADERS); `{}` when none or the body was cut. */
  trailers: IncomingHttpHeaders
  /** Bounded `text/event-stream` capture outcome (`gateway-sse.ts`); set only on event-stream bodies. */
  sseCapture?: SseCaptureSummary
}

/** Capped, decompressed body of one HTTP response (shared by every Layer-1 reader). */
export type CappedResponseBody = CappedBody & { headers: IncomingHttpHeaders }

/** {@link WireBodyRead} hooks of a caller that settles the flat {@link CappedResponseBody} projection. */
export interface CappedBodyRead extends Omit<WireBodyRead, 'settle' | 'hears'> {
  /** Settle with the body; must mark the read done. */
  settle: (body: CappedResponseBody) => void
}

/**
 * {@link readWireBody} projected onto the flat {@link CappedResponseBody}. A cut or unreadable body settles
 * `bodyTruncated: true`; a body its declared coding rejects fails the read.
 */
export function readCappedResponseBody(read: CappedBodyRead): void {
  readWireBody({
    ...read,
    hears: null,
    settle: (capture, headers) => {
      if (capture.kind === 'decode_error') {
        read.fail(Object.assign(new Error(capture.message), { code: capture.code }))
      } else read.settle({ ...cappedBodyOf(capture), headers })
    },
  })
}

function cappedBodyOf(capture: Exclude<WireBodyCapture, { kind: 'decode_error' }>): CappedBody {
  const empty = { body: '', rawBytes: Buffer.alloc(0), bodyBytes: 0 }
  switch (capture.kind) {
    case 'bodiless':
      return { ...empty, bodyTruncated: false, trailers: {} }
    case 'complete':
      return {
        body: capture.utf8Text,
        rawBytes: capture.rawBytes,
        bodyBytes: capture.rawBytes.length,
        bodyTruncated: false,
        trailers: capture.trailers,
      }
    case 'truncated':
      return {
        body: capture.prefixUtf8,
        rawBytes: capture.prefixBytes,
        bodyBytes: capture.capBytes,
        bodyTruncated: true,
        trailers: {},
        ...(capture.browserFulfillWholeBytes
          ? { wholeBytes: capture.browserFulfillWholeBytes }
          : {}),
      }
    case 'stream_horizon':
      return {
        body: capture.utf8Text,
        rawBytes: capture.rawBytes,
        bodyBytes: capture.rawBytes.length,
        bodyTruncated: capture.horizon.linksTruncated,
        trailers: capture.trailers,
        ...(capture.codec === 'sse' ? { sseCapture: capture.sseCapture } : {}),
      }
    case 'unsupported_encoding':
      return { ...empty, bodyTruncated: capture.hadWireBytes, trailers: capture.trailers }
    default:
      return assertNever(capture, 'WireBodyCapture')
  }
}

// ---------------------------------------------------------------------------
// Shared Pinned-Dial Primitives (every `EgressGateway` transport)
// ---------------------------------------------------------------------------

/**
 * One pinned HTTP/1.1 dial: a `resolveAndValidateHost` target plus the request line, the read-only caller header plane
 * (`null` / `undefined` = no caller headers; the dial copies it and fills `host` / `content-length`), and floors.
 */
export interface PinnedHttp1Dial {
  url: URL
  hostname: string
  addresses: readonly PinnedAddress[]
  method: string
  headers: HeaderBag
  body: Buffer | undefined
  timeoutMs: number
  rejectUnauthorized: boolean
}

/** Per-request timeout + response-size floors and TLS verification resolved from an `EgressPolicy`. */
export function resolveEgressDialFloors(policy: EgressPolicy): {
  timeoutMs: number
  maxResponseBytes: number
  rejectUnauthorized: boolean
} {
  return {
    timeoutMs: Math.max(250, policy.timeoutMs ?? DEFAULT_TIMEOUT_MS),
    maxResponseBytes: Math.max(1024, policy.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES),
    rejectUnauthorized: policy.rejectUnauthorized ?? true,
  }
}

/** Audit the validated pinned address via `policy.onAllow` right before dialing it. */
export function announcePinnedDial(policy: EgressPolicy, url: URL, pinned: PinnedAddress): void {
  policy.onAllow?.({ url: url.href, origin: url.origin, pinnedAddress: pinned.address })
}

/** Explicit or scheme-default TCP port of `url`. */
export function urlDialPort(url: URL): number {
  return url.port ? Number(url.port) : url.protocol === 'https:' ? 443 : 80
}

/** Copy of `headers` with `host` (from `url`) and `content-length` (from `body`) filled in when absent. */
function withHostAndContentLength(
  headers: HeaderBag,
  url: URL,
  body: Buffer | undefined,
): Record<string, string> {
  const out: Record<string, string> = { ...(headers ?? {}) }
  const has = (name: string) => Object.keys(out).some(k => k.toLowerCase() === name)
  if (!has('host')) out.host = url.host
  if (body && !has('content-length')) out['content-length'] = String(body.byteLength)
  return out
}

/**
 * Dial `target` over HTTP/1.1 through the pinned DNS lookup with preserved `Host` + TLS SNI.
 * `timeout` arms pre-connect; `req.setTimeout` only arms after 'connect' (blackholed SYNs hung >80s).
 */
export function requestPinnedHttp1(
  host: EgressGatewayHost,
  dial: PinnedHttp1Dial,
  onResponse: (res: IncomingMessage) => void,
): ClientRequest {
  const { url, hostname } = dial
  const isHttps = url.protocol === 'https:'
  return (isHttps ? host.httpsRequest : host.httpRequest)(
    {
      protocol: url.protocol,
      hostname,
      port: url.port || undefined,
      path: `${url.pathname}${url.search}`,
      method: dial.method,
      headers: withHostAndContentLength(dial.headers, url, dial.body),
      agent: false,
      timeout: dial.timeoutMs,
      lookup: createPinnedLookup(hostname, dial.addresses) as never,
      ...(isHttps
        ? {
            servername: !isIpLiteralHost(hostname) ? hostname : undefined,
            rejectUnauthorized: dial.rejectUnauthorized,
          }
        : {}),
    },
    onResponse,
  )
}

// ---------------------------------------------------------------------------
// Fetch-Shaped Dial (`egressFetch`, `egressFetchStream`)
// ---------------------------------------------------------------------------

/** The wait of one hop for its connection: the lookup, the TCP connection and the TLS handshake together. */
export interface ConnectWait {
  /** The caller's signal, which also ends once `policy.connectTimeoutMs` ran out before `over`. */
  readonly signal: AbortSignal
  /** The connection stands, or the hop failed: the limit no longer counts. */
  readonly over: () => void
}

/** Starts the wait. Without `policy.connectTimeoutMs`, `timeoutMs` alone bounds the dial, as part of the exchange. */
export function startConnectWait(policy: EgressPolicy, signal: AbortSignal): ConnectWait {
  const limitMs = policy.connectTimeoutMs
  if (limitMs === undefined) return { signal, over: () => {} }
  const clock = new AbortController()
  const timer = setTimeout(
    () => clock.abort(new Error(`Egress connection timed out after ${limitMs}ms.`)),
    limitMs,
  )
  return { signal: AbortSignal.any([signal, clock.signal]), over: () => clearTimeout(timer) }
}

/** One `fetch`-shaped dial and what its caller owns around it. */
interface PinnedFetchDial extends PinnedHttp1Dial {
  readonly maxResponseBytes: number
  readonly signal: AbortSignal
  /** The connection stands (over TLS: its handshake is done). */
  readonly onConnected: () => void
  /** `idle`: `timeoutMs` also bounds a silent body. `none`: only the wait for headers (a slow stream is not a fault). */
  readonly bodyTimeout: 'idle' | 'none'
  /** Throws to refuse the response on its status alone. */
  readonly admitStatus: (status: number) => void
  /** Shape of a request-level failure (reset / refused / TLS) before any response. */
  readonly transportFailure: (err: Error) => Error
  /** Runs exactly once: on failure, on a bodiless response, or when the body stream settled. */
  readonly release: () => void
}

/** Dial once and resolve at the response head; the body is a pull-driven stream of the decoded bytes. */
function dialPinnedFetch(host: EgressGatewayHost, dial: PinnedFetchDial): Promise<Response> {
  const { body, method, timeoutMs, maxResponseBytes, release } = dial
  const clock = new AbortController()
  const signal = AbortSignal.any([dial.signal, clock.signal])
  return new Promise<Response>((resolve, reject) => {
    /** `settled`: the dial failed, or its answer is handed out and only the body is still to come. */
    let phase: 'connect' | 'tls_handshake' | 'headers' | 'settled' = 'connect'
    const fail = (err: unknown) => {
      if (phase === 'settled') return
      phase = 'settled'
      signal.removeEventListener('abort', onAbort)
      release()
      req.destroy()
      reject(err)
    }
    const onAbort = () =>
      fail(signal.reason instanceof Error ? signal.reason : new Error('Egress request aborted.'))
    const onResponse = (res: IncomingMessage) => {
      if (phase === 'settled') return void res.destroy()
      try {
        const status = res.statusCode ?? 0
        assertPinnedPeer(res.socket, dial.addresses)
        dial.admitStatus(status)
        if (status < 200 || status > 599) {
          const unusable = new Error(
            `The answer has status ${status}, which is not one of 200 to 599.`,
          )
          return fail(stampWireFailure(unusable, 'unusable_status'))
        }
        const headers = responseHeadersFromRawHeaders(res.rawHeaders)
        const head = { status, statusText: res.statusMessage ?? '', headers }
        const settle = (response: Response) => {
          phase = 'settled'
          signal.removeEventListener('abort', onAbort)
          resolve(response)
        }
        if (isBodilessResponse(method, status)) {
          settle(new Response(null, head))
          release()
          res.destroy()
          return
        }
        const decoding = responseBodyDecoding(
          parseRawHeadersNullProto(res.rawHeaders)['content-encoding'],
        )
        if (decoding.kind === 'decoded') {
          headers.delete('content-encoding')
          headers.delete('content-length')
        }
        if (dial.bodyTimeout === 'none') req.setTimeout(0)
        const stream = openPullWireReadableStream({
          wire: res,
          decoding,
          maxBytes: maxResponseBytes,
          signal,
          label: 'Egress response',
          wireComplete: () => res.complete,
          cancelWire: () => req.destroy(),
          release,
        })
        settle(new Response(stream, head))
      } catch (err) {
        fail(err)
      }
    }
    const req = requestPinnedHttp1(host, dial, onResponse)
    const isHttps = dial.url.protocol === 'https:'
    req.once('socket', socket => {
      if (isHttps)
        socket.once('connect', () => {
          if (phase === 'connect') phase = 'tls_handshake'
        })
      socket.once(isHttps ? 'secureConnect' : 'connect', () => {
        if (phase !== 'settled') phase = 'headers'
        dial.onConnected()
      })
    })
    // Stays attached: a socket error after the response settled must never escape as an uncaught 'error'.
    req.on('error', err =>
      fail(
        dial.transportFailure(
          phase === 'tls_handshake' ? stampWireFailure(err, 'tls_failed') : err,
        ),
      ),
    )
    req.setTimeout(timeoutMs, () => {
      const late = new Error(`Egress request timed out after ${timeoutMs}ms.`)
      const unanswered = phase === 'headers' ? 'headers_timeout' : 'connect_timeout'
      clock.abort(stampWireFailure(late, phase === 'settled' ? 'body_timeout' : unanswered))
    })
    if (signal.aborted) return onAbort()
    signal.addEventListener('abort', onAbort, { once: true })
    if (body) req.write(body)
    req.end()
  })
}

/** One buffered hop of `egressFetch`: resolves once the whole body arrived. The caller owns redirects and the switch. */
export async function dialSinglePinnedHttp1(
  host: EgressGatewayHost,
  params: PinnedHttp1Dial & Pick<PinnedFetchDial, 'maxResponseBytes' | 'signal' | 'onConnected'>,
): Promise<Response> {
  const { status, statusText, headers, body } = await dialPinnedFetch(host, {
    ...params,
    bodyTimeout: 'idle',
    admitStatus: () => {},
    transportFailure: err => err,
    release: () => {},
  })
  if (body === null) return new Response(null, { status, statusText, headers })
  const chunks: Uint8Array[] = []
  for await (const chunk of body) chunks.push(chunk)
  return new Response(Buffer.concat(chunks), { status, statusText, headers })
}

/**
 * A request-level transport failure before any response (reset / refused / TLS / socket error) in WHATWG `fetch`'s
 * rejection contract, `TypeError('fetch failed', { cause })`: this transport returns a `fetch` `Response`, so its
 * callers classify a reset exactly like a `fetch()` one (the shared provider classifier reads errno codes only inside
 * that envelope; a bare node error would read as an untyped non-provider failure). Only Node's own errors of the request
 * come here: a refusal and a tripped kill switch reject the dial without it.
 */
function fetchTransportFailure(err: Error): Error {
  return new TypeError('fetch failed', { cause: err })
}

/** `egressFetchStream` transport (public contract documented on the `gateway.ts` export). */
export async function dialPinnedFetchStream(
  host: EgressGatewayHost,
  urlInput: string | URL,
  init: RequestInit,
  policy: EgressPolicy,
): Promise<Response> {
  host.warnIfEnvProxyEnabled()
  const { ks, tenantId } = host.resolveEgressKillSwitch(policy)
  ks.assertAllowed(tenantId)
  const method = (init.method ?? 'GET').toUpperCase()
  const headers = headersToRecord(init.headers)
  const body = await normalizeRequestBody(init.body)
  const ksBound = bindEgressKillSwitchSignal(ks, init.signal, tenantId)
  const connect = startConnectWait(policy, ksBound.signal)
  const release = () => {
    connect.over()
    ksBound.release()
  }
  let validated: { url: URL; hostname: string; addresses: PinnedAddress[] }
  try {
    validated = unwrapOrThrow(
      await untilAborted(resolveAndValidateHost(urlInput, policy, method), connect.signal),
      egressDeniedError,
    )
    ks.assertAllowed(tenantId)
  } catch (err) {
    release()
    throw err
  }
  const { url } = validated
  announcePinnedDial(policy, url, validated.addresses[0]!)
  return dialPinnedFetch(host, {
    ...validated,
    ...resolveEgressDialFloors(policy),
    method,
    headers,
    body,
    signal: connect.signal,
    onConnected: connect.over,
    bodyTimeout: 'none',
    admitStatus: status => {
      if (init.redirect !== 'error' || !isRedirectStatus(status)) return
      const reason = `Egress streaming request refused HTTP ${status} redirect.`
      policy.onDenied?.({ url: url.href, origin: url.origin, code: 'redirect_blocked', reason })
      throw new EgressDeniedError('redirect_blocked', reason)
    },
    transportFailure: fetchTransportFailure,
    release,
  })
}

// ---------------------------------------------------------------------------
// Recorded Exchange (`egressRawHttp1`, proxied / mTLS HTTP/1.1, loopback fixture)
// ---------------------------------------------------------------------------

/** One recorded HTTP/1.1 exchange over a request its caller opens. */
export interface Http1Exchange<TTls> {
  /** Create the request (not yet written); only called while `signal` is live. */
  readonly open: (onResponse: (res: IncomingMessage) => void) => ClientRequest
  readonly method: string
  readonly body: string | Buffer | undefined
  readonly signal: AbortSignal
  /** What an aborted exchange rejects with, given the phase the abort interrupted. */
  readonly abortReason: (signal: AbortSignal, phase: WirePhase) => unknown
  readonly read:
    | { readonly kind: 'skip' }
    | { readonly kind: 'capture'; readonly cap: number; readonly wholeBodyMaxBytes: number | null }
  readonly tlsOf: ((socket: TLSSocket) => TTls) | null
  /** The validated addresses `open` dials itself; `null`: a proxy, a unix socket or a fixture answers. */
  readonly pinned: readonly { readonly address: string }[] | null
  /** Transport label used in the abort / premature-close errors. */
  readonly label: string
}

/** Send one request and settle its response with the wire custody every Layer-1 reader carries. */
export function exchangeHttp1<TTls>(
  exchange: Http1Exchange<TTls>,
): Promise<EgressRawHttp1Response<TTls>> {
  const { method, signal, read, tlsOf } = exchange
  return new Promise((resolve, reject) => {
    // Before the request exists: Node would emit an async AbortError on a request nobody listens to yet.
    if (signal.aborted) return reject(exchange.abortReason(signal, 'headers'))
    let done = false
    let phase: WirePhase = 'headers'
    let decoder: Duplex | undefined
    /** The response whose body reader owns the outcome of every later wire failure. */
    let reading: IncomingMessage | null = null
    const finish = () => {
      done = true
      signal.removeEventListener('abort', onAbort)
    }
    const fail = (err: unknown) => {
      if (done) return
      finish()
      decoder?.destroy()
      req.destroy()
      reject(err)
    }
    const onAbort = () => fail(exchange.abortReason(signal, phase))
    const onResponse = (res: IncomingMessage) => {
      if (done) return void res.destroy()
      try {
        phase = 'body'
        if (exchange.pinned !== null) assertPinnedPeer(res.socket, exchange.pinned)
        const status = res.statusCode ?? 0
        const headers = parseRawHeadersNullProto(res.rawHeaders)
        const tls = tlsOf && res.socket instanceof TLSSocket ? tlsOf(res.socket) : undefined
        const egressIp = socketEgressIp(res.socket)
        const custody = {
          ...rawHeaderCustody(res.rawHeaders, headers),
          ...(tls !== undefined ? { tls } : {}),
          ...(egressIp ? { egressIp } : {}),
        }
        if (read.kind === 'skip') {
          finish()
          const unread = {
            body: '',
            rawBytes: Buffer.alloc(0),
            bodyBytes: 0,
            bodyTruncated: false,
          } satisfies CompleteOrTruncatedBody
          resolve({ status, headers, ...unread, ...custody })
          res.destroy()
          return
        }
        readCappedResponseBody({
          wire: res,
          exchange: { method, status },
          headers,
          cap: read.cap,
          wholeBodyMaxBytes: read.wholeBodyMaxBytes,
          label: exchange.label,
          isDone: () => done,
          wireComplete: () => res.complete,
          cancelWire: () => res.destroy(),
          trailers: () => res.trailers,
          trackDecomp: stream => {
            decoder = stream
          },
          settle: body => {
            finish()
            resolve({ status, ...body, ...custody })
          },
          fail,
        })
        reading = res
      } catch (err) {
        fail(err)
      }
    }
    const req = exchange.open(onResponse)
    // Stays attached: `fail` is idempotent, so no late 'error' can escape. Node reports a mid-body socket reset on the
    // request alone; the body reader sees it first, so a cut event stream keeps the units it already dispatched.
    req.on('error', err => {
      if (!done) reading?.emit('error', err)
      fail(err)
    })
    signal.addEventListener('abort', onAbort, { once: true })
    if (exchange.body !== undefined) req.write(exchange.body)
    req.end()
  })
}

/** `egressRawHttp1` transport (public contract documented on the `gateway.ts` export). */
export async function dialPinnedRawHttp1<TTls = unknown>(
  host: EgressGatewayHost,
  url: URL,
  address: { address: string; family?: number },
  options: EgressRawHttp1Options<TTls>,
): Promise<EgressRawHttp1Response<TTls>> {
  host.warnIfEnvProxyEnabled()
  const { ks, tenantId } = host.resolveEgressKillSwitch(options)
  const floor = { ks, tenantId, address: address.address, signal: options.signal }
  return withEgressFloor(floor, async signal => {
    const { socketPath, extractTls } = options
    if (socketPath !== undefined && (url.protocol !== 'http:' || !isAbsolute(socketPath))) {
      throw new EgressDeniedError(
        'scheme_blocked',
        'Unix-socket egress requires plain http: and an absolute socket path.',
      )
    }
    const hostname = stripBracketsAndZone(url.hostname)
    const family = address.family === 4 || address.family === 6 ? address.family : undefined
    const method = options.method ?? 'GET'
    const headers: Record<string, string> = { ...(options.headers ?? {}) }
    if (!Object.keys(headers).some(k => k.toLowerCase() === 'host')) headers.Host = url.host
    const request = {
      ...(socketPath !== undefined
        ? { socketPath }
        : {
            hostname: stripBracketsAndZone(address.address),
            ...(family ? { family } : {}),
            port: urlDialPort(url),
          }),
      path: originFormOf(url, options.rawPath),
      method,
      agent: false,
      signal,
      headers,
    }
    return exchangeHttp1<TTls>({
      pinned: socketPath === undefined ? [address] : null,
      open: onResponse =>
        url.protocol === 'https:'
          ? host.httpsRequest(
              {
                ...request,
                servername: !isIpLiteralHost(hostname) ? hostname : undefined,
                rejectUnauthorized: options.rejectUnauthorized ?? true,
              },
              onResponse,
            )
          : host.httpRequest(request, onResponse),
      method,
      body: options.body,
      signal,
      abortReason: ({ reason }) => reason ?? new Error('HTTP/1.1 egress request aborted.'),
      read:
        (options.readBody ?? false)
          ? {
              kind: 'capture',
              cap: Math.max(1, options.maxBodyBytes ?? DEFAULT_MAX_RESPONSE_BYTES),
              wholeBodyMaxBytes: options.wholeBodyMaxBytes ?? null,
            }
          : { kind: 'skip' },
      tlsOf: extractTls ? socket => extractTls(socket, hostname) : null,
      label: 'HTTP/1.1 response',
    })
  })
}
