/**
 * `EgressGateway` pinned-IP HTTP/1.1 dialers: the buffered single-hop dial behind `egressFetch`
 * and the `RequestBroker` raw transport hook behind `egressRawHttp1`.
 */
import type { ClientRequest, IncomingHttpHeaders, IncomingMessage } from 'node:http'
import type { Socket } from 'node:net'
import { isAbsolute } from 'node:path'
import type { Duplex } from 'node:stream'
import { TLSSocket } from 'node:tls'
import { assertNever } from '../../../shared/run-status.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { isIpLiteralHost } from '../../public-suffix.ts'
import {
  createPinnedLookup,
  isMetadataOrLinkLocalAddress,
  stripBracketsAndZone,
} from './gateway-address.ts'
import {
  bindEgressKillSwitchSignal,
  cloneNullProtoHeaders,
  killSwitchAwareEgressError,
  DEFAULT_MAX_RESPONSE_BYTES,
  DEFAULT_TIMEOUT_MS,
  isBodilessResponse,
  parseRawHeadersNullProto,
  responseBodyDecoding,
  responseHeadersFromRawHeaders,
  unsupportedContentEncodingError,
} from './gateway-headers.ts'
import { readBoundedStreamBody, streamBodyCodecOf } from './gateway-sse.ts'
import type { SseCaptureSummary } from './gateway-sse.ts'
import { EgressDeniedError, HEADER_VALUE_CEILING_CHARS, socketEgressIp } from './gateway-types.ts'
import type {
  EgressGatewayHost,
  EgressRawHttp1Response,
  PinnedAddress,
  ResponseHeaderCustody,
} from './gateway-types.ts'
import type { RaceBarrierSlot } from './gateway-race-barrier.ts'
import type { EgressPolicy, EgressRawHttp1Options } from './gateway.ts'

const RAW_WIRE_PATH_BY_URL = new WeakMap<URL, string>()

/** Node `http.request` accepts only `\u0021-\u00ff` request-target bytes (else `ERR_UNESCAPED_CHARACTERS` on write). */
const isValidRawWirePath = (rawPath: string): boolean =>
  rawPath.startsWith('/') && !rawPath.startsWith('//') && !/[^\u0021-\u00ff]/.test(rawPath)

/**
 * Bind an admission-approved raw wire request-target to an ephemeral per-hop `URL` instance.
 * Consumed strictly by the pinned H1, proxied H1, and H2 wire writers (never leaks across `new URL` redirects).
 */
export function bindRawWirePath(url: URL, rawPath: string): URL {
  if (!isValidRawWirePath(rawPath)) {
    throw new Error(
      'Raw wire path must be a single-slash origin-form path of visible \\u0021-\\u00ff characters.',
    )
  }
  RAW_WIRE_PATH_BY_URL.set(url, rawPath)
  return url
}

/** Read the admission-bound raw wire request-target for `url`, or `undefined` when absent. */
export function rawWirePathOf(url: URL): string | undefined {
  const raw = RAW_WIRE_PATH_BY_URL.get(url)
  return raw !== undefined && isValidRawWirePath(raw) ? raw : undefined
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
  parsed: Readonly<Record<string, string | readonly string[] | undefined>>,
): ResponseHeaderCustody {
  let locationCount = 0
  let headerTruncated = false
  let setCookieLineTruncated = false
  for (let i = 0; i + 1 < rawPairs.length; i += 2) {
    const name = rawPairs[i]!.toLowerCase()
    if (name === 'location') locationCount += 1
    if (rawPairs[i + 1]!.length <= HEADER_VALUE_CEILING_CHARS) continue
    headerTruncated = true
    if (name === 'set-cookie') setCookieLineTruncated = true
  }
  for (const v of Object.values(parsed)) {
    if (v === undefined) continue
    const joined = typeof v === 'string' ? v : v.join(', ')
    if (joined.length > HEADER_VALUE_CEILING_CHARS) headerTruncated = true
  }
  return { locationCount, headerTruncated, setCookieLineTruncated }
}

/** Capped, decompressed body of one HTTP response (shared by every Layer-1 reader). */
export interface CappedResponseBody {
  body: string
  /** Exact capped post-decompression bytes; `body` is their UTF-8 decoding. */
  rawBytes: Buffer
  bodyBytes: number
  bodyTruncated: boolean
  headers: IncomingHttpHeaders
  /** Response trailer fields (H1 chunked trailer section / H2 trailing HEADERS); `{}` when none or the body was cut. */
  trailers: IncomingHttpHeaders
  /** Bounded `text/event-stream` capture outcome (`gateway-sse.ts`); set only on event-stream bodies. */
  sseCapture?: SseCaptureSummary
  /**
   * The whole decoded body behind a cut capture, for a browser page to load: never evidence (`bodyTruncated` is true).
   * Absent when the capture is whole, was not asked for (`wholeBodyMaxBytes`) or the body is past that limit too.
   */
  wholeBytes?: Buffer
}

/** Wire + settle-once hooks for {@link readCappedResponseBody}; the caller owns settlement state. */
export interface CappedBodyRead {
  /** Raw wire stream (h2 stream or H1 `IncomingMessage`); emits `aborted` / `close` / `error`. */
  wire: NodeJS.ReadableStream
  headers: IncomingHttpHeaders
  cap: number
  /** Read past `cap` to deliver the whole body beside the cut capture, up to this many bytes; `null` = stop at `cap`. */
  wholeBodyMaxBytes: number | null
  /** Transport label used in the abort / premature-close errors. */
  label: string
  isDone: () => boolean
  /** True once the wire delivered its whole body (otherwise `close` is a premature-close failure). */
  wireComplete: () => boolean
  /** Stop reading the wire once the cap is hit. */
  cancelWire: () => void
  /** The wire's trailer fields once it ended (H1 `res.trailers`; H2 the stream's `'trailers'` event, else `{}`). */
  trailers: () => IncomingHttpHeaders
  trackDecomp?: (stream: Duplex | undefined) => void
  /** Settle with the body; must mark the read done. */
  settle: (body: CappedResponseBody) => void
  fail: (err: unknown) => void
}

/**
 * Single bounded body reader for every Layer-1 transport (`R2-H-19`): decodes content-encoding, captures at most `cap`
 * bytes losslessly (a cap hit settles `bodyTruncated: true` instead of failing), and fails closed on abort /
 * premature close. With `wholeBodyMaxBytes` it reads on past `cap` and hands the whole body over as `wholeBytes`; the
 * capture itself stays the same cut prefix. A body in an unsupported content coding settles as an empty cut capture (its
 * `content-encoding` header kept): unreadable bytes are never evidence. A charset mislabeled as a coding (`utf-8`) names
 * no transform, so its body reads as sent. A streaming body (`text/event-stream`, NDJSON) takes the bounded capture
 * ({@link readBoundedStreamBody}).
 */
export function readCappedResponseBody(read: CappedBodyRead): void {
  const decoding = responseBodyDecoding(read.headers['content-encoding'])
  const streamCodec = streamBodyCodecOf(read.headers)
  if (streamCodec !== null && decoding.kind !== 'unsupported') {
    return readBoundedStreamBody(read, streamCodec, decoding)
  }
  const { wire, headers, cap, label, isDone } = read
  const decoder = decoding.kind === 'decoded' ? decoding.decoder : undefined
  read.trackDecomp?.(decoder)
  const source: NodeJS.ReadableStream = decoder ?? wire
  // Limit 0 cuts an unsupported body at its first byte; one with no bytes at all still ends as a whole empty body.
  const readLimit = decoding.kind === 'unsupported' ? 0 : Math.max(cap, read.wholeBodyMaxBytes ?? 0)
  const chunks: Buffer[] = []
  let total = 0
  /** The wire was cancelled at `readLimit`: what was read is a prefix of the body. */
  let cancelled = false
  const fail = (err: unknown) => {
    if (isDone()) return
    decoder?.destroy()
    read.fail(err)
  }
  const finish = () => {
    if (isDone()) return
    try {
      const outHeaders = cloneNullProtoHeaders(headers)
      if (decoder) {
        delete outHeaders['content-encoding']
        delete outHeaders['content-length']
      }
      const truncated = cancelled || total > cap
      const bodyBytes = Math.min(total, cap)
      const rawBytes = Buffer.concat(chunks, bodyBytes)
      read.settle({
        body: rawBytes.toString('utf8'),
        rawBytes,
        bodyBytes,
        bodyTruncated: truncated,
        headers: outHeaders,
        trailers: truncated ? {} : cloneNullProtoHeaders(read.trailers()),
        ...(truncated && !cancelled ? { wholeBytes: Buffer.concat(chunks, total) } : {}),
      })
    } catch (err) {
      fail(err)
    }
  }
  const finishOrFail = (err: unknown) => (cancelled ? finish() : fail(err))
  if (decoding.kind === 'decoded') {
    decoding.pipeFrom(wire, err => {
      if (!isDone()) finishOrFail(err)
    })
  }
  source.on('data', (chunk: Buffer) => {
    if (isDone()) return
    if (total + chunk.length <= readLimit) {
      chunks.push(chunk)
      total += chunk.length
      return
    }
    if (total < readLimit) chunks.push(chunk.subarray(0, readLimit - total))
    total = readLimit
    cancelled = true
    decoder?.destroy()
    try {
      read.cancelWire()
    } catch (err) {
      // The capped body is already complete; a wire that refuses cancellation only loses the tail it never needed.
      void err
    }
    finish()
  })
  source.once('end', finish)
  source.once('error', finishOrFail)
  if (source !== wire) wire.once('error', finishOrFail)
  wire.once('aborted', () => finishOrFail(new Error(`${label} aborted mid-body.`)))
  wire.once('close', () => {
    if (!cancelled && !read.wireComplete()) fail(new Error(`${label} closed prematurely mid-body.`))
    else if (cancelled) finish()
  })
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
// Buffered Single-Hop Dial (`egressFetch`)
// ---------------------------------------------------------------------------

export async function dialSinglePinnedHttp1(
  host: EgressGatewayHost,
  params: PinnedHttp1Dial & { maxResponseBytes: number; signal: AbortSignal },
): Promise<Response> {
  const { body, method, timeoutMs, maxResponseBytes, signal } = params
  return await new Promise<Response>((resolve, reject) => {
    let settled = false
    const finish = (err: unknown, value?: Response) => {
      if (settled) return
      settled = true
      signal.removeEventListener('abort', onAbort)
      if (err) reject(err)
      else resolve(value!)
    }

    const req = requestPinnedHttp1(host, params, res => {
      try {
        const status = res.statusCode ?? 0
        const statusText = res.statusMessage ?? ''
        const headers = responseHeadersFromRawHeaders(res.rawHeaders)
        if (isBodilessResponse(method, status)) {
          finish(null, new Response(null, { status, statusText, headers }))
          res.destroy()
          return
        }
        const decoding = responseBodyDecoding(
          parseRawHeadersNullProto(res.rawHeaders)['content-encoding'],
        )
        const decoder = decoding.kind === 'decoded' ? decoding.decoder : undefined
        const source: NodeJS.ReadableStream = decoder ?? res
        const failBody = (err: unknown) => {
          // Settle first: destroying the request emits `aborted`, which must not replace the real cause.
          finish(err)
          decoder?.destroy()
          req.destroy()
        }
        if (decoding.kind === 'decoded') {
          headers.delete('content-encoding')
          headers.delete('content-length')
          decoding.pipeFrom(res, failBody)
        }
        const chunks: Buffer[] = []
        let total = 0
        source.on('data', (chunk: Buffer) => {
          if (settled) return
          try {
            if (decoding.kind === 'unsupported') {
              failBody(unsupportedContentEncodingError(decoding.contentEncoding))
              return
            }
            total += chunk.byteLength
            if (total > maxResponseBytes) {
              failBody(
                new EgressDeniedError(
                  'response_too_large',
                  `Egress response exceeded the ${maxResponseBytes}-byte size limit.`,
                ),
              )
              return
            }
            chunks.push(chunk)
          } catch (err) {
            failBody(err)
          }
        })
        source.on('end', () => {
          try {
            finish(null, new Response(Buffer.concat(chunks), { status, statusText, headers }))
          } catch (err) {
            failBody(err)
          }
        })
        source.on('error', failBody)
        if (source !== res) res.on('error', failBody)
        res.once('aborted', () => finish(new Error('Egress HTTP/1.1 response aborted mid-body.')))
        res.once('close', () => {
          if (!settled && !res.complete) {
            finish(new Error('Egress HTTP/1.1 response closed prematurely mid-body.'))
          }
        })
      } catch (err) {
        req.destroy()
        finish(err)
      }
    })

    req.setTimeout(timeoutMs, () => {
      const err = new Error(`Egress request timed out after ${timeoutMs}ms.`)
      req.destroy(err)
      finish(err)
    })
    req.on('error', err => finish(err))

    const onAbort = () => {
      const reason =
        signal.reason instanceof Error ? signal.reason : new Error('Egress request aborted.')
      req.destroy(reason)
      finish(reason)
    }
    if (signal.aborted) {
      onAbort()
      return
    }
    signal.addEventListener('abort', onAbort, { once: true })
    req.on('close', () => signal.removeEventListener('abort', onAbort))

    if (body) req.write(body)
    req.end()
  })
}

// ---------------------------------------------------------------------------
// Raw Transport Hook (`egressRawHttp1`)
// ---------------------------------------------------------------------------

/**
 * When the dial writes its request: `immediate` (the ordinary hop), or `race_barrier` (one arm of a two-phase
 * synchronized burst, `gateway-race-barrier.ts`): warm the socket, flush all but the final body byte, and hold that
 * tail (a bodyless request holds its whole request) until the barrier releases every arm in one synchronous turn.
 */
export type Http1WireRelease =
  | { readonly kind: 'immediate' }
  | { readonly kind: 'race_barrier'; readonly slot: RaceBarrierSlot }

/** Fires `onWarm` once `socket` finished its TCP connect and (TLS) handshake. */
function whenSocketWarm(socket: Socket, onWarm: () => void): void {
  if (socket instanceof TLSSocket) {
    const protocol = socket.getProtocol()
    if (protocol !== null && protocol !== 'unknown') onWarm()
    else socket.once('secureConnect', onWarm)
    return
  }
  if (socket.connecting) socket.once('connect', onWarm)
  else onWarm()
}

/** Phase 1 of a race-barrier arm: warm the socket, flush the request minus its held tail, then arrive. */
function holdTailAtBarrier(
  req: ClientRequest,
  body: string | Buffer | undefined,
  slot: RaceBarrierSlot,
  isFinished: () => boolean,
): void {
  const bytes =
    body === undefined ? undefined : Buffer.isBuffer(body) ? body : Buffer.from(body, 'utf8')
  // A tail that cannot be written fails this arm alone: every other arm is already released in the same turn.
  const releaseTail = (tail: Buffer | undefined) => () => {
    if (isFinished()) return
    try {
      req.end(tail)
    } catch (err) {
      req.destroy(err instanceof Error ? err : new Error(String(err)))
    }
  }
  req.once('socket', socket => {
    whenSocketWarm(socket, () => {
      if (isFinished()) return
      if (bytes === undefined || bytes.byteLength === 0) {
        slot.arrive({ heldTail: 'whole_request', release: releaseTail(bytes) })
        return
      }
      // The write callback fires once the prefix (headers + all but the last body byte) is flushed to the socket; a
      // write error fails the arm through the request's 'error' listener, which aborts the barrier.
      req.write(bytes.subarray(0, bytes.byteLength - 1), err => {
        if (err || isFinished()) return
        slot.arrive({
          heldTail: 'last_body_byte',
          release: releaseTail(bytes.subarray(bytes.byteLength - 1)),
        })
      })
    })
  })
}

/** `egressRawHttp1` transport (public contract documented on the `gateway.ts` export). */
export async function dialPinnedRawHttp1<TTls = unknown>(
  host: EgressGatewayHost,
  url: URL,
  address: { address: string; family?: number },
  options: EgressRawHttp1Options<TTls>,
  wireRelease: Http1WireRelease,
): Promise<EgressRawHttp1Response<TTls>> {
  host.warnIfEnvProxyEnabled()
  const { ks, tenantId } = host.resolveEgressKillSwitch(options)
  ks.assertAllowed(tenantId)

  const pinnedIp = stripBracketsAndZone(address.address)
  if (!pinnedIp || isMetadataOrLinkLocalAddress(pinnedIp)) {
    throw new EgressDeniedError(
      'metadata_blocked',
      `Egress address "${address.address}" is a link-local/cloud-metadata endpoint; never permitted.`,
    )
  }

  const socketPath = options.socketPath
  if (socketPath !== undefined && (url.protocol !== 'http:' || !isAbsolute(socketPath))) {
    throw new EgressDeniedError(
      'scheme_blocked',
      'Unix-socket egress requires plain http: and an absolute socket path.',
    )
  }

  const ksBound = bindEgressKillSwitchSignal(ks, options.signal, tenantId)
  const signal = ksBound.signal

  try {
    return await new Promise<EgressRawHttp1Response<TTls>>((resolve, reject) => {
      const isHttps = url.protocol === 'https:'
      const port = urlDialPort(url)
      const method = options.method ?? 'GET'
      const readBody = options.readBody ?? false
      const cap = Math.max(1, options.maxBodyBytes ?? DEFAULT_MAX_RESPONSE_BYTES)
      const headers: Record<string, string> = { ...(options.headers ?? {}) }
      if (!Object.keys(headers).some(k => k.toLowerCase() === 'host')) {
        headers.Host = url.host
      }
      const hostname = stripBracketsAndZone(url.hostname)

      let finished = false
      let activeDecoder: Duplex | null = null
      let activeRes: IncomingMessage | null = null

      const cleanupListeners = () => {
        signal.removeEventListener('abort', onAbort)
      }

      const fail = (err: unknown) => {
        if (finished) return
        finished = true
        cleanupListeners()
        try {
          activeDecoder?.destroy()
        } catch {
          /* ignore */
        }
        try {
          activeRes?.destroy()
        } catch {
          /* ignore */
        }
        try {
          req.destroy()
        } catch {
          /* ignore */
        }
        reject(err)
      }

      const onResponse = (res: IncomingMessage) => {
        try {
          activeRes = res
          const tls =
            options.extractTls && res.socket instanceof TLSSocket
              ? options.extractTls(res.socket, hostname)
              : undefined
          const egressIp = socketEgressIp(res.socket) ?? null
          const parsedHeaders = parseRawHeadersNullProto(res.rawHeaders)
          const headerCustody = rawHeaderCustody(res.rawHeaders, parsedHeaders)
          if (!readBody || method === 'HEAD') {
            if (!finished) {
              finished = true
              cleanupListeners()
              resolve({
                status: res.statusCode ?? 0,
                headers: parsedHeaders,
                body: '',
                bodyBytes: 0,
                bodyTruncated: false,
                rawBytes: Buffer.alloc(0),
                ...headerCustody,
                ...(tls !== undefined ? { tls } : {}),
                ...(egressIp ? { egressIp } : {}),
              })
            }
            res.destroy()
            return
          }

          readCappedResponseBody({
            wire: res,
            headers: parsedHeaders,
            cap,
            wholeBodyMaxBytes: options.wholeBodyMaxBytes ?? null,
            label: 'HTTP/1.1 response',
            isDone: () => finished,
            wireComplete: () => res.complete,
            cancelWire: () => res.destroy(),
            trailers: () => res.trailers,
            trackDecomp: decoder => {
              activeDecoder = decoder ?? null
            },
            settle: read => {
              finished = true
              cleanupListeners()
              resolve({
                status: res.statusCode ?? 0,
                ...read,
                ...headerCustody,
                ...(tls !== undefined ? { tls } : {}),
                ...(egressIp ? { egressIp } : {}),
              })
            },
            fail,
          })
        } catch (err) {
          fail(err)
        }
      }

      // Reject an already-aborted signal before `http.request` exists: Node would otherwise emit an
      // async AbortError on a request with no 'error' listener (uncaughtException).
      if (signal.aborted) {
        finished = true
        reject(signal.reason ?? new Error('HTTP/1.1 egress request aborted.'))
        return
      }
      const family = address.family === 4 || address.family === 6 ? address.family : undefined
      const requestPath = rawWirePathOf(url) ?? `${url.pathname}${url.search}`
      const req = isHttps
        ? host.httpsRequest(
            {
              hostname: pinnedIp,
              ...(family ? { family } : {}),
              servername: !isIpLiteralHost(hostname) ? hostname : undefined,
              port,
              path: requestPath,
              method,
              agent: false,
              rejectUnauthorized: options.rejectUnauthorized ?? true,
              signal,
              headers,
            },
            onResponse,
          )
        : host.httpRequest(
            {
              ...(socketPath !== undefined
                ? { socketPath }
                : { hostname: pinnedIp, ...(family ? { family } : {}), port }),
              path: requestPath,
              method,
              agent: false,
              signal,
              headers,
            },
            onResponse,
          )

      // `on` + attached before any abort/destroy path: fail() is idempotent, so no 'error' can escape.
      req.on('error', err => fail(err))
      const onAbort = () => {
        fail(signal.reason ?? new Error('HTTP/1.1 egress request aborted.'))
      }
      if (signal.aborted) {
        onAbort()
        return
      }
      signal.addEventListener('abort', onAbort, { once: true })

      switch (wireRelease.kind) {
        case 'immediate':
          if (options.body !== undefined) req.write(options.body)
          req.end()
          break
        case 'race_barrier':
          holdTailAtBarrier(req, options.body, wireRelease.slot, () => finished)
          break
        default:
          assertNever(wireRelease, 'HTTP/1.1 wire release')
      }
    })
  } catch (err) {
    throw killSwitchAwareEgressError(ks, tenantId, ksBound.signal, err)
  } finally {
    ksBound.release()
  }
}
