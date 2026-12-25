/**
 * `EgressGateway` streaming pinned-IP HTTP/1.1 fetch (`egressFetchStream`) for SSE and
 * long-lived responses.
 */
import type { ClientRequest, IncomingMessage } from 'node:http'
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import { resolveAndValidateHost } from './gateway-address.ts'
import {
  bindEgressKillSwitchSignal,
  headersToRecord,
  isBodilessResponse,
  isRedirectStatus,
  normalizeRequestBody,
  parseRawHeadersNullProto,
  responseBodyDecoding,
  responseHeadersFromRawHeaders,
  unsupportedContentEncodingError,
} from './gateway-headers.ts'
import type { ResponseBodyDecoding } from './gateway-headers.ts'
import { announcePinnedDial, requestPinnedHttp1, resolveEgressDialFloors } from './gateway-http1.ts'
import { EgressDeniedError } from './gateway-types.ts'
import type { EgressGatewayHost, PinnedAddress } from './gateway-types.ts'
import type { EgressPolicy } from './gateway.ts'

/**
 * A request-level transport failure before any response (reset / refused / TLS / socket error) in WHATWG `fetch`'s
 * rejection contract, `TypeError('fetch failed', { cause })`: this transport returns a `fetch` `Response`, so its
 * callers classify a reset exactly like a `fetch()` one (the shared provider classifier reads errno codes only inside
 * that envelope; a bare node error would read as an untyped non-provider failure). Kovo's own refusals pass unchanged.
 */
function fetchTransportFailure(err: Error): Error {
  if (err instanceof EgressDeniedError || err instanceof KillSwitchTrippedError) return err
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

  const { timeoutMs, maxResponseBytes, rejectUnauthorized } = resolveEgressDialFloors(policy)
  const method = (init.method ?? 'GET').toUpperCase()
  const headers = headersToRecord(init.headers)
  const body = await normalizeRequestBody(init.body)
  const ksBound = bindEgressKillSwitchSignal(ks, init.signal, tenantId)
  const signal = ksBound.signal

  let validated: { url: URL; hostname: string; addresses: PinnedAddress[] }
  try {
    validated = await resolveAndValidateHost(urlInput, policy, method)
    ks.assertAllowed(tenantId)
  } catch (err) {
    ksBound.release()
    throw err
  }
  announcePinnedDial(policy, validated.url, validated.addresses[0]!)

  return await new Promise<Response>((resolve, reject) => {
    let headersSettled = false
    const finishHeaders = (err: unknown, value?: Response) => {
      if (headersSettled) return
      headersSettled = true
      if (err) {
        signal.removeEventListener('abort', onAbort)
        ksBound.release()
        reject(err)
      } else {
        resolve(value!)
      }
    }

    const req = requestPinnedHttp1(
      host,
      { ...validated, method, headers, body, timeoutMs, rejectUnauthorized },
      res => {
        try {
          const status = res.statusCode ?? 0
          if (init.redirect === 'error' && isRedirectStatus(status)) {
            const err = new EgressDeniedError(
              'redirect_blocked',
              `Egress streaming request refused HTTP ${status} redirect.`,
            )
            policy.onDenied?.({
              url: validated.url.href,
              origin: validated.url.origin,
              code: 'redirect_blocked',
              reason: err.message,
            })
            req.destroy(err)
            finishHeaders(err)
            return
          }

          const respHeaders = responseHeadersFromRawHeaders(res.rawHeaders)
          if (isBodilessResponse(method, status)) {
            signal.removeEventListener('abort', onAbort)
            ksBound.release()
            finishHeaders(
              null,
              new Response(null, {
                status,
                statusText: res.statusMessage ?? '',
                headers: respHeaders,
              }),
            )
            res.destroy()
            return
          }

          const decoding = responseBodyDecoding(
            parseRawHeadersNullProto(res.rawHeaders)['content-encoding'],
          )
          if (decoding.kind === 'decoded') {
            respHeaders.delete('content-encoding')
            respHeaders.delete('content-length')
          }

          const readable = createPinnedBodyStream({
            req,
            res,
            decoding,
            signal,
            onAbort,
            ksBound,
            maxResponseBytes,
          })

          finishHeaders(
            null,
            new Response(readable, {
              status,
              statusText: res.statusMessage ?? '',
              headers: respHeaders,
            }),
          )
        } catch (err) {
          req.destroy()
          finishHeaders(err)
        }
      },
    )

    req.setTimeout(timeoutMs, () => {
      const err = new Error(`Egress streaming request timed out after ${timeoutMs}ms.`)
      req.destroy(err)
      finishHeaders(err)
    })
    req.on('error', err => finishHeaders(fetchTransportFailure(err)))

    const onAbort = () => {
      const reason =
        signal.reason instanceof Error
          ? signal.reason
          : new Error('Egress streaming request aborted.')
      req.destroy(reason)
      finishHeaders(reason)
    }
    if (signal.aborted) {
      onAbort()
      return
    }
    signal.addEventListener('abort', onAbort, { once: true })

    if (body) req.write(body)
    req.end()
  })
}

/**
 * Response body stream for `dialPinnedFetchStream`: enforces `maxResponseBytes`, follows the
 * caller abort signal, and releases the kill-switch binding on every terminal path.
 */
function createPinnedBodyStream(flow: {
  req: ClientRequest
  res: IncomingMessage
  decoding: ResponseBodyDecoding
  signal: AbortSignal
  onAbort: () => void
  ksBound: ReturnType<typeof bindEgressKillSwitchSignal>
  maxResponseBytes: number
}): ReadableStream<Uint8Array> {
  const { req, res, decoding, signal, onAbort, ksBound, maxResponseBytes } = flow
  const decoder = decoding.kind === 'decoded' ? decoding.decoder : undefined
  const source: NodeJS.ReadableStream = decoder ?? res
  let streamClosed = false
  let totalBytes = 0
  return new ReadableStream<Uint8Array>({
    start(controller) {
      const cleanup = () => {
        signal.removeEventListener('abort', onStreamAbort)
        ksBound.release()
      }
      const failStream = (err: unknown) => {
        if (streamClosed) return
        streamClosed = true
        decoder?.destroy()
        req.destroy()
        try {
          controller.error(err)
        } catch {
          /* ignore */
        }
        cleanup()
      }
      const onStreamAbort = () => {
        const reason =
          signal.reason instanceof Error ? signal.reason : new Error('Egress stream aborted.')
        failStream(reason)
      }
      if (signal.aborted) {
        onStreamAbort()
        return
      }
      signal.removeEventListener('abort', onAbort)
      signal.addEventListener('abort', onStreamAbort, { once: true })

      if (decoding.kind === 'decoded') decoding.pipeFrom(res, failStream)

      source.on('data', (chunk: Buffer) => {
        try {
          if (streamClosed) return
          if (decoding.kind === 'unsupported') {
            failStream(unsupportedContentEncodingError(decoding.contentEncoding))
            return
          }
          totalBytes += chunk.byteLength
          if (totalBytes > maxResponseBytes) {
            const err = new EgressDeniedError(
              'response_too_large',
              `Egress streaming response exceeded the ${maxResponseBytes}-byte size limit.`,
            )
            failStream(err)
            return
          }
          try {
            controller.enqueue(new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength))
          } catch {
            streamClosed = true
            decoder?.destroy()
            req.destroy()
            cleanup()
          }
        } catch (err) {
          failStream(err)
        }
      })
      source.once('end', () => {
        try {
          if (streamClosed) return
          streamClosed = true
          try {
            controller.close()
          } catch {
            /* ignore */
          }
          cleanup()
        } catch (err) {
          failStream(err)
        }
      })
      source.once('error', err => failStream(err))
      res.once('aborted', () =>
        failStream(new Error('Egress streaming response aborted mid-body.')),
      )
      res.once('close', () => {
        if (!streamClosed && !res.complete) {
          failStream(new Error('Egress streaming response closed prematurely mid-body.'))
        }
      })
      if (source !== res) {
        res.once('error', err => failStream(err))
      }
    },
    cancel() {
      streamClosed = true
      signal.removeEventListener('abort', onAbort)
      decoder?.destroy()
      req.destroy()
      ksBound.release()
    },
  })
}
