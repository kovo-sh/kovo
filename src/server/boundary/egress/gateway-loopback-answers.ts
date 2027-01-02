/** The loopback proxy's own answers: a refused request, a refused `CONNECT`, and the `502` of a failed upstream. */
import type { ServerResponse } from 'node:http'
import type { Duplex } from 'node:stream'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { OWN_ANSWER_HEADER, type OwnAnswerReason } from './gateway-headers.ts'

export function writeProxyErrorResponse(
  res: ServerResponse,
  status: number,
  code: string,
  message: string,
  extraHeaders?: HeaderBag,
): void {
  if (res.headersSent) {
    res.destroy()
    return
  }
  res.writeHead(status, {
    'content-type': 'text/plain; charset=utf-8',
    'x-kovo-egress-denied': code,
    connection: 'close',
    ...(extraHeaders ?? {}),
  })
  res.end(message)
}

export function writeConnectError(
  socket: Duplex,
  status: number,
  statusText: string,
  code: string,
  extraHeaders?: HeaderBag,
): void {
  if (socket.destroyed || !socket.writable) return
  try {
    const extra = Object.entries(extraHeaders ?? {})
      .map(([k, v]) => `${k}: ${v}\r\n`)
      .join('')
    socket.end(
      `HTTP/1.1 ${status} ${statusText}\r\n` +
        `X-Kovo-Egress-Denied: ${code}\r\n` +
        extra +
        'Connection: close\r\n\r\n',
    )
  } catch {
    socket.destroy()
  }
}

/** The proxy's own `502` for a request it let out that got no whole answer, marked as its own with the reason. */
export function writeOwnAnswer(res: ServerResponse, why: OwnAnswerReason, message: string): void {
  writeProxyErrorResponse(res, 502, 'upstream_error', message, { [OWN_ANSWER_HEADER]: why })
}
