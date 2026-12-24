/**
 * The host sends a page's own request for it and reads the answer before the page does (`layer: boundary`). The request
 * leaves with the headers and the body the page gave it and nothing more: from a request context without a cookie jar,
 * through the sign-in's own proxy, on a tunnel opened by a single-use ticket. A redirect is an answer like any other: the
 * browser follows it itself.
 */
import {
  toLosslessHeaderList,
  type LosslessHeaderList,
  type RawCallerHeaders,
} from '../../core/http/header-planes.ts'
import { CONNECTION_SPECIFIC, HOP_BY_HOP_HEADERS } from '../../core/http/hop-by-hop.ts'
import { openJarlessRequestContext } from '../browser/launch.ts'
import type { EgressLoopbackProxy } from '../egress/gateway.ts'
import type { AuthOriginPolicy } from './auth-origin-policy.ts'
import { isLabCredentialOrigin } from './auth-origin-policy.ts'
import { keepLabSecureCookies } from './lab-secure-cookie.ts'

export interface HostSentRequest {
  readonly url: URL
  readonly method: string
  readonly headers: RawCallerHeaders
  readonly body: Buffer | null
}

/** Decoded content, and the header lines that still describe it, their names in lower case. */
export interface HostFetchAnswer {
  readonly status: number
  readonly headers: LosslessHeaderList
  readonly body: Buffer
}

/** Rejects when there is no whole answer within the sign-in's step timeout. */
export type SignInHostFetch = (request: HostSentRequest) => Promise<HostFetchAnswer>

/** Whether it describes the bytes on the wire (RFC 9110 §8.4, §8.6), which Playwright decoded. */
const isWireFraming = (lower: string): boolean =>
  CONNECTION_SPECIFIC.has(lower) || lower === 'content-encoding' || lower === 'content-length'

export function createSignInHostFetch(p: {
  readonly policy: AuthOriginPolicy
  readonly proxy: Pick<EgressLoopbackProxy, 'mintConnectTicket'>
  readonly timeoutMs: number
}): SignInHostFetch {
  // The proxy keeps a lab's `Secure` cookies on plaintext answers; it reads none inside a tunnel.
  const keepCookies = keepLabSecureCookies(origin => isLabCredentialOrigin(p.policy, origin))
  return async ({ url, method, headers, body }) => {
    const ticket = p.proxy.mintConnectTicket(url)
    try {
      const context = await openJarlessRequestContext(ticket.proxyConfig)
      try {
        const answer = await context.fetch(url.href, {
          method,
          // Framing is this connection's own; Playwright names the content codings it can decode.
          headers: Object.fromEntries(
            Object.entries(headers).filter(([name]) => !HOP_BY_HOP_HEADERS.has(name.toLowerCase())),
          ),
          ...(body === null ? {} : { data: body }),
          maxRedirects: 0,
          timeout: p.timeoutMs,
        })
        const lines = answer.headersArray().flatMap(({ name, value }): [string, string][] => {
          const lower = name.toLowerCase()
          if (lower !== 'set-cookie') return isWireFraming(lower) ? [] : [[lower, value]]
          const kept = keepCookies(url, { 'set-cookie': [value] })['set-cookie'] ?? []
          return kept.map(line => [lower, line])
        })
        return {
          status: answer.status(),
          headers: toLosslessHeaderList(lines),
          body: await answer.body(),
        }
      } finally {
        await context.dispose()
      }
    } finally {
      ticket.revoke()
    }
  }
}
