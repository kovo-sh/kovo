/**
 * The one redirect step of the egress layer (RFC 9110 §15.4, WHATWG Fetch "HTTP-redirect fetch"): what a `3xx` turns
 * the request into. Pure; the caller owns hop limits, scope and address checks of the next URL.
 */
import { CREDENTIAL_HEADERS } from '../../core/http/credential-headers.ts'
import { isRedirectStatus } from './gateway-headers.ts'

/** Fetch "request-body-header name", plus the body's framing: all describe a body the next hop no longer carries. */
// @syntactic-regex: rfc WHATWG Fetch request-body-header names; RFC 9112 §6 framing
const REQUEST_BODY_HEADERS: ReadonlySet<string> = new Set([
  'content-encoding',
  'content-language',
  'content-location',
  'content-type',
  'content-length',
  'transfer-encoding',
])

export interface RedirectingHop {
  readonly url: URL
  readonly method: string
  readonly headers: Headers
  readonly status: number
  /** The response's `Location`; `null` when it sent none. */
  readonly location: string | null
}

export type RedirectTransition =
  /** Not a followable redirect: the response is the final one. */
  | { readonly kind: 'final' }
  | { readonly kind: 'malformed_location' }
  | {
      readonly kind: 'follow'
      readonly url: URL
      readonly method: string
      /** `drop`: the method was rewritten to a bodyless `GET`. */
      readonly body: 'resend' | 'drop'
      readonly headers: Headers
    }

/** `303` rewrites everything but `GET` / `HEAD`; `301` / `302` rewrite only `POST`; `307` / `308` rewrite nothing. */
function rewritesToGet(status: number, method: string): boolean {
  if (status === 303) return method !== 'GET' && method !== 'HEAD'
  return (status === 301 || status === 302) && method === 'POST'
}

export function nextRedirectHop(hop: RedirectingHop): RedirectTransition {
  if (!isRedirectStatus(hop.status) || !hop.location) return { kind: 'final' }
  if (!URL.canParse(hop.location, hop.url)) return { kind: 'malformed_location' }
  const url = new URL(hop.location, hop.url)
  // RFC 9110 §10.2.2: a `Location` without a fragment inherits the one of the URL it redirects.
  if (url.hash === '') url.hash = hop.url.hash

  const drop = rewritesToGet(hop.status, hop.method)
  const crossOrigin = url.origin !== hop.url.origin
  const headers = new Headers(hop.headers)
  // `Host` names the previous hop's authority; the next dial derives its own.
  headers.delete('host')
  if (crossOrigin) for (const name of CREDENTIAL_HEADERS) headers.delete(name)
  if (drop) for (const name of REQUEST_BODY_HEADERS) headers.delete(name)
  return {
    kind: 'follow',
    url,
    method: drop ? 'GET' : hop.method,
    body: drop ? 'drop' : 'resend',
    headers,
  }
}
