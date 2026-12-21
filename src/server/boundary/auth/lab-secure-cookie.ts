/**
 * `Secure` session cookies on Kovo's own plain-HTTP local lab.
 *
 * Browsers drop a `Set-Cookie ...; Secure` received over plain HTTP from any origin other than loopback, so a
 * production-built app served at `http://app:3000` inside the lab can never keep its session cookie during a
 * credential sign-in. Under exactly the plaintext lab grant (`isLabCredentialOrigin`: a local-lab project and an
 * exactly allowlisted lab origin), the form-login proxy strips `Secure` from that origin's `Set-Cookie` lines so the
 * sign-in browser keeps the cookie and sends it back to the same lab host (the only transport that host has). Every
 * other origin is untouched, and a `Secure` cookie the browser still dropped is reported as the sign-in failure reason
 * instead of a rejected password.
 */
import type { IncomingHttpHeaders } from 'node:http'
import { isTrustworthyCookieOrigin } from '../custody/vault-bundle.ts'
import { cookieCodec } from './auth-credential-codec.ts'
import type { CapturedExchange } from './credential-provenance.ts'

/** RFC 6265bis cookie-name prefixes that require `Secure`: stripping it would make the browser reject the cookie. */
const SECURE_REQUIRED_PREFIXES = ['__secure-', '__host-'] as const

function requiresSecure(line: string): boolean {
  const name = line.slice(0, line.indexOf('=')).trim().toLowerCase()
  return SECURE_REQUIRED_PREFIXES.some(prefix => name.startsWith(prefix))
}

/** One `Set-Cookie` line without its `Secure` attribute (the leading `name=value` pair is never an attribute). */
function withoutSecureAttribute(line: string): string {
  const [pair = '', ...attributes] = line.split(';')
  return [pair, ...attributes.filter(attr => attr.trim().toLowerCase() !== 'secure')].join(';')
}

/**
 * Form-login proxy response transform: on a plain-HTTP, non-loopback response from a lab credential origin
 * (`isLabOrigin`), drop `Secure` from each `Set-Cookie` line whose name does not require it. Any other response is
 * returned unchanged.
 */
export function keepLabSecureCookies(
  isLabOrigin: (origin: string) => boolean,
): (url: URL, headers: IncomingHttpHeaders) => IncomingHttpHeaders {
  return (url, headers) => {
    const lines = headers['set-cookie']
    if (!lines?.length || isTrustworthyCookieOrigin(url) || !isLabOrigin(url.origin)) return headers
    return {
      ...headers,
      'set-cookie': lines.map(line => (requiresSecure(line) ? line : withoutSecureAttribute(line))),
    }
  }
}

function setCookieLines(value: string | readonly string[] | undefined): string[] {
  if (value === undefined) return []
  return typeof value === 'string' ? value.split('\n') : [...value]
}

/**
 * Origins whose sign-in responses set a `Secure` cookie over plain HTTP off loopback: the browser dropped every such
 * cookie (wire fact from the recorded exchanges, after the lab transform), in first-seen order.
 */
export function droppedSecureCookieOrigins(exchanges: readonly CapturedExchange[]): string[] {
  const origins = new Set<string>()
  for (const exchange of exchanges) {
    if (!URL.canParse(exchange.url)) continue
    const url = new URL(exchange.url)
    if (url.protocol !== 'http:' || isTrustworthyCookieOrigin(url)) continue
    for (const [name, value] of Object.entries(exchange.responseHeaders)) {
      if (name.toLowerCase() !== 'set-cookie') continue
      if (setCookieLines(value).some(line => cookieCodec.parseSetCookie(line, url)?.secure)) {
        origins.add(url.origin)
      }
    }
  }
  return [...origins]
}

/**
 * The sign-in failure reason for dropped `Secure` cookies, or `null` when none was dropped. A lab origin only drops a
 * `__Secure-` / `__Host-` cookie (those require HTTPS); any other origin is outside the plaintext lab grant.
 */
export function droppedSecureCookieReason(
  loginUrl: string,
  exchanges: readonly CapturedExchange[],
  isLabOrigin: (origin: string) => boolean,
): string | null {
  const origins = droppedSecureCookieOrigins(exchanges)
  if (!origins.length) return null
  const remedy = origins.every(isLabOrigin)
    ? 'A __Secure- or __Host- cookie requires HTTPS even in a local lab: serve the lab app over HTTPS or let it use ' +
      'unprefixed cookie names over plain HTTP.'
    : 'Serve the app over HTTPS, or use a local-lab project with a lab origin (localhost, a private IP, or a lab ' +
      'service name such as http://app:3000), where Kovo keeps the lab app\'s Secure cookies.'
  return (
    `Browser login on ${loginUrl} did not keep a session: ${origins.join(', ')} set a Secure cookie over plain ` +
    `HTTP, which the browser drops. This is not evidence of a wrong password. ${remedy}`
  )
}
