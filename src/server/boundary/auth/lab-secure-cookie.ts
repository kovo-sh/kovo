/**
 * What a production-built app says for HTTPS on Kovo's own plain-HTTP local lab: `Secure` session cookies, and pages whose
 * policy sends every request to `https://` ({@link loadLabPagesOverHttp}).
 *
 * Browsers drop a `Set-Cookie ...; Secure` received over plain HTTP from any origin other than loopback, so a
 * production-built app served at `http://app:3000` inside the lab can never keep its session cookie in an auth
 * browser. Under exactly the plaintext lab grant (`isLabCredentialOrigin`: a local-lab project and an exactly
 * allowlisted lab origin), the auth proxy (form login, sign-in by hand, session refresh) strips `Secure` from that
 * origin's `Set-Cookie` lines so the browser keeps the cookie and sends it back to the same lab host (the only
 * transport that host has). Every other origin is untouched, and a `Secure` cookie the browser still dropped is reported
 * as the reason no session was kept, instead of a rejected password or an expired session.
 *
 * `upgrade-insecure-requests` is the same case: nothing answers `https://` there, so no script of the page loads. The page
 * is handed its policy without that directive; what the host records keeps the header the app sent.
 */
import type { IncomingHttpHeaders } from 'node:http'
import { isLocalLabAutoApprovalOrigin } from '../../core/ports/floor-and-load.ts'
import { cookieNameRequiresSecure, laxWithoutSecure } from '../custody/lab-cookie-origin.ts'
import { custodySetCookieLines } from '../custody/set-cookie-lines.ts'
import { isTrustworthyCookieOrigin } from '../custody/vault-bundle.ts'
import { cookieCodec } from './auth-credential-codec.ts'
import type { CapturedExchange } from './credential-provenance.ts'
import type { ValidatedCredentialTarget } from './persona-auth-types.ts'

/** The plain-HTTP, non-loopback lab origins both transforms below are for (a browser never upgrades loopback). */
const isPlainHttpLab = (url: URL, isLabOrigin: (origin: string) => boolean): boolean =>
  !isTrustworthyCookieOrigin(url) && isLabOrigin(url.origin)

/** Whether the `Set-Cookie` line's name requires `Secure`: stripping it would make the browser reject the cookie. */
const requiresSecure = (line: string): boolean =>
  cookieNameRequiresSecure(line.slice(0, line.indexOf('=')))

/**
 * One `Set-Cookie` line without its `Secure` attribute (the leading `name=value` pair is never an attribute), nor a CHIPS
 * `Partitioned`, which browsers refuse without `Secure`. They refuse `SameSite=None` without it as well, so the browser
 * gets `Lax`, under which it still sends the cookie when a sign-in provider's page leads back to the app.
 *
 * No cross-site probe gains the cookie. The line says that the app sent `None` (`wasSentAsNone`), and custody records that:
 * a `None` cookie without `Secure` is never seeded into a cross-site page, and no finding reads `Lax` off it. A cookie the
 * app itself sent as `Lax` rides cross-site only top-level, inside its own partition.
 */
function withoutSecureAttribute(line: string): string {
  const [pair = '', ...attributes] = line.split(';')
  const nameOf = (attr: string): string => attr.split('=', 1)[0]!.trim().toLowerCase()
  const kept = attributes.filter(
    attr => nameOf(attr) !== 'secure' && nameOf(attr) !== 'partitioned',
  )
  const lostSecure = attributes.some(attr => nameOf(attr) === 'secure')
  return [pair, ...(lostSecure ? laxWithoutSecure(kept) : kept)].join(';')
}

/**
 * Auth proxy response transform: on a plain-HTTP, non-loopback response from a lab credential origin
 * (`isLabOrigin`), drop `Secure` from each `Set-Cookie` line whose name does not require it, and hand its `SameSite=None`
 * on as `Lax`. Any other response is returned unchanged.
 */
export function keepLabSecureCookies(
  isLabOrigin: (origin: string) => boolean,
): (url: URL, headers: IncomingHttpHeaders) => IncomingHttpHeaders {
  return (url, headers) => {
    const lines = headers['set-cookie']
    if (!lines?.length || !isPlainHttpLab(url, isLabOrigin)) return headers
    return {
      ...headers,
      'set-cookie': lines.map(line => (requiresSecure(line) ? line : withoutSecureAttribute(line))),
    }
  }
}

/** Whether one `;`-separated part of a policy is the directive that sends the page's requests to `https://`. */
export const upgradesToHttps = (directive: string): boolean =>
  directive.trim().split(/\s/, 1)[0]!.toLowerCase() === 'upgrade-insecure-requests'

/**
 * A `Content-Security-Policy` value (repeated lines comma-joined: a policy never holds a comma) without
 * `upgrade-insecure-requests`; every other directive keeps its bytes. `''` = the header held nothing else.
 */
function withoutHttpsUpgrade(value: string): string {
  const kept = value.split(',').flatMap(policy => {
    const directives = policy.split(';')
    const others = directives.filter(directive => !upgradesToHttps(directive))
    if (others.length === directives.length) return [policy]
    return others.some(directive => directive.trim() !== '') ? [others.join(';')] : []
  })
  const joined = kept.join(',')
  return joined === value ? value : joined.trim()
}

/**
 * The headers a page of a plain-HTTP lab origin (`isLabOrigin`) is handed: its enforced policy no longer asks the browser
 * for `https://`. A report-only policy, and any other response, is returned unchanged.
 */
export function loadLabPagesOverHttp(
  isLabOrigin: (origin: string) => boolean,
): <H extends Readonly<Record<string, string | string[] | undefined>>>(url: URL, headers: H) => H {
  return (url, headers) => {
    if (!isPlainHttpLab(url, isLabOrigin)) return headers
    const handed = Object.entries(headers).flatMap(([name, value]) => {
      if (name.toLowerCase() !== 'content-security-policy' || typeof value !== 'string')
        return [[name, value] as const]
      const policy = withoutHttpsUpgrade(value)
      return policy === '' ? [] : [[name, policy] as const]
    })
    return Object.fromEntries(handed) as typeof headers
  }
}

/** The scan browser's lab origins, by the sign-in rule: a local-lab grant, an origin it names, and a lab address. */
export function isGrantedLabOrigin(scan: {
  readonly allowLocalLab: boolean
  readonly grant: { readonly canRead: (origin: string) => boolean }
}): (origin: string) => boolean {
  return origin =>
    scan.allowLocalLab && scan.grant.canRead(origin) && isLocalLabAutoApprovalOrigin(origin)
}

/**
 * A credential-fetch (JSON sign-in) response under the same lab transform the auth proxy applies
 * ({@link keepLabSecureCookies}), so both sign-ins keep a lab app's `Secure` session cookie. Any other response is
 * returned as is.
 */
export function keepLabSecureCookiesOf(
  res: Response,
  target: Pick<ValidatedCredentialTarget, 'url' | 'labOrigin'>,
): Response {
  if (!target.labOrigin) return res
  const issued = { 'set-cookie': res.headers.getSetCookie() }
  const kept = keepLabSecureCookies(() => true)(target.url, issued)
  if (kept === issued) return res
  const headers = new Headers(res.headers)
  headers.delete('set-cookie')
  for (const line of kept['set-cookie'] ?? []) headers.append('set-cookie', line)
  return new Response(res.body, { status: res.status, statusText: res.statusText, headers })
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
      const lines = custodySetCookieLines(value)
      if (lines.some(line => cookieCodec.parseSetCookie(line, url)?.secure)) {
        origins.add(url.origin)
      }
    }
  }
  return [...origins]
}

/** What gives a lab app the address a browser takes for a secure one. */
export const SET_SECURE_ADDRESS =
  'set `"secureAddress": true` in .kovo/lab.json and boot the lab again'

/**
 * Why `attempt` (e.g. `Browser login on <url>`) kept no session: its dropped `Secure` cookies, or `null` when none was
 * dropped. A lab origin only drops a
 * `__Secure-` / `__Host-` cookie (those require a secure address); any other origin is outside the plaintext lab grant.
 */
export function droppedSecureCookieReason(
  attempt: string,
  exchanges: readonly CapturedExchange[],
  isLabOrigin: (origin: string) => boolean,
): string | null {
  const origins = droppedSecureCookieOrigins(exchanges)
  if (!origins.length) return null
  const remedy = origins.every(isLabOrigin)
    ? 'A __Secure- or __Host- cookie requires a secure address even in a local lab: ' +
      `${SET_SECURE_ADDRESS}, or let the app use cookie names without that prefix.`
    : 'Serve the app over HTTPS, or use a local-lab project with a lab origin (localhost, a private IP, or a lab ' +
      "service name such as http://app:3000), where Kovo keeps the lab app's Secure cookies."
  return (
    `${attempt} did not keep a session: ${origins.join(', ')} set a Secure cookie over plain ` +
    `HTTP, which the browser drops. This is not evidence of a wrong password. ${remedy}`
  )
}
