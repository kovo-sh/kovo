/**
 * The pages where a visitor without an account gets a cookie (`layer: core`), as the wire shows them: a static `GET` page
 * and the hosts its cookies reach. Never read by a cookie's name or value, and only the page's address is ever kept.
 */
import { normalizePathTemplate } from '../url/path-shape.ts'
import {
  cookieDomainMatchesHost,
  recordedCookieAdmitsHost,
  recordedCookieDomain,
} from './cookie-scope.ts'
import { type HeaderBag, headerCI } from './header-read.ts'
import { setCookieAttributes, setCookieDomain, setCookieLines } from './html-wire-codec.ts'
import { storesCookie } from './redirect-location.ts'

/** A page a signed-out visitor may be sent to. */
export interface GuestEntryPage {
  /** Origin and path alone. */
  readonly url: string
  /** The scopes of the cookies it was seen to store (`recordedCookieDomain`); null: nobody has seen its answer. */
  readonly cookieDomains: readonly string[] | null
}

/**
 * `url` without its query and fragment, when its path is static; null for any other. A path with an id in it may be an
 * invitation or a confirmation link, which acts when it is opened.
 */
export function staticPageUrlOf(url: URL): string | null {
  const { origin, pathname } = url
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return null
  const bare = pathname.length > 1 && pathname.endsWith('/') ? pathname.slice(0, -1) : pathname
  return normalizePathTemplate(pathname) === bare ? `${origin}${pathname}` : null
}

/** A cookie an answer left in a user agent, as a cookie store records it (never its value). */
export interface StoredCookie {
  readonly name: string
  readonly domain: string
}

/** The cookies an answer from `url` leaves in a user agent. */
export function storedCookiesOf(
  headers: HeaderBag,
  url: URL,
  undatedAtMs: number,
): readonly StoredCookie[] {
  const date = headerCI(headers, 'date')
  const stored = setCookieLines(headerCI(headers, 'set-cookie')).flatMap(line => {
    const cookie = setCookieAttributes(line)
    if (cookie === null || !storesCookie({ date, 'set-cookie': line }, undatedAtMs)) return []
    const scope = setCookieDomain(cookie)
    const { name } = cookie
    if (scope.kind !== 'domain') return [{ name, domain: recordedCookieDomain(url.hostname, true) }]
    // A user agent ignores a cookie for a host its sender is no part of (RFC 6265 §5.3 step 6).
    return cookieDomainMatchesHost(scope.domain, url.hostname)
      ? [{ name, domain: recordedCookieDomain(scope.domain, false) }]
      : []
  })
  // A later line may delete what an earlier one stored.
  return storesCookie(headers, undatedAtMs) ? stored : []
}

/** Whether a cookie of one of these scopes is sent to `host`. */
export const reachesHost = (cookieDomains: readonly string[], host: string): boolean =>
  cookieDomains.some(domain => recordedCookieAdmitsHost(domain, host))
