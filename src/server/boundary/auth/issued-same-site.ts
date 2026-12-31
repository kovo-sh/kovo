/**
 * Wire attestation of the `SameSite` attribute a browser sign-in's cookies were issued with (EXP-B3A).
 *
 * A browser jar reports an omitted attribute as its own default, so only the raw `Set-Cookie` lines the auth wire
 * observer recorded can say what the app issued. Attestation fails closed: a cookie no recorded line stored with its
 * exact value, one issued with diverging attributes, or one whose jar attribute disagrees with the wire stays
 * unattested. A lab cookie that Kovo handed on as `Lax` for want of `Secure` is attested as the `None` the app sent.
 */
import { cookieSlotDomain } from '../../core/http/cookie-scope.ts'
import { setCookieLines } from '../../core/http/html-wire-codec.ts'
import { heldSameSite } from '../custody/lab-cookie-origin.ts'
import type { PersonaCookieRecord } from '../custody/vault.ts'
import { isTrustworthyCookieOrigin } from '../custody/vault-bundle.ts'
import { cookieCodec } from './auth-credential-codec.ts'
import type { CapturedExchange } from './credential-provenance.ts'

export type JarCookie = Pick<
  PersonaCookieRecord,
  'name' | 'value' | 'domain' | 'path' | 'secure' | 'sameSite' | 'issuedSameSite'
>

/** Where a jar stores a cookie: its name, scope and path. */
export function cookieSlotKey(cookie: Pick<JarCookie, 'name' | 'domain' | 'path'>): string {
  return JSON.stringify([cookie.name, cookieSlotDomain(cookie.domain), cookie.path])
}

/** One stored cookie value: jar slot plus value. */
const storedCookieKey = (cookie: JarCookie): string =>
  JSON.stringify([cookieSlotKey(cookie), cookie.value])

/** The cookies that the `Set-Cookie` lines of `answers` gave a browser, in their order. */
export function cookiesIssuedBy(
  answers: readonly Pick<CapturedExchange, 'url' | 'responseHeaders'>[],
): JarCookie[] {
  const issued: JarCookie[] = []
  for (const { url: raw, responseHeaders } of answers) {
    const url = URL.parse(raw)
    if (url === null) continue
    for (const [name, value] of Object.entries(responseHeaders)) {
      if (name.toLowerCase() !== 'set-cookie') continue
      for (const line of (typeof value === 'string' ? [value] : value).flatMap(setCookieLines)) {
        const cookie = cookieCodec.parseSetCookieRecord(line, url)
        // The browser never stored a `Secure` cookie from an untrustworthy origin.
        if (cookie && !(cookie.secure && !isTrustworthyCookieOrigin(url))) issued.push(cookie)
      }
    }
  }
  return issued
}

/**
 * `cookies` (a browser jar) with `issuedSameSite` set from `issued` (`cookiesIssuedBy`). `prior` is an earlier attested jar (a refresh
 * continues it): a value the browser still holds keeps its login attestation unless the wire now says otherwise.
 */
export function attestIssuedSameSite<T extends JarCookie>(
  cookies: readonly T[],
  issued: readonly JarCookie[],
  prior: readonly JarCookie[],
): T[] {
  const attributes = new Map<string, Set<PersonaCookieRecord['issuedSameSite']>>()
  for (const cookie of [...prior.filter(had => had.issuedSameSite !== undefined), ...issued]) {
    const key = storedCookieKey(cookie)
    attributes.set(key, (attributes.get(key) ?? new Set()).add(cookie.issuedSameSite))
  }
  return cookies.map(cookie => {
    const { issuedSameSite: _unproven, ...rest } = cookie
    const [only, ...diverging] = attributes.get(storedCookieKey(cookie)) ?? []
    const inJar = cookie.sameSite ?? 'Lax'
    const agrees = only !== undefined && inJar === heldSameSite(only, cookie.secure === true)
    return (agrees && diverging.length === 0 ? { ...rest, issuedSameSite: only } : rest) as T
  })
}
