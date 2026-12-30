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

type JarCookie = Pick<
  PersonaCookieRecord,
  'name' | 'value' | 'domain' | 'path' | 'secure' | 'sameSite' | 'issuedSameSite'
>

/** One stored cookie value: jar slot (name, scope, path) plus value. */
function storedCookieKey(cookie: Pick<JarCookie, 'name' | 'value' | 'domain' | 'path'>): string {
  return JSON.stringify([cookie.name, cookieSlotDomain(cookie.domain), cookie.path, cookie.value])
}

/**
 * `cookies` (a browser jar) with `issuedSameSite` set from `exchanges`. `prior` is an earlier attested jar (a refresh
 * continues it): a value the browser still holds keeps its login attestation unless the wire now says otherwise.
 */
export function attestIssuedSameSite<T extends JarCookie>(
  cookies: readonly T[],
  exchanges: readonly CapturedExchange[],
  prior: readonly JarCookie[],
): T[] {
  const issued = new Map<string, Set<PersonaCookieRecord['issuedSameSite']>>()
  const note = (cookie: JarCookie) => {
    const key = storedCookieKey(cookie)
    issued.set(key, (issued.get(key) ?? new Set()).add(cookie.issuedSameSite))
  }
  for (const cookie of prior) if (cookie.issuedSameSite !== undefined) note(cookie)
  for (const exchange of exchanges) {
    const url = URL.parse(exchange.url)
    if (url === null) continue
    for (const [name, value] of Object.entries(exchange.responseHeaders)) {
      if (name.toLowerCase() !== 'set-cookie') continue
      for (const line of (typeof value === 'string' ? [value] : value).flatMap(setCookieLines)) {
        const cookie = cookieCodec.parseSetCookieRecord(line, url)
        // The browser never stored a `Secure` cookie from an untrustworthy origin.
        if (cookie && !(cookie.secure && !isTrustworthyCookieOrigin(url))) note(cookie)
      }
    }
  }
  return cookies.map(cookie => {
    const { issuedSameSite: _unproven, ...rest } = cookie
    const [only, ...diverging] = issued.get(storedCookieKey(cookie)) ?? []
    const inJar = cookie.sameSite ?? 'Lax'
    const agrees = only !== undefined && inJar === heldSameSite(only, cookie.secure === true)
    return (agrees && diverging.length === 0 ? { ...rest, issuedSameSite: only } : rest) as T
  })
}
