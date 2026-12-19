/**
 * C105 W0 (`w0-csrf-surface`): the broker's ephemeral, credential-free round control jars and the anti-forgery surface
 * preflight read over a warm-up response.
 *
 * A control jar is an anonymous round jar of its own class under the round's session key: it never seeds from a persona
 * jar, never shares the round's anonymous script jar (whose cookies a script hop may have minted), and is released with
 * the round (`roundEphemeralJarSessionKeys` feeds round-end disposal, `broker.control_jar_disposed`), so its custody
 * never outlives the round's leases.
 */
import {
  csrfCookieNameRegex,
  CSRF_RESPONSE_HEADER_NAMES,
  extractCsrfFromBody,
} from '../../core/http/csrf-extract.ts'
import { headerCI, type HeaderBag } from '../../core/http/header-read.ts'
import { setCookiePairs } from '../../core/http/html-wire-codec.ts'
import { roundReadbackJarSessionKey } from '../../broker-session-isolation.ts'

/**
 * Class of a round's ephemeral anonymous jar: `control` (the anonymous control's anti-forgery surface, warmed before the
 * round's window opens) and `closure` (a credential-free redirect closure: only the cookies its `Location` hop sets).
 */
export type RoundEphemeralJarClass = 'control' | 'closure'

const EPHEMERAL_JAR_CLASSES: readonly RoundEphemeralJarClass[] = ['control', 'closure']

/**
 * The round session key of `roundKey`'s ephemeral `jarClass` jar (distinct per class, derived only from the round). The
 * class leads the key, so even an `upstream_login` round's control jar resolves as a plain round jar (never a login).
 */
export function roundEphemeralJarSessionKey(
  roundKey: string,
  jarClass: RoundEphemeralJarClass,
): string {
  if (roundKey.trim().length === 0)
    throw new TypeError('round session key must be a non-empty string.')
  return `jar:${jarClass}\0${roundKey}`
}

/** Every ephemeral jar session key a round may have minted, its frozen readback jar's too (round-end disposal). */
export function roundEphemeralJarSessionKeys(roundKey: string): readonly string[] {
  return [
    ...EPHEMERAL_JAR_CLASSES.map(c => roundEphemeralJarSessionKey(roundKey, c)),
    roundReadbackJarSessionKey(roundKey),
  ]
}

/** Where a warm-up response handed the jar an anti-forgery carrier (`unarmed`: none the broker can harvest). */
export type CsrfSurfaceStatus =
  | { readonly kind: 'armed'; readonly carrier: 'set_cookie' | 'response_header' | 'body' }
  | { readonly kind: 'unarmed' }

/** The anti-forgery surface a response presents, read with the broker's own harvest extractors. */
export function csrfSurfaceStatus(res: {
  readonly headers: HeaderBag
  readonly body: string
}): CsrfSurfaceStatus {
  const setCookie = headerCI(res.headers, 'set-cookie')
  if (setCookie && setCookiePairs(setCookie).some(([name]) => csrfCookieNameRegex.test(name)))
    return { kind: 'armed', carrier: 'set_cookie' }
  if (CSRF_RESPONSE_HEADER_NAMES.some(name => headerCI(res.headers, name) !== ''))
    return { kind: 'armed', carrier: 'response_header' }
  const mediaType = headerCI(res.headers, 'content-type')
  if (extractCsrfFromBody(mediaType, res.body) !== null) return { kind: 'armed', carrier: 'body' }
  return { kind: 'unarmed' }
}
