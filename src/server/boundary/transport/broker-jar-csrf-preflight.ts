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
  isGenericMetaToken,
} from '../../core/http/csrf-extract.ts'
import { headerCI, type HeaderBag } from '../../core/http/header-read.ts'
import { setCookiePairs } from '../../core/http/html-wire-codec.ts'
import {
  isRoundEphemeralJarSession,
  ROUND_EPHEMERAL_JAR_CLASSES,
  roundEphemeralJarSessionKey,
  type RoundEphemeralJarClass,
  roundReadbackJarSessionKey,
} from '../../broker-session-isolation.ts'

export { roundEphemeralJarSessionKey, type RoundEphemeralJarClass }

/**
 * DJ-7 S2: whether `session` is a host-minted round-ephemeral `control` / `closure` jar session: its raw round key
 * (`jar:<class>\0<round>`, {@link roundEphemeralJarSessionKey}) or the broker handle every prove transport maps it to
 * (`roundSessionBrokerHandle`: `jar-<class>-<20 hex>`). A caller round key always maps onto a pure-hex round jar id, so
 * only the host's own round choreography names such a jar.
 */
export function isRoundEphemeralJarSessionKey(session: string | undefined): boolean {
  return isRoundEphemeralJarSession(session)
}

/** Every ephemeral jar session key a round may have minted, its frozen readback jar's too (round-end disposal). */
export function roundEphemeralJarSessionKeys(roundKey: string): readonly string[] {
  return [
    ...ROUND_EPHEMERAL_JAR_CLASSES.map(c => roundEphemeralJarSessionKey(roundKey, c)),
    roundReadbackJarSessionKey(roundKey),
  ]
}

/**
 * Where a warm-up response handed the jar an anti-forgery carrier. `unarmed`: none the broker can harvest.
 * `generic_meta`: only a `<meta>` its generic name nominates (`token`, `api-token`), as likely a map key; the broker
 * sends it when nothing better exists, so it arms no surface on its own while a real carrier may still be found.
 */
export type CsrfSurfaceStatus =
  | { readonly kind: 'armed'; readonly carrier: 'set_cookie' | 'response_header' | 'body' }
  | { readonly kind: 'generic_meta' }
  | { readonly kind: 'unarmed' }

/**
 * The anti-forgery surface a response presents, read with the broker's own harvest extractors. A hidden form field
 * beside a generic `<meta>` token still arms the surface.
 */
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
  const token = extractCsrfFromBody(mediaType, res.body)
  if (token === null) return { kind: 'unarmed' }
  if (token.formField === undefined && isGenericMetaToken(token)) return { kind: 'generic_meta' }
  return { kind: 'armed', carrier: 'body' }
}
