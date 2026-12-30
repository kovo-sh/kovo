/**
 * `Secure` cookies on Kovo's own plain-HTTP local lab: the ONE origin rule sign-in custody (`lab-secure-cookie.ts`) and
 * the broker's session jar (`jarCookieRidesToOrigin`) share, so a production-built app served at `http://app:3000` keeps
 * the same session cookie in both.
 *
 * A browser also refuses `SameSite=None` without `Secure`, so a lab cookie that loses its `Secure` is handed on as `Lax`
 * ({@link laxWithoutSecure}). That is Kovo's doing, not the app's: the line says so itself, and whoever reads it back for
 * the record ({@link wasSentAsNone}) keeps `None`.
 */
import { randomBytes } from 'node:crypto'
import { isLocalLabAutoApprovalOrigin } from '../../core/ports/floor-and-load.ts'
import { isTrustworthyCookieOrigin } from './vault-bundle.ts'

/**
 * The attribute of a `Set-Cookie` line that Kovo handed on as `Lax` in place of the app's `None`. A browser ignores an
 * attribute it does not know, and no app can send this one: its name is random per process.
 */
const SENT_AS_NONE = `kovo-sent-as-none-${randomBytes(16).toString('hex')}`

const isSameSite = (attribute: string): boolean =>
  attribute.split('=', 1)[0]!.trim().toLowerCase() === 'samesite'

/** The `attributes` of a line that lost its `Secure`, so that a browser keeps the cookie; the last `SameSite` counts. */
export function laxWithoutSecure(attributes: readonly string[]): readonly string[] {
  const at = attributes.findLastIndex(isSameSite)
  const value = attributes[at]?.split('=')[1]?.trim().toLowerCase()
  return value === 'none'
    ? [...attributes.with(at, ' SameSite=Lax'), ` ${SENT_AS_NONE}`]
    : attributes
}

/** Whether the app sent this `Set-Cookie` line as `SameSite=None; Secure`, and Kovo handed it on as `Lax`. */
export const wasSentAsNone = (line: string): boolean =>
  line
    .split(';')
    .slice(1)
    .some(attribute => attribute.trim() === SENT_AS_NONE)

/** The `SameSite` a browser holds a cookie under that was issued with `issued`: `None` counts only beside `Secure`. */
export const heldSameSite = (
  issued: 'Strict' | 'Lax' | 'None' | 'omitted',
  secure: boolean,
): 'Strict' | 'Lax' | 'None' =>
  issued === 'omitted' || (issued === 'None' && !secure) ? 'Lax' : issued

/** RFC 6265bis cookie-name prefixes that require `Secure`: a browser refuses such a cookie over plain HTTP. */
const SECURE_REQUIRED_PREFIXES = ['__secure-', '__host-'] as const

export function cookieNameRequiresSecure(name: string): boolean {
  const lower = name.trim().toLowerCase()
  return SECURE_REQUIRED_PREFIXES.some(prefix => lower.startsWith(prefix))
}

/**
 * Whether a cookie rides to `url` under its `Secure` attribute: always to a potentially trustworthy origin
 * (`isTrustworthyCookieOrigin`), and, unless its name requires `Secure`, to a plain-HTTP lab-shaped origin (RFC1918 or a
 * single-label service name, `isLocalLabAutoApprovalOrigin`). No lab flag is read here: the broker and the egress
 * gateway dial plain HTTP off loopback only under a local-lab grant, and a public hostname is never lab-shaped.
 */
export function secureCookieRidesTo(
  cookie: { readonly name: string; readonly secure?: boolean },
  url: URL,
): boolean {
  if (cookie.secure !== true || isTrustworthyCookieOrigin(url)) return true
  return (
    url.protocol === 'http:' &&
    !cookieNameRequiresSecure(cookie.name) &&
    isLocalLabAutoApprovalOrigin(url.origin)
  )
}
