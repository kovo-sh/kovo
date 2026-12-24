/**
 * `Secure` cookies on Kovo's own plain-HTTP local lab: the ONE origin rule sign-in custody (`lab-secure-cookie.ts`) and
 * the broker's session jar (`jarCookieRidesToOrigin`) share, so a production-built app served at `http://app:3000` keeps
 * the same session cookie in both.
 */
import { isLocalLabAutoApprovalOrigin } from '../../core/ports/floor-and-load.ts'
import { isTrustworthyCookieOrigin } from './vault-bundle.ts'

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
