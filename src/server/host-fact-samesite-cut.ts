/**
 * Fail-closed SameSite over a broker-cut `Set-Cookie` plane.
 *
 * The broker clips an over-ceiling `Set-Cookie` line (`HEADER_VALUE_CEILING_CHARS`) and flags the cut
 * (`responseSetCookieHeaderTruncated`). The clipped line loses an unknown attribute tail, so a trailing
 * `SameSite=Strict` reads as absent (`'omitted'`, CSRF-permissive) or a cut `SameSite=Stri` reads as `'Lax'`. Every
 * SameSite a cut plane still shows is unobserved: it fails closed to the strictest `'Strict'`. A cookie name the plane
 * never shows stays unattested (absent from the map, `null` on lookup); an untruncated plane passes through unchanged.
 */

/** The recorded `Set-Cookie` plane: whole as observed, or cut by the broker (its attributes unobserved). */
export type SetCookiePlane = { readonly kind: 'whole' } | { readonly kind: 'cut' }

export const setCookiePlaneOf = (responseSetCookieHeaderTruncated: boolean | undefined): SetCookiePlane =>
  responseSetCookieHeaderTruncated === true ? { kind: 'cut' } : { kind: 'whole' }

/** Name -> SameSite map of one exchange's `Set-Cookie` plane; a cut plane reads every stored cookie as `'Strict'`. */
export function sameSiteMapOfPlane(
  map: Record<string, string | null>,
  plane: SetCookiePlane,
): Record<string, string | null> {
  switch (plane.kind) {
    case 'whole':
      return map
    case 'cut':
      return Object.fromEntries(Object.keys(map).map(name => [name, 'Strict']))
    default:
      return assertNever(plane)
  }
}

/** One bound SameSite reading on a plane: a cut plane's attested reading is `'Strict'`; unattested stays `null`. */
export function boundSameSiteOfPlane(found: string | null, plane: SetCookiePlane): string | null {
  switch (plane.kind) {
    case 'whole':
      return found
    case 'cut':
      return found === null ? null : 'Strict'
    default:
      return assertNever(plane)
  }
}

function assertNever(value: never): never {
  throw new Error(`unreachable Set-Cookie plane: ${JSON.stringify(value)}`)
}
