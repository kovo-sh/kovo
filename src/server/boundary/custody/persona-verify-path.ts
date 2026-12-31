/**
 * The page the operator named to check a persona's sign-in on, as a path of `origin`. Sign-in checks, the fork's
 * signed-out comparison and the identity baseline (`broker-identity-baseline.ts`) all ask this one page.
 */
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { ResolvedPersona } from './vault-types.ts'

export type PersonaVerifySource = Pick<
  ResolvedPersona,
  'originAllowlist' | 'loginConfig' | 'livenessCalibration' | 'verifyPath' | 'verifyRequest'
>

/** The first check page of `persona` that `origin` serves, query included; `null`: it names none there. */
export function personaVerifyPathOn(
  persona: PersonaVerifySource | undefined,
  origin: CanonicalOrigin,
): string | null {
  if (persona === undefined) return null
  const { loginConfig, verifyRequest, verifyPath, livenessCalibration } = persona
  const home = loginConfig?.verifyOrigin ?? persona.originAllowlist[0]
  const pages: readonly (readonly [string | null | undefined, string | undefined])[] = [
    // A saved `POST` asks no page.
    verifyRequest?.method === 'GET'
      ? [verifyRequest.path, verifyRequest.origin ?? home]
      : [null, home],
    [loginConfig?.verifyPath, home],
    [verifyPath, home],
    [livenessCalibration?.url, undefined],
  ]
  for (const [page, base] of pages) {
    const url = page ? URL.parse(page, base) : null
    if (url !== null && url.origin === origin) return `${url.pathname}${url.search}`
  }
  return null
}
