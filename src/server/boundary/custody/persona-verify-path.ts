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

/** The check pages `persona` names, the one a check asks first. */
function checkPagesOf(persona: PersonaVerifySource | undefined): readonly URL[] {
  if (persona === undefined) return []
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
  return pages.flatMap(([page, base]) => (page ? (URL.parse(page, base) ?? []) : []))
}

/** The first check page of `persona` that `origin` serves, query included; `null`: it names none there. */
export function personaVerifyPathOn(
  persona: PersonaVerifySource | undefined,
  origin: CanonicalOrigin,
): string | null {
  const url = checkPagesOf(persona).find(page => page.origin === origin)
  return url === undefined ? null : `${url.pathname}${url.search}`
}

/** The page a check of `persona` asks, at whichever of its own addresses; `null`: it names none. */
export const personaCheckPageOf = (persona: PersonaVerifySource | undefined): URL | null =>
  checkPagesOf(persona).find(page => persona?.originAllowlist.includes(page.origin)) ?? null
