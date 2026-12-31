/** A scripted sign-in that kept no session because its browser dropped a `Secure` cookie of a lab app served over plain HTTP. */
import { whenCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { isLabCredentialOrigin } from './auth-origin-policy.ts'
import { droppedSecureCookieReason } from './lab-secure-cookie.ts'
import { PersonaAuthError } from './persona-auth-types.ts'
import type { SignInBrowser } from './sign-in-browser.ts'

/** Throws with that reason, if it is the one. */
export async function assertNoDroppedSecureCookie(
  { observer, policy }: Pick<SignInBrowser, 'observer' | 'policy'>,
  loginUrl: string,
): Promise<void> {
  const { exchanges } = await observer.settleCustody()
  const reason = droppedSecureCookieReason(
    `Browser login on ${loginUrl}`,
    exchanges,
    whenCanonicalOrigin(origin => isLabCredentialOrigin(policy, origin)),
  )
  if (reason) throw new PersonaAuthError('AUTH_FAILED', reason)
}
