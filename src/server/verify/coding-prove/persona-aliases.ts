import { ANONYMOUS_PERSONA, canonicalPersonaId } from '../../core/auth/unauthenticated-persona.ts'
import type { AuthenticatedPersona } from '../../core/ports/surface-types.ts'

// The alias table lives in core so the boundary scoped-browser binding shares it (no second table).
export { ANONYMOUS_PERSONA, canonicalPersonaId } from '../../core/auth/unauthenticated-persona.ts'

/** Persona id namespace of every host-registered `external_flow` handshake persona (`auth-handshake:<label>`). */
export const AUTH_HANDSHAKE_PERSONA_PREFIX = 'auth-handshake:'

const JAR_ACCOUNT_PERSONA_PREFIX = `${AUTH_HANDSHAKE_PERSONA_PREFIX}kovo.jar:`

/** The persona id of the account signed in on the jar `sessionKey` (unique per round and jar, never a login label). */
export const jarAccountPersonaOf = (sessionKey: string): string =>
  `${JAR_ACCOUNT_PERSONA_PREFIX}${sessionKey}`

/** Whether `persona` is an id {@link jarAccountPersonaOf} makes: an account the host registered, with no tenant or role. */
export const isJarAccountPersona = (persona: string): boolean =>
  persona.startsWith(JAR_ACCOUNT_PERSONA_PREFIX)

/**
 * Fail-closed brand boundary for owner / cross-tenant probe slots: `null` for a blank id or any id
 * {@link canonicalPersonaId} resolves to {@link ANONYMOUS_PERSONA} (same table the broker uses), else the id branded.
 */
export function toAuthenticatedPersona(
  persona: string | undefined | null,
): AuthenticatedPersona | null {
  if (typeof persona !== 'string' || persona === '') return null
  return canonicalPersonaId(persona) === ANONYMOUS_PERSONA
    ? null
    : (persona as AuthenticatedPersona)
}
