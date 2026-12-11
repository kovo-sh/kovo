import { ANONYMOUS_PERSONA, canonicalPersonaId } from '../../core/auth/unauthenticated-persona.ts'
import type { AuthenticatedPersona } from '../../core/ports/surface-types.ts'

// The alias table lives in core so the boundary scoped-browser binding shares it (no second table).
export { ANONYMOUS_PERSONA, canonicalPersonaId } from '../../core/auth/unauthenticated-persona.ts'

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
