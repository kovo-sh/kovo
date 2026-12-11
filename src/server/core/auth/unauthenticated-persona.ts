/**
 * The ONE unauthenticated-persona alias table (`layer: core`), shared by the hosted broker path, CodingProveHost and
 * the scoped-browser grant binding. Only these explicit protocol aliases resolve to the unauthenticated persona; every
 * other persona id must be a configured run persona or it is refused before any request goes on the wire.
 */

/** Canonical unauthenticated persona id. */
export const ANONYMOUS_PERSONA = 'anonymous'

const UNAUTHENTICATED_PERSONA_ALIASES: ReadonlySet<string> = new Set([
  ANONYMOUS_PERSONA,
  'anon',
  'unauthenticated',
])

/** Maps an explicit unauthenticated alias to {@link ANONYMOUS_PERSONA}; any other id is returned as-is. */
export function canonicalPersonaId(persona: string): string {
  return UNAUTHENTICATED_PERSONA_ALIASES.has(persona) ? ANONYMOUS_PERSONA : persona
}

/**
 * Normalized membership in the same alias table: trims + lower-cases, `true` for a blank id or an unauthenticated
 * alias, `false` for every other id (including role-shaped ids such as `guest`, which stay configured personas).
 */
export function isUnauthenticatedPersonaId(id: string | null | undefined): boolean {
  const n = (id ?? '').trim().toLowerCase()
  return n === '' || UNAUTHENTICATED_PERSONA_ALIASES.has(n)
}
