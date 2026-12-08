/**
 * Canonical unauthenticated persona id shared by the hosted broker and CodingProveHost.
 *
 * Only these explicit protocol aliases resolve to the unauthenticated persona; every other persona id
 * must be a configured run persona or it is refused before any request goes on the wire.
 */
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
