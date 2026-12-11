/**
 * The ONE unauthenticated-persona alias table (`layer: core`), shared by the hosted broker path, CodingProveHost and
 * the scoped-browser grant binding. Only these explicit protocol aliases resolve to the unauthenticated persona; every
 * other persona id must be a configured run persona or it is refused before any request goes on the wire. Also hosts the
 * matching "no tenant" sentinel table ({@link isRealTenant}).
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

/**
 * Normalization-layer sentinels for "no tenant" (not tenant names, not tenant preferences): the ONE host table read by
 * the principal topology, the host persona directory, and the cross-tenant owner predicates.
 */
const NON_TENANT_SENTINELS: ReadonlySet<string> = new Set([
  '',
  'public',
  'unresolved',
  'unknown',
  'none',
  'null',
  'undefined',
  'anon',
  'anonymous',
])

/** `true` for a non-blank tenant label that is not a "no tenant" sentinel (trimmed + lower-cased). */
export function isRealTenant(tenant: string | null | undefined): boolean {
  return typeof tenant === 'string' && !NON_TENANT_SENTINELS.has(tenant.trim().toLowerCase())
}
