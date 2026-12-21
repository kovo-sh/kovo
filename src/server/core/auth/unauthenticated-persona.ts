/**
 * Re-exports the ONE unauthenticated-persona alias table (`core/ports/kernel-host-ports.ts`), shared by the hosted
 * broker path, CodingProveHost, the scoped-browser grant binding and the kernel fact-graph builder. Only these explicit protocol aliases resolve to the unauthenticated persona; every
 * other persona id must be a configured run persona or it is refused before any request goes on the wire. Also hosts the
 * matching "no tenant" sentinel table ({@link isRealTenant}).
 */

// C104a W0-A1 (R3-05): the alias table lives in the kernel-importable host port; this module re-exports it.
export {
  ANONYMOUS_PERSONA,
  canonicalPersonaId,
  isUnauthenticatedPersonaId,
} from '../ports/kernel-host-ports.ts'

/**
 * Normalization-layer sentinels for "no tenant" (not tenant names, not tenant preferences): the ONE host table read by
 * the principal topology, the host persona directory, and the cross-tenant owner predicates.
 */
const NON_TENANT_SENTINELS: Readonly<Record<string, true>> = {
  '': true,
  public: true,
  unresolved: true,
  unknown: true,
  none: true,
  null: true,
  undefined: true,
  anon: true,
  anonymous: true,
}

/** `true` for a non-blank tenant label that is not a "no tenant" sentinel (trimmed + lower-cased). */
export function isRealTenant(tenant: string | null | undefined): boolean {
  return (
    typeof tenant === 'string' && !Object.hasOwn(NON_TENANT_SENTINELS, tenant.trim().toLowerCase())
  )
}
